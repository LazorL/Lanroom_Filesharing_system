package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"lanroom/core/internal/api"
	"lanroom/core/internal/auth"
	"lanroom/core/internal/crypto"
	"lanroom/core/internal/discovery"
	"lanroom/core/internal/storage"
	"lanroom/core/internal/syncclient"
	"lanroom/web"
)

const appVersion = "0.4.0"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "sync":
			runSyncCLI(os.Args[2:])
			return
		case "discover":
			runDiscoverCLI(os.Args[2:])
			return
		case "hub":
			runHubCLI(os.Args[2:])
			return
		}
	}
	runHubCLI(os.Args[1:])
}

func runHubCLI(args []string) {
	fs := flag.NewFlagSet("lanroom-hub", flag.ExitOnError)
	dataDir := fs.String("data-dir", "./data", "Directory for SQLite DB and E2EE encrypted file blobs")
	bindHost := fs.String("bind", "", "Host interface to bind (e.g. 0.0.0.0 or 127.0.0.1)")
	httpPort := fs.Int("http-port", 8080, "HTTP listen port")
	certFile := fs.String("tls-cert", "", "PEM certificate chain for HTTPS")
	keyFile := fs.String("tls-key", "", "PEM private key for HTTPS")
	allowHTTP := fs.Bool("allow-http-lan", false, "Explicitly allow unauthenticated HTTP transport on the LAN")
	enableMDNS := fs.Bool("mdns", true, "Broadcast _lanroom._tcp.local via mDNS on physical LAN interfaces")
	headless := fs.Bool("headless", false, "Run in headless server/NAS mode")
	initRoom := fs.String("init-room", "", "Optional room_id to pre-create on startup")
	roomPass := fs.String("room-password", "", "Password for --init-room (min 4 chars)")
	gcInterval := fs.Duration("gc-interval", 1*time.Minute, "Background room/TTL/quota/orphan GC sweep interval")
	_ = fs.Parse(args)

	secure := *certFile != "" && *keyFile != ""
	if (*certFile == "") != (*keyFile == "") {
		log.Fatal("--tls-cert and --tls-key must be used together")
	}
	if *bindHost == "" {
		*bindHost = "127.0.0.1"
		if secure || *allowHTTP {
			*bindHost = "0.0.0.0"
		}
	}
	localOnly := net.ParseIP(*bindHost).IsLoopback() || *bindHost == "localhost"
	if !secure && !localOnly && !*allowHTTP {
		log.Fatal("LAN access requires TLS, or explicitly enable --allow-http-lan on a trusted network")
	}
	scheme := "http"
	if secure {
		scheme = "https"
	}
	if *httpPort <= 0 {
		log.Fatalf("--http-port must be > 0")
	}

	if err := os.MkdirAll(*dataDir, 0o755); err != nil {
		log.Fatalf("create data-dir: %v", err)
	}

	serverID, err := loadOrCreateServerID(filepath.Join(*dataDir, "server_id"))
	if err != nil {
		log.Fatalf("init server_id: %v", err)
	}

	masterKey, err := crypto.LoadOrCreateMasterKey(filepath.Join(*dataDir, "hub_master.key"))
	if err != nil {
		log.Fatalf("init master key: %v", err)
	}

	hubKX, err := crypto.LoadOrCreateHubX25519(filepath.Join(*dataDir, "hub_x25519.key"))
	if err != nil {
		log.Fatalf("init hub x25519 key: %v", err)
	}

	store, err := storage.NewStore(*dataDir, 16)
	if err != nil {
		log.Fatalf("init sqlite store: %v", err)
	}
	defer store.Close()

	if *initRoom != "" && *roomPass != "" {
		if _, rErr := store.GetRoom(*initRoom); errors.Is(rErr, storage.ErrNotFound) {
			derivedAuthTok := crypto.DeriveAuthToken(*initRoom, *roomPass)
			pwHash, hErr := auth.HashPassword(derivedAuthTok)
			if hErr != nil {
				log.Fatalf("hash --room-password: %v", hErr)
			}
			salt, _ := crypto.RandomHex(16)
			if cErr := store.CreateRoom(&storage.Room{
				RoomID:       *initRoom,
				DisplayName:  *initRoom,
				PasswordHash: pwHash,
				E2EESalt:     salt,
				QuotaBytes:   storage.DefaultRoomQuotaBytes,
				TTLHours:     storage.DefaultRoomTTLHours,
			}); cErr != nil {
				log.Fatalf("pre-create room %q: %v", *initRoom, cErr)
			}
			log.Printf("[hub] pre-created E2EE room %q (7-day retention)", *initRoom)
		}
	}

	jwtSecret, err := loadOrCreateBytes(filepath.Join(*dataDir, "jwt_signing.key"), 32)
	if err != nil {
		log.Fatalf("init jwt key: %v", err)
	}
	jwtMgr, err := auth.NewJWTManager(jwtSecret, 45*time.Minute)
	if err != nil {
		log.Fatalf("init jwt manager: %v", err)
	}

	webFS, err := web.DistFS()
	if err != nil {
		log.Fatalf("load embedded web assets: %v", err)
	}

	srv := api.NewServer(api.ServerConfig{
		ServerID:  serverID,
		Version:   appVersion,
		HTTPPort:  *httpPort,
		WebFS:     webFS,
		LocalOnly: localOnly,
	}, store, masterKey, hubKX, jwtMgr)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if res, gcErr := store.RunGC(time.Now()); gcErr == nil && (len(res.DestroyedRooms) > 0 || len(res.DeletedItems) > 0 || res.OrphanUploads > 0) {
		log.Printf("[gc] startup cleanup: %d expired rooms, %d expired/evicted items, %d orphan uploads",
			len(res.DestroyedRooms), len(res.DeletedItems), res.OrphanUploads)
	}
	go func() {
		gcTicker := time.NewTicker(*gcInterval)
		defer gcTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-gcTicker.C:
				if res, gErr := store.RunGC(now); gErr == nil {
					srv.BroadcastGCResult(res)
				}
			}
		}
	}()

	lanIPs := discovery.DetectLANIPs()
	if localOnly {
		lanIPs = nil
	}
	if *enableMDNS && !localOnly {
		m, mErr := discovery.StartMDNSResponder(discovery.HubBeacon{
			ServerID: serverID,
			Scheme:   scheme,
			Host:     "lanroom.local",
			HTTPPort: *httpPort,
		}, lanIPs)
		if mErr != nil {
			log.Printf("[mdns] multicast unavailable (%v); direct IP / QR access remains active", mErr)
		} else {
			defer m.Close()
		}
	}

	addr := net.JoinHostPort(*bindHost, fmt.Sprint(*httpPort))
	hs := &http.Server{
		Addr:              addr,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		var err error
		if secure {
			err = hs.ListenAndServeTLS(*certFile, *keyFile)
		} else {
			err = hs.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[http] listen %s failed: %v", addr, err)
		}
	}()

	printStartupBanner(*headless, serverID, hubKX.PublicKeyHex(), *httpPort, lanIPs, scheme)

	<-ctx.Done()
	log.Printf("[hub] shutting down gracefully...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = hs.Shutdown(shutCtx)
}

func runSyncCLI(args []string) {
	fs := flag.NewFlagSet("lanroom-hub sync", flag.ExitOnError)
	serverURL := fs.String("server", "http://127.0.0.1:8080", "LanRoom Hub base URL (e.g. https://<YOUR_HUB_HOST>:8443)")
	roomID := fs.String("room", "home", "Target Room ID")
	password := fs.String("password", "", "Room password (only needed on first pairing)")
	deviceName := fs.String("device-name", "", "Human-readable device name")
	syncDir := fs.String("sync-dir", "./lanroom_sync", "Local directory for auto-decrypted room files")
	uploadFile := fs.String("upload", "", "Optional file path to E2EE-encrypt and upload immediately")
	allowHTTP := fs.Bool("allow-http-lan", false, "Allow HTTP pairing on a trusted LAN")
	maxMB := fs.Int64("max-mb", 500, "Maximum file size (MB) for automatic background sync")
	_ = fs.Parse(args)

	u, err := url.Parse(*serverURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		log.Fatal("invalid Hub URL")
	}
	if u.Scheme == "http" && !*allowHTTP && !net.ParseIP(u.Hostname()).IsLoopback() && u.Hostname() != "localhost" {
		log.Fatal("remote sync requires HTTPS or explicit --allow-http-lan")
	}
	client, err := syncclient.NewClient(syncclient.Config{
		ServerURL:        *serverURL,
		RoomID:           *roomID,
		Password:         *password,
		DeviceName:       *deviceName,
		SyncDir:          *syncDir,
		AutoSyncMaxBytes: (*maxMB) * 1024 * 1024,
	})
	if err != nil {
		log.Fatalf("[sync] init client: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *uploadFile != "" {
		if err := client.Authenticate(ctx); err != nil {
			log.Fatalf("[sync] authenticate failed: %v", err)
		}
		item, err := client.UploadFile(ctx, *uploadFile, 4)
		if err != nil {
			log.Fatalf("[sync] upload failed: %v", err)
		}
		fmt.Printf("Uploaded E2EE %q (%d ciphertext bytes, BLAKE3=%s) -> item_id=%s\n",
			filepath.Base(*uploadFile), item.SizeBytes, item.Blake3Hash, item.ItemID)
		return
	}

	if err := client.RunLoop(ctx); err != nil {
		log.Fatalf("[sync] stopped with error: %v", err)
	}
}

func runDiscoverCLI(args []string) {
	fs := flag.NewFlagSet("lanroom-hub discover", flag.ExitOnError)
	timeout := fs.Duration("timeout", 3*time.Second, "mDNS scan duration")
	_ = fs.Parse(args)

	hubs, err := discovery.DiscoverHubs(context.Background(), *timeout)
	if err != nil {
		log.Fatalf("discover failed: %v", err)
	}
	if len(hubs) == 0 {
		fmt.Println("No LanRoom Hubs found via mDNS (if on AP-isolated Wi-Fi, connect via direct IP:Port).")
		return
	}
	for _, h := range hubs {
		fmt.Printf("- Hub %s | IPs=%v | %s port=%d\n", h.ServerID, h.IPs, h.Scheme, h.HTTPPort)
	}
}

func printStartupBanner(headless bool, serverID, pubKeyHex string, httpPort int, lanIPs []net.IP, scheme string) {
	mode := "Zero-CA E2EE Hub + Embedded PWA"
	if headless {
		mode = "Headless Zero-CA E2EE Hub"
	}
	fmt.Println("============================================================")
	fmt.Printf("  LanRoom v%s (%s)\n", appVersion, mode)
	fmt.Printf("  Server ID   : %s\n", serverID)
	if len(pubKeyHex) >= 16 {
		fmt.Printf("  X25519 Key  : %s...%s\n", pubKeyHex[:12], pubKeyHex[len(pubKeyHex)-12:])
	}
	fmt.Printf("  Local Web   : %s://localhost:%d\n", scheme, httpPort)
	for _, ip := range lanIPs {
		fmt.Printf("  LAN Web     : %s://%s:%d\n", scheme, ip.String(), httpPort)
	}
	if !headless {
		fmt.Printf("  Transport   : %s (HTTP cannot authenticate the Hub)\n", scheme)
	}
	fmt.Println("============================================================")
}

func loadOrCreateServerID(path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil {
		s := strings.TrimSpace(string(b))
		if len(s) >= 8 {
			return s, nil
		}
	}
	id, err := crypto.RandomHex(12)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(id+"\n"), 0o644); err != nil {
		return "", err
	}
	return id, nil
}

func loadOrCreateBytes(path string, n int) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil && len(b) == n {
		return b, nil
	}
	hexStr, err := crypto.RandomHex(n)
	if err != nil {
		return nil, err
	}
	raw := []byte(hexStr)[:n]
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, err
	}
	return raw, nil
}
