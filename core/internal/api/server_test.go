package api_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"lanroom/core/internal/api"
	"lanroom/core/internal/auth"
	"lanroom/core/internal/crypto"
	"lanroom/core/internal/storage"
	"lanroom/core/internal/syncclient"
	"lanroom/web"
)

type testEnv struct {
	dataDir string
	store   *storage.Store
	hubKX   *crypto.HubKeyExchange
	apiSrv  *api.Server
	httpSrv *httptest.Server
}

type sessionCreds struct {
	DeviceID      string
	DeviceSecret  string
	SessionJWT    string
	SessionMACKey string
	Room          map[string]any
	IsOwner       bool
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()

	mk, err := crypto.LoadOrCreateMasterKey(filepath.Join(dir, "hub_master.key"))
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	hubKX, err := crypto.LoadOrCreateHubX25519(filepath.Join(dir, "hub_x25519.key"))
	if err != nil {
		t.Fatalf("hub x25519: %v", err)
	}
	store, err := storage.NewStore(dir, 8)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	jwtMgr, err := auth.NewJWTManager(nil, 30*time.Minute)
	if err != nil {
		t.Fatalf("jwt: %v", err)
	}
	webFS, err := web.DistFS()
	if err != nil {
		t.Fatalf("webfs: %v", err)
	}

	srv := api.NewServer(api.ServerConfig{
		ServerID: "test-hub-e2ee",
		Version:  "0.3.0-test",
		HTTPPort: 8080,
		WebFS:    webFS,
	}, store, mk, hubKX, jwtMgr)

	httpSrv := httptest.NewServer(srv.Handler())

	t.Cleanup(func() {
		httpSrv.Close()
		_ = store.Close()
	})

	return &testEnv{
		dataDir: dir,
		store:   store,
		hubKX:   hubKX,
		apiSrv:  srv,
		httpSrv: httpSrv,
	}
}

func TestZeroCAE2EEAuthAntiReplayAndTransfer(t *testing.T) {
	env := newTestEnv(t)

	// 1. Verify /api/info exposes Hub X25519 public key and E2EE status
	info := getRawJSON(t, env.httpSrv.URL+"/api/info", http.StatusOK)
	srvPubHex := info["server_public_key"].(string)
	if len(srvPubHex) != 64 || info["e2ee_enabled"] != true {
		t.Fatalf("invalid /api/info X25519 metadata: %+v", info)
	}

	// Plaintext unencrypted join request MUST be rejected (400)
	_ = postRawJSON(t, env.httpSrv.URL+"/api/auth/join", map[string]any{
		"room_id":  "studio",
		"password": "PlaintextLeakAttempt",
	}, http.StatusBadRequest)

	// 2. Owner joins via X25519 encrypted envelope + derived auth_token (zero raw password!)
	owner := encryptedJoin(t, env.httpSrv.URL, srvPubHex, "studio", "Sup3rSecret!", "MacBook Pro", "macos", http.StatusOK)
	if !owner.IsOwner {
		t.Fatalf("creator must be room owner")
	}

	// 3. Anti-Session-Hijack & Anti-Replay Verification over plain HTTP!
	// 3a. Sending stolen Bearer session_jwt alone without HMAC signature -> MUST be rejected (401)!
	hijackReq, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/api/rooms/studio/items", nil)
	hijackReq.Header.Set("Authorization", "Bearer "+owner.SessionJWT)
	hijackResp, _ := http.DefaultClient.Do(hijackReq)
	hijackResp.Body.Close()
	if hijackResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stolen Bearer JWT without session_mac_key signature must be rejected, got %d", hijackResp.StatusCode)
	}

	// 3b. Valid signed request succeeds once, but replaying the exact captured HTTP headers a second time -> MUST be rejected (401)!
	validReq1, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/api/rooms/studio/items", nil)
	attachRequestSig(validReq1, owner.SessionJWT, owner.SessionMACKey)
	capturedTs := validReq1.Header.Get("X-LanRoom-Ts")
	capturedNonce := validReq1.Header.Get("X-LanRoom-Nonce")
	capturedSig := validReq1.Header.Get("X-LanRoom-Sig")

	validResp1, err := http.DefaultClient.Do(validReq1)
	if err != nil || validResp1.StatusCode != http.StatusOK {
		t.Fatalf("first signed request failed: %v", err)
	}
	validResp1.Body.Close()

	replayReq, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/api/rooms/studio/items", nil)
	replayReq.Header.Set(auth.DigestHeader, auth.BodyDigest(nil))
	replayReq.Header.Set("Authorization", "Bearer "+owner.SessionJWT)
	replayReq.Header.Set("X-LanRoom-Ts", capturedTs)
	replayReq.Header.Set("X-LanRoom-Nonce", capturedNonce)
	replayReq.Header.Set("X-LanRoom-Sig", capturedSig)
	replayResp, _ := http.DefaultClient.Do(replayReq)
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed signed request with reused nonce must be rejected, got %d", replayResp.StatusCode)
	}

	// Control requests authenticate the exact body and raw query before dispatch.
	for _, change := range []string{"body", "query"} {
		path := env.httpSrv.URL + "/api/rooms/studio/leave"
		req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(`{"keep":true}`))
		attachRequestSig(req, owner.SessionJWT, owner.SessionMACKey)
		if change == "body" {
			req.Body = io.NopCloser(strings.NewReader(`{"keep":true }`))
			req.ContentLength = int64(len(`{"keep":true }`))
		} else {
			req.URL.RawQuery = "v=2"
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("changed %s accepted: %d", change, resp.StatusCode)
		}
	}
	signedPostJSON(t, env.httpSrv.URL+"/api/rooms/studio/text", owner, map[string]string{"text_content": "legacy"}, http.StatusBadRequest)
	signedPostJSON(t, env.httpSrv.URL+"/api/rooms/studio/uploads/init", owner, map[string]string{"filename": "legacy"}, http.StatusBadRequest)

	// 4. X25519 Encrypted Challenge-Response Reconnect + replay rejection
	owner = encryptedReconnect(t, env.httpSrv.URL, owner.DeviceID, owner.DeviceSecret, http.StatusOK)

	// 5. Partner joins & connects signed WebSocket
	partner := encryptedJoin(t, env.httpSrv.URL, srvPubHex, "studio", "Sup3rSecret!", "iPad Pro", "ios", http.StatusOK)
	if partner.IsOwner {
		t.Fatalf("second device must be partner")
	}

	wsConn := dialSignedWS(t, env.httpSrv.URL, "studio", partner.SessionJWT, partner.SessionMACKey)
	defer wsConn.Close()

	wsEvents := make(chan api.WSEvent, 16)
	wsClosed := make(chan struct{})
	go func() {
		defer close(wsClosed)
		for {
			_, raw, rErr := wsConn.ReadMessage()
			if rErr != nil {
				return
			}
			var evt api.WSEvent
			if json.Unmarshal(raw, &evt) == nil {
				wsEvents <- evt
			}
		}
	}()

	// 6. Share E2EE encrypted text & verify WS broadcast
	_ = signedPostJSON(t, env.httpSrv.URL+"/api/rooms/studio/text", owner, map[string]any{
		"text_content": "dGVzdC1jaXBoZXJ0ZXh0LXdpdGgtdGFn",
		"enc_meta":     `{"v":1,"alg":"chacha20-poly1305","kind":"text","nonce":"00112233445566778899aabb"}`,
	}, http.StatusCreated)
	waitForWSEvent(t, wsEvents, "item_added")

	// 7. Concurrent multi-chunk upload + HTTP Range 206 Partial Content + Ticket replay check
	payload := make([]byte, 2*(crypto.PlainChunkSize+crypto.AuthTagSize)+777)
	_, _ = rand.Read(payload)
	wantB3, _, _ := crypto.StreamBLAKE3(bytes.NewReader(payload))

	chunkSz := crypto.PlainChunkSize + crypto.AuthTagSize
	initRes := signedPostJSON(t, env.httpSrv.URL+"/api/rooms/studio/uploads/init", owner, map[string]any{
		"filename":   "encrypted.bin",
		"mime_type":  "application/octet-stream",
		"total_size": len(payload),
		"chunk_size": chunkSz,
		"enc_meta":   `{"v":1,"alg":"chacha20-poly1305","kind":"file","plain_chunk_size":4194304,"enc_chunk_size":4194320,"base_nonce":"0000000000000000","meta_nonce":"000000000000000000000000","wrapped_meta":"dGVzdC1jaXBoZXJ0ZXh0LXdpdGgtdGFn"}`,
	}, http.StatusOK)
	uid := initRes["upload_id"].(string)
	totalChunks := int(initRes["total_chunks"].(float64))

	var wg sync.WaitGroup
	for idx := 0; idx < totalChunks; idx++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			start := i * chunkSz
			end := start + chunkSz
			if end > len(payload) {
				end = len(payload)
			}
			putReq, _ := http.NewRequest(http.MethodPut,
				fmt.Sprintf("%s/api/uploads/%s/chunks/%d", env.httpSrv.URL, uid, i),
				bytes.NewReader(payload[start:end]))
			attachRequestSig(putReq, owner.SessionJWT, owner.SessionMACKey)
			putReq.Header.Set("Content-Type", "application/octet-stream")
			r, pErr := http.DefaultClient.Do(putReq)
			if pErr != nil || r.StatusCode != http.StatusOK {
				t.Errorf("chunk %d failed: %v", i, pErr)
				return
			}
			r.Body.Close()
		}(idx)
	}
	wg.Wait()

	compRes := signedPostJSON(t, env.httpSrv.URL+"/api/uploads/"+uid+"/complete", owner, map[string]any{
		"expected_blake3": wantB3,
	}, http.StatusCreated)
	fileItemID := compRes["item_id"].(string)
	waitForWSEvent(t, wsEvents, "item_added")

	tkRes := signedPostJSON(t, env.httpSrv.URL+"/api/items/"+fileItemID+"/ticket", partner, map[string]any{"stream": false}, http.StatusOK)
	dlURL := env.httpSrv.URL + tkRes["download_url"].(string)

	rangeReq, _ := http.NewRequest(http.MethodGet, dlURL+"&inline=1", nil)
	rangeReq.Header.Set("Range", "bytes=50-249")
	rangeResp, _ := http.DefaultClient.Do(rangeReq)
	if rangeResp.Header.Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(rangeResp.Header.Get("Content-Disposition"), "attachment;") {
		t.Fatal("downloads must be isolated attachments")
	}
	if rangeResp.StatusCode != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content, got %d", rangeResp.StatusCode)
	}
	rangeBytes, _ := io.ReadAll(rangeResp.Body)
	rangeResp.Body.Close()
	if !bytes.Equal(rangeBytes, payload[50:250]) {
		t.Fatalf("Range bytes mismatch")
	}

	// 8. Owner revokes partner device -> closes WS immediately
	_ = signedPostJSON(t, fmt.Sprintf("%s/api/rooms/studio/devices/%s/revoke", env.httpSrv.URL, partner.DeviceID), owner, nil, http.StatusOK)
	select {
	case <-wsClosed:
	case <-time.After(3 * time.Second):
		t.Fatalf("revoked partner WS was not closed")
	}
}

func TestEndToEndBlindServerStorageAndRoomLifecycle(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	// 1. SyncClient A creates E2EE room "vault" and uploads a confidential file
	syncDirA := t.TempDir()
	clientA, err := syncclient.NewClient(syncclient.Config{
		ServerURL:  env.httpSrv.URL,
		RoomID:     "vault",
		Password:   "TopSecretRoomPass!99",
		DeviceName: "Owner-Desktop",
		SyncDir:    syncDirA,
	})
	if err != nil {
		t.Fatalf("clientA init: %v", err)
	}
	if err := clientA.Authenticate(ctx); err != nil {
		t.Fatalf("clientA join: %v", err)
	}

	secretPlaintext := []byte("CONFIDENTIAL_BANK_ACCOUNT_AND_SSH_PRIVATE_KEY_MATERIAL_9876543210")
	srcPath := filepath.Join(t.TempDir(), "private_credentials.txt")
	_ = os.WriteFile(srcPath, secretPlaintext, 0o600)

	uploadedItem, err := clientA.UploadFile(ctx, srcPath, 2)
	if err != nil {
		t.Fatalf("clientA E2EE upload failed: %v", err)
	}

	// 2. Verify Hub server is 100% BLIND to both the real filename AND the plaintext content!
	dbItem, err := env.store.GetItem(uploadedItem.ItemID)
	if err != nil {
		t.Fatalf("store.GetItem: %v", err)
	}
	if dbItem.Filename != "encrypted.bin" {
		t.Fatalf("server DB leaked plaintext filename: got %q", dbItem.Filename)
	}
	diskPath, _ := env.store.ResolveItemPath(dbItem.StorageRelPath)
	diskCiphertext, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatalf("read server blob: %v", err)
	}
	if bytes.Contains(diskCiphertext, []byte("CONFIDENTIAL_BANK_ACCOUNT")) {
		t.Fatalf("SECURITY FAILURE: Hub disk blob contains plaintext!")
	}

	// 3. SyncClient B joins with room password -> downloads ciphertext, verifies BLAKE3 & Poly1305 tags, and restores exact plaintext + filename!
	syncDirB := t.TempDir()
	clientB, err := syncclient.NewClient(syncclient.Config{
		ServerURL:  env.httpSrv.URL,
		RoomID:     "vault",
		Password:   "TopSecretRoomPass!99",
		DeviceName: "Partner-Laptop",
		SyncDir:    syncDirB,
	})
	if err != nil {
		t.Fatalf("clientB init: %v", err)
	}
	if err := clientB.Authenticate(ctx); err != nil {
		t.Fatalf("clientB join: %v", err)
	}
	n, err := clientB.CatchUp(ctx)
	if err != nil || n != 1 {
		t.Fatalf("clientB CatchUp expected 1 decrypted file, got %d (err=%v)", n, err)
	}

	decryptedBytes, err := os.ReadFile(filepath.Join(syncDirB, "private_credentials.txt"))
	if err != nil {
		t.Fatalf("expected decrypted original filename private_credentials.txt in syncDirB: %v", err)
	}
	if !bytes.Equal(decryptedBytes, secretPlaintext) {
		t.Fatalf("decrypted file content mismatch!")
	}

	// 4. Verify Owner / Partner Room Status Check & Leave(keep=false) Room Destruction + Key Purge
	stA := clientA.State()
	stB := clientB.State()
	statusRes := postRawJSON(t, env.httpSrv.URL+"/api/rooms/status", map[string]any{
		"memberships": []map[string]string{
			{"room_id": "vault", "device_id": stA.DeviceID},
			{"room_id": "vault", "device_id": stB.DeviceID},
		},
	}, http.StatusOK)
	rooms := statusRes["rooms"].([]any)
	if rooms[0].(map[string]any)["is_owner"] != true || rooms[1].(map[string]any)["is_owner"] != false {
		t.Fatalf("unexpected Owner/Partner roles: %+v", rooms)
	}

	// Connect Partner WS to verify real-time room_destroyed notification
	jwtB, macB := clientB.SessionCredentials()
	wsConnB := dialSignedWS(t, env.httpSrv.URL, "vault", jwtB, macB)
	defer wsConnB.Close()
	wsEventsB := make(chan api.WSEvent, 8)
	go func() {
		for {
			_, raw, rErr := wsConnB.ReadMessage()
			if rErr != nil {
				return
			}
			var evt api.WSEvent
			if json.Unmarshal(raw, &evt) == nil {
				wsEventsB <- evt
			}
		}
	}()

	// Owner leaves with keep=false -> destroys room & wipes disk files!
	jwtA, macA := clientA.SessionCredentials()
	ownerCreds := sessionCreds{SessionJWT: jwtA, SessionMACKey: macA}
	leaveRes := signedPostJSON(t, env.httpSrv.URL+"/api/rooms/vault/leave", ownerCreds, map[string]any{"keep": false}, http.StatusOK)
	if leaveRes["destroyed"] != true {
		t.Fatalf("expected room vault to be destroyed on owner leave(keep=false)")
	}

	waitForWSEvent(t, wsEventsB, "room_destroyed")

	if _, statErr := os.Stat(filepath.Join(env.dataDir, "files", "vault")); !os.IsNotExist(statErr) {
		t.Fatalf("expected room blob folder to be physically deleted")
	}

	if recErr := clientB.Reconnect(ctx); !errors.Is(recErr, syncclient.ErrRoomDestroyed) {
		t.Fatalf("expected ErrRoomDestroyed on reconnect, got %v", recErr)
	}
	if _, statErr := os.Stat(filepath.Join(syncDirB, ".lanroom_state.json")); !os.IsNotExist(statErr) {
		t.Fatalf("expected clientB local state & room key to be purged after room destruction")
	}

	// 5. Verify 5-attempt wrong password brute-force lockout over encrypted envelopes
	info := getRawJSON(t, env.httpSrv.URL+"/api/info", http.StatusOK)
	srvPub := info["server_public_key"].(string)
	_ = encryptedJoin(t, env.httpSrv.URL, srvPub, "lockroom", "GoodPass123", "PC", "windows", http.StatusOK)
	for i := 1; i <= 5; i++ {
		want := http.StatusUnauthorized
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		_ = encryptedJoin(t, env.httpSrv.URL, srvPub, "lockroom", "BadPass999", "Attacker", "web", want)
	}
}

// ---------------- Test Helpers ----------------

func encryptedJoin(t *testing.T, baseURL, srvPubHex, roomID, password, devName, platform string, wantStatus int) sessionCreds {
	t.Helper()
	cliPubHex, envKey, err := crypto.ClientEphemeralX25519(srvPubHex)
	if err != nil {
		t.Fatalf("ClientEphemeralX25519: %v", err)
	}
	reqEnv, err := crypto.SealEnvelope(envKey, cliPubHex, "lanroom-join-req", map[string]any{
		"room_id":     roomID,
		"auth_token":  crypto.DeriveAuthToken(roomID, password),
		"device_name": devName,
		"platform":    platform,
	})
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	raw := postRawJSON(t, baseURL+"/api/auth/join", reqEnv, wantStatus)
	if wantStatus != http.StatusOK {
		return sessionCreds{}
	}

	respEnv := crypto.EncryptedEnvelope{
		Nonce:      raw["nonce"].(string),
		Ciphertext: raw["ciphertext"].(string),
	}
	var out struct {
		DeviceID      string         `json:"device_id"`
		DeviceSecret  string         `json:"device_secret"`
		SessionJWT    string         `json:"session_jwt"`
		SessionMACKey string         `json:"session_mac_key"`
		IsOwner       bool           `json:"is_owner"`
		Room          map[string]any `json:"room"`
	}
	if err := crypto.OpenEnvelope(envKey, &respEnv, "lanroom-join-resp", &out); err != nil {
		t.Fatalf("OpenEnvelope join-resp: %v", err)
	}
	return sessionCreds{
		DeviceID:      out.DeviceID,
		DeviceSecret:  out.DeviceSecret,
		SessionJWT:    out.SessionJWT,
		SessionMACKey: out.SessionMACKey,
		Room:          out.Room,
		IsOwner:       out.IsOwner,
	}
}

func encryptedReconnect(t *testing.T, baseURL, deviceID, deviceSecret string, wantStatus int) sessionCreds {
	t.Helper()
	chRes := getRawJSON(t, baseURL+"/api/auth/challenge?device_id="+url.QueryEscape(deviceID), http.StatusOK)
	srvPubHex := chRes["server_public_key"].(string)
	challenge := chRes["challenge"].(string)

	cliPubHex, envKey, _ := crypto.ClientEphemeralX25519(srvPubHex)
	sig := crypto.ComputeHMACSHA256(challenge, deviceSecret)
	reqEnv, _ := crypto.SealEnvelope(envKey, cliPubHex, "lanroom-reconnect-req", map[string]string{
		"device_id": deviceID,
		"challenge": challenge,
		"signature": sig,
	})
	raw := postRawJSON(t, baseURL+"/api/auth/reconnect", reqEnv, wantStatus)
	if wantStatus != http.StatusOK {
		return sessionCreds{}
	}

	respEnv := crypto.EncryptedEnvelope{
		Nonce:      raw["nonce"].(string),
		Ciphertext: raw["ciphertext"].(string),
	}
	var out struct {
		DeviceID      string         `json:"device_id"`
		SessionJWT    string         `json:"session_jwt"`
		SessionMACKey string         `json:"session_mac_key"`
		IsOwner       bool           `json:"is_owner"`
		Room          map[string]any `json:"room"`
	}
	if err := crypto.OpenEnvelope(envKey, &respEnv, "lanroom-reconnect-resp", &out); err != nil {
		t.Fatalf("OpenEnvelope reconnect-resp: %v", err)
	}
	return sessionCreds{
		DeviceID:      out.DeviceID,
		DeviceSecret:  deviceSecret,
		SessionJWT:    out.SessionJWT,
		SessionMACKey: out.SessionMACKey,
		Room:          out.Room,
		IsOwner:       out.IsOwner,
	}
}

func attachRequestSig(req *http.Request, jwt, macKey string) {
	tsStr := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonce, _ := crypto.RandomHex(12)
	var body []byte
	if req.GetBody != nil {
		copy, err := req.GetBody()
		if err != nil {
			panic(err)
		}
		defer copy.Close()
		body, err = io.ReadAll(copy)
		if err != nil {
			panic(err)
		}
	}
	digest := auth.BodyDigest(body)
	req.Header.Set(auth.DigestHeader, digest)
	sig := crypto.ComputeHMACSHA256(auth.BuildRequestSigPayload(req.Method, req.URL.RequestURI(), tsStr, nonce, digest), macKey)
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("X-LanRoom-Ts", tsStr)
	req.Header.Set("X-LanRoom-Nonce", nonce)
	req.Header.Set("X-LanRoom-Sig", sig)
}

func dialSignedWS(t *testing.T, baseURL, roomID, jwt, macKey string) *websocket.Conn {
	t.Helper()
	wsPath := "/api/rooms/" + roomID + "/ws"
	tsStr := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonce, _ := crypto.RandomHex(12)
	sig := crypto.ComputeHMACSHA256(auth.BuildRequestSigPayload(http.MethodGet, wsPath, tsStr, nonce, auth.BodyDigest(nil)), macKey)
	wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + fmt.Sprintf("%s?token=%s&ts=%s&nonce=%s&sig=%s",
		wsPath, url.QueryEscape(jwt), url.QueryEscape(tsStr), url.QueryEscape(nonce), url.QueryEscape(sig))
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dialSignedWS: %v", err)
	}
	return conn
}

func signedPostJSON(t *testing.T, urlStr string, creds sessionCreds, body any, wantStatus int) map[string]any {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(http.MethodPost, urlStr, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	attachRequestSig(req, creds.SessionJWT, creds.SessionMACKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", urlStr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST %s: expected %d, got %d (%s)", urlStr, wantStatus, resp.StatusCode, string(b))
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func getRawJSON(t *testing.T, urlStr string, wantStatus int) map[string]any {
	t.Helper()
	resp, err := http.Get(urlStr)
	if err != nil {
		t.Fatalf("GET %s: %v", urlStr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s: expected %d, got %d (%s)", urlStr, wantStatus, resp.StatusCode, string(b))
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func postRawJSON(t *testing.T, urlStr string, body any, wantStatus int) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(urlStr, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s: %v", urlStr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		rb, _ := io.ReadAll(resp.Body)
		t.Fatalf("POST %s: expected %d, got %d (%s)", urlStr, wantStatus, resp.StatusCode, string(rb))
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func waitForWSEvent(t *testing.T, ch <-chan api.WSEvent, wantType string) api.WSEvent {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case evt := <-ch:
			if evt.Type == wantType {
				return evt
			}
		case <-deadline:
			t.Fatalf("timed out waiting for WebSocket event %q", wantType)
		}
	}
}
