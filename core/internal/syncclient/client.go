package syncclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"lukechampine.com/blake3"

	"lanroom/core/internal/api"
	"lanroom/core/internal/auth"
	"lanroom/core/internal/crypto"
	"lanroom/core/internal/storage"
)

var (
	ErrServerIdentityChanged = errors.New("SECURITY ALERT: Hub server_id changed (possible rogue hotspot)")
	ErrRoomDestroyed         = errors.New("room has been destroyed")
)

const plainChunkSize = 4 * 1024 * 1024 // 4 MB plaintext per chunk

type fileEncMetaOuter = crypto.FileEnvelope

type fileEncMetaInner struct {
	FileKey  string `json:"file_key"`
	Filename string `json:"filename"`
	MimeType string `json:"mime_type"`
	OrigSize int64  `json:"orig_size"`
}

// ClientState is persisted locally (0600 permissions, no plaintext password) to enable zero-CA E2EE reconnect.
type ClientState struct {
	ServerURL    string `json:"server_url"`
	ServerID     string `json:"server_id"`
	RoomID       string `json:"room_id"`
	DeviceID     string `json:"device_id"`
	DeviceSecret string `json:"device_secret"`
	RoomKeyHex   string `json:"room_key_hex"` // Derived locally; never sent to Hub
	DeviceName   string `json:"device_name"`
	LastCursor   int64  `json:"last_cursor"`
}

// Config configures the desktop/CLI synchronization client.
type Config struct {
	ServerURL        string
	RoomID           string
	Password         string // Only used on initial pairing; never written to disk
	DeviceName       string
	SyncDir          string
	StateFile        string
	AutoSyncMaxBytes int64 // Default 500 MB
}

// Client implements X25519 encrypted auth, per-request HMAC signing, and streaming ChaCha20-Poly1305 E2EE file sync.
type Client struct {
	cfg           Config
	mu            sync.Mutex
	state         ClientState
	sessionJWT    string
	sessionMACKey string
	saveFileMu    sync.Mutex
	httpClient    *http.Client
}

func NewClient(cfg Config) (*Client, error) {
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	if cfg.AutoSyncMaxBytes <= 0 {
		cfg.AutoSyncMaxBytes = 500 * 1024 * 1024
	}
	if cfg.DeviceName == "" {
		hn, _ := os.Hostname()
		if hn == "" {
			hn = "LanRoom-Desktop"
		}
		cfg.DeviceName = hn
	}
	if cfg.SyncDir != "" {
		if err := os.MkdirAll(cfg.SyncDir, 0o755); err != nil {
			return nil, err
		}
		if cfg.StateFile == "" {
			cfg.StateFile = filepath.Join(cfg.SyncDir, ".lanroom_state.json")
		}
	}

	c := &Client{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 60 * time.Second},
	}
	_ = c.loadState()
	return c, nil
}

func (c *Client) State() ClientState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// Authenticate runs X25519-encrypted Challenge-Response reconnect if already paired, or initial X25519 Join.
func (c *Client) Authenticate(ctx context.Context) error {
	c.mu.Lock()
	hasCreds := c.state.DeviceID != "" && c.state.DeviceSecret != "" && c.state.RoomKeyHex != ""
	c.mu.Unlock()

	if hasCreds {
		return c.Reconnect(ctx)
	}
	return c.Join(ctx)
}

func (c *Client) fetchServerPubKey(ctx context.Context) (serverID, serverPubHex string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.ServerURL+"/api/info", nil)
	if err != nil {
		return "", "", err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", readAPIError(resp)
	}
	var info struct {
		ServerID        string `json:"server_id"`
		ServerPublicKey string `json:"server_public_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return "", "", err
	}
	if info.ServerPublicKey == "" {
		return "", "", errors.New("hub missing server_public_key")
	}
	return info.ServerID, info.ServerPublicKey, nil
}

// Join performs X25519-encrypted room pairing using a derived AuthToken and derives the local RoomMasterKey.
func (c *Client) Join(ctx context.Context) error {
	if c.cfg.Password == "" {
		return errors.New("password required for first-time room join")
	}
	_, srvPubHex, err := c.fetchServerPubKey(ctx)
	if err != nil {
		return err
	}

	cliPubHex, envKey, err := crypto.ClientEphemeralX25519(srvPubHex)
	if err != nil {
		return err
	}

	authTok := crypto.DeriveAuthToken(c.cfg.RoomID, c.cfg.Password)
	reqEnv, err := crypto.SealEnvelope(envKey, cliPubHex, "lanroom-join-req", map[string]any{
		"room_id":     c.cfg.RoomID,
		"auth_token":  authTok,
		"device_name": c.cfg.DeviceName,
		"platform":    runtimePlatform(),
	})
	if err != nil {
		return err
	}

	body, _ := json.Marshal(reqEnv)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.ServerURL+"/api/auth/join", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return readAPIError(resp)
	}

	var respEnv crypto.EncryptedEnvelope
	if err := json.NewDecoder(resp.Body).Decode(&respEnv); err != nil {
		return err
	}

	var res struct {
		ServerID      string       `json:"server_id"`
		Room          storage.Room `json:"room"`
		DeviceID      string       `json:"device_id"`
		DeviceSecret  string       `json:"device_secret"`
		SessionJWT    string       `json:"session_jwt"`
		SessionMACKey string       `json:"session_mac_key"`
	}
	if err := crypto.OpenEnvelope(envKey, &respEnv, "lanroom-join-resp", &res); err != nil {
		return err
	}

	roomKey := crypto.DeriveRoomMasterKey(c.cfg.Password, res.Room.E2EESalt)

	c.mu.Lock()
	c.state.ServerURL = c.cfg.ServerURL
	c.state.ServerID = res.ServerID
	c.state.RoomID = c.cfg.RoomID
	c.state.DeviceID = res.DeviceID
	c.state.DeviceSecret = res.DeviceSecret
	c.state.RoomKeyHex = hex.EncodeToString(roomKey)
	c.state.DeviceName = c.cfg.DeviceName
	c.sessionJWT = res.SessionJWT
	c.sessionMACKey = res.SessionMACKey
	c.mu.Unlock()

	c.cfg.Password = ""
	return c.saveState()
}

// Reconnect performs X25519-encrypted HMAC-SHA256 Challenge-Response authentication.
func (c *Client) Reconnect(ctx context.Context) error {
	c.mu.Lock()
	devID := c.state.DeviceID
	devSecret := c.state.DeviceSecret
	savedServerID := c.state.ServerID
	c.mu.Unlock()

	chURL := fmt.Sprintf("%s/api/auth/challenge?device_id=%s", c.cfg.ServerURL, url.QueryEscape(devID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, chURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return readAPIError(resp)
	}

	var chRes struct {
		ServerID        string `json:"server_id"`
		ServerPublicKey string `json:"server_public_key"`
		Challenge       string `json:"challenge"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&chRes); err != nil {
		return err
	}
	if savedServerID != "" && chRes.ServerID != "" && savedServerID != chRes.ServerID {
		return fmt.Errorf("%w: %s -> %s", ErrServerIdentityChanged, savedServerID, chRes.ServerID)
	}

	cliPubHex, envKey, err := crypto.ClientEphemeralX25519(chRes.ServerPublicKey)
	if err != nil {
		return err
	}

	sig := crypto.ComputeHMACSHA256(chRes.Challenge, devSecret)
	reqEnv, err := crypto.SealEnvelope(envKey, cliPubHex, "lanroom-reconnect-req", map[string]string{
		"device_id": devID,
		"challenge": chRes.Challenge,
		"signature": sig,
	})
	if err != nil {
		return err
	}

	recBody, _ := json.Marshal(reqEnv)
	recReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.ServerURL+"/api/auth/reconnect", bytes.NewReader(recBody))
	if err != nil {
		return err
	}
	recReq.Header.Set("Content-Type", "application/json")

	recResp, err := c.httpClient.Do(recReq)
	if err != nil {
		return err
	}
	defer recResp.Body.Close()
	if recResp.StatusCode == http.StatusNotFound {
		c.PurgeState()
		return ErrRoomDestroyed
	}
	if recResp.StatusCode != http.StatusOK {
		return readAPIError(recResp)
	}

	var respEnv crypto.EncryptedEnvelope
	if err := json.NewDecoder(recResp.Body).Decode(&respEnv); err != nil {
		return err
	}
	var authOut struct {
		SessionJWT    string `json:"session_jwt"`
		SessionMACKey string `json:"session_mac_key"`
	}
	if err := crypto.OpenEnvelope(envKey, &respEnv, "lanroom-reconnect-resp", &authOut); err != nil {
		return err
	}

	c.mu.Lock()
	c.sessionJWT = authOut.SessionJWT
	c.sessionMACKey = authOut.SessionMACKey
	c.mu.Unlock()
	return nil
}

func (c *Client) signRequest(req *http.Request, body []byte) {
	c.mu.Lock()
	jwt := c.sessionJWT
	macKey := c.sessionMACKey
	c.mu.Unlock()

	tsStr := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonce, _ := crypto.RandomHex(12)
	digest := auth.BodyDigest(body)
	req.Header.Set(auth.DigestHeader, digest)
	msg := auth.BuildRequestSigPayload(req.Method, req.URL.RequestURI(), tsStr, nonce, digest)
	sig := crypto.ComputeHMACSHA256(msg, macKey)

	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("X-LanRoom-Ts", tsStr)
	req.Header.Set("X-LanRoom-Nonce", nonce)
	req.Header.Set("X-LanRoom-Sig", sig)
}

// SessionCredentials returns the active (sessionJWT, sessionMACKey) for testing or custom signed requests.
func (c *Client) SessionCredentials() (string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionJWT, c.sessionMACKey
}

// PurgeState deletes persisted client pairing state & E2EE key when a room is destroyed.
func (c *Client) PurgeState() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state = ClientState{}
	c.sessionJWT = ""
	c.sessionMACKey = ""
	if c.cfg.StateFile != "" {
		_ = os.Remove(c.cfg.StateFile)
	}
}

// CatchUp fetches items created since state.LastCursor and auto-downloads/decrypts eligible new files.
func (c *Client) CatchUp(ctx context.Context) (int, error) {
	c.mu.Lock()
	roomID := c.state.RoomID
	if roomID == "" {
		roomID = c.cfg.RoomID
	}
	cursor := c.state.LastCursor
	c.mu.Unlock()

	u := fmt.Sprintf("%s/api/rooms/%s/items?since=%d&limit=200", c.cfg.ServerURL, url.PathEscape(roomID), cursor)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	c.signRequest(req, nil)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		c.PurgeState()
		return 0, ErrRoomDestroyed
	}
	if resp.StatusCode != http.StatusOK {
		return 0, readAPIError(resp)
	}

	var out struct {
		Items []storage.Item `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return 0, err
	}

	synced := 0
	for _, it := range out.Items {
		if err := c.handleIncomingItem(ctx, it); err == nil {
			synced++
		}
		c.advanceCursor(it.CreatedAt)
	}
	return synced, nil
}

// SyncItem downloads an E2EE binary item via Ticket, verifies BLAKE3 of ciphertext, decrypts chunks with ChaCha20-Poly1305, and saves plaintext.
func (c *Client) SyncItem(ctx context.Context, it storage.Item) (string, error) {
	if c.cfg.SyncDir == "" {
		return "", errors.New("SyncDir is not configured")
	}
	if it.SizeBytes < 0 || it.SizeBytes > c.cfg.AutoSyncMaxBytes || !crypto.ValidFileEnvelope(it.EncMeta, plainChunkSize+crypto.AuthTagSize, it.SizeBytes) {
		return "", errors.New("invalid encrypted file envelope or sync size")
	}
	tmpDir, err := os.MkdirTemp(c.cfg.SyncDir, ".lanroom-tmp-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)
	// 1. Obtain 30s one-time ticket
	tkReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%s/api/items/%s/ticket", c.cfg.ServerURL, url.PathEscape(it.ItemID)), nil)
	if err != nil {
		return "", err
	}
	c.signRequest(tkReq, nil)

	tkResp, err := c.httpClient.Do(tkReq)
	if err != nil {
		return "", err
	}
	defer tkResp.Body.Close()
	if tkResp.StatusCode != http.StatusOK {
		return "", readAPIError(tkResp)
	}
	var tk struct {
		DownloadURL string `json:"download_url"`
	}
	if err := json.NewDecoder(tkResp.Body).Decode(&tk); err != nil {
		return "", err
	}

	// 2. Download ciphertext to temp .enc file (supports HTTP Range resume)
	encPartPath := filepath.Join(tmpDir, "ciphertext")
	defer os.Remove(encPartPath)

	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.ServerURL+tk.DownloadURL, nil)
	if err != nil {
		return "", err
	}
	dlResp, err := c.httpClient.Do(dlReq)
	if err != nil {
		return "", err
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		return "", readAPIError(dlResp)
	}

	ef, err := os.OpenFile(encPartPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	buf := make([]byte, 128*1024)
	n, copyErr := io.CopyBuffer(ef, io.LimitReader(dlResp.Body, it.SizeBytes+1), buf)
	closeErr := ef.Close()
	if closeErr != nil {
		return "", closeErr
	}
	if n != it.SizeBytes {
		return "", errors.New("ciphertext length mismatch")
	}
	if copyErr != nil {
		return "", copyErr
	}

	{
		gotHash, _, hErr := crypto.FileBLAKE3(encPartPath)
		if hErr != nil || !strings.EqualFold(gotHash, it.Blake3Hash) {
			return "", fmt.Errorf("downloaded ciphertext BLAKE3 mismatch")
		}
	}

	// 3. Decrypt E2EE chunks into plaintext .dec file
	c.mu.Lock()
	roomKeyHex := c.state.RoomKeyHex
	roomID := c.state.RoomID
	c.mu.Unlock()
	roomKey, _ := hex.DecodeString(roomKeyHex)

	plainPartPath := filepath.Join(tmpDir, "plaintext")

	var outer fileEncMetaOuter
	if err := json.Unmarshal([]byte(it.EncMeta), &outer); err != nil {
		return "", fmt.Errorf("parse enc_meta: %w", err)
	}
	metaNonce, err := hex.DecodeString(outer.MetaNonce)
	if err != nil {
		return "", err
	}
	wrappedBytes, err := base64.StdEncoding.DecodeString(outer.WrappedMeta)
	if err != nil {
		return "", err
	}
	innerPlain, err := crypto.OpenChaCha20Poly1305(roomKey, metaNonce, wrappedBytes, []byte("lanroom-filemeta-v1:"+roomID))
	if err != nil {
		return "", fmt.Errorf("decrypt file metadata failed: %w", err)
	}
	var inner fileEncMetaInner
	if err := json.Unmarshal(innerPlain, &inner); err != nil {
		return "", err
	}
	realFilename := storage.SanitizeFilename(inner.Filename)
	if !filepath.IsLocal(realFilename) || strings.Contains(realFilename, ":") || strings.HasPrefix(strings.ToLower(realFilename), ".lanroom") {
		return "", errors.New("unsafe sync filename")
	}
	if inner.OrigSize < 0 || inner.OrigSize > it.SizeBytes || inner.OrigSize+((inner.OrigSize+plainChunkSize-1)/plainChunkSize)*crypto.AuthTagSize != it.SizeBytes {
		return "", errors.New("authenticated file size mismatch")
	}
	fileKey, err := hex.DecodeString(inner.FileKey)
	if err != nil || len(fileKey) != 32 {
		return "", errors.New("invalid file key")
	}
	baseNonce8, err := hex.DecodeString(outer.BaseNonce)
	if err != nil {
		return "", err
	}

	inF, err := os.Open(encPartPath)
	if err != nil {
		return "", err
	}
	outF, err := os.OpenFile(plainPartPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = inF.Close()
		return "", err
	}

	chunkBuf := make([]byte, plainChunkSize+crypto.AuthTagSize)
	idx := 0
	for {
		n, rErr := io.ReadFull(inF, chunkBuf)
		if n > 0 {
			plainChunk, decErr := crypto.OpenChaCha20Poly1305(
				fileKey,
				crypto.BuildChunkNonce(baseNonce8, idx),
				chunkBuf[:n],
				crypto.BuildChunkAAD(idx),
			)
			if decErr != nil {
				_ = inF.Close()
				_ = outF.Close()
				_ = os.Remove(plainPartPath)
				return "", fmt.Errorf("decrypt chunk %d failed: %w", idx, decErr)
			}
			if _, wErr := outF.Write(plainChunk); wErr != nil {
				_ = inF.Close()
				_ = outF.Close()
				_ = os.Remove(plainPartPath)
				return "", wErr
			}
			idx++
		}
		if rErr == io.EOF || rErr == io.ErrUnexpectedEOF {
			break
		}
		if rErr != nil {
			_ = inF.Close()
			_ = outF.Close()
			_ = os.Remove(plainPartPath)
			return "", rErr
		}
	}
	_ = inF.Close()
	if err := outF.Close(); err != nil {
		return "", err
	}

	c.saveFileMu.Lock()
	defer c.saveFileMu.Unlock()
	finalPath := uniqueDestPath(c.cfg.SyncDir, realFilename)
	if err := os.Rename(plainPartPath, finalPath); err != nil {
		return "", err
	}
	return finalPath, nil
}

// UploadFile encrypts a local file end-to-end (metadata + 4MB chunks) with ChaCha20-Poly1305 and uploads concurrently.
func (c *Client) UploadFile(ctx context.Context, localPath string, concurrency int) (*storage.Item, error) {
	st, err := os.Stat(localPath)
	if err != nil {
		return nil, err
	}
	origSize := st.Size()
	mimeType := mime.TypeByExtension(filepath.Ext(localPath))
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}

	c.mu.Lock()
	roomID := c.state.RoomID
	if roomID == "" {
		roomID = c.cfg.RoomID
	}
	roomKeyHex := c.state.RoomKeyHex
	c.mu.Unlock()

	roomKey, err := hex.DecodeString(roomKeyHex)
	if err != nil || len(roomKey) != 32 {
		return nil, errors.New("missing E2EE room key; authenticate first")
	}

	fileKey := make([]byte, 32)
	baseNonce8 := make([]byte, 8)
	metaNonce12 := make([]byte, 12)
	_, _ = rand.Read(fileKey)
	_, _ = rand.Read(baseNonce8)
	_, _ = rand.Read(metaNonce12)

	innerBytes, _ := json.Marshal(fileEncMetaInner{
		FileKey:  hex.EncodeToString(fileKey),
		Filename: filepath.Base(localPath),
		MimeType: mimeType,
		OrigSize: origSize,
	})
	wrappedMeta, err := crypto.SealChaCha20Poly1305(roomKey, metaNonce12, innerBytes, []byte("lanroom-filemeta-v1:"+roomID))
	if err != nil {
		return nil, err
	}

	encChunkSize := int64(plainChunkSize + crypto.AuthTagSize)
	totalChunks := 0
	var encTotalSize int64
	if origSize > 0 {
		totalChunks = int((origSize + plainChunkSize - 1) / plainChunkSize)
		encTotalSize = origSize + int64(totalChunks)*crypto.AuthTagSize
	}

	outerBytes, _ := json.Marshal(fileEncMetaOuter{
		V:              1,
		Alg:            "chacha20-poly1305",
		Kind:           "file",
		PlainChunkSize: plainChunkSize,
		EncChunkSize:   encChunkSize,
		BaseNonce:      hex.EncodeToString(baseNonce8),
		MetaNonce:      hex.EncodeToString(metaNonce12),
		WrappedMeta:    base64.StdEncoding.EncodeToString(wrappedMeta),
	})

	initBody, _ := json.Marshal(map[string]any{
		"filename":   "encrypted.bin",
		"mime_type":  "application/octet-stream",
		"total_size": encTotalSize,
		"chunk_size": encChunkSize,
		"enc_meta":   string(outerBytes),
	})
	initReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%s/api/rooms/%s/uploads/init", c.cfg.ServerURL, url.PathEscape(roomID)),
		bytes.NewReader(initBody))
	if err != nil {
		return nil, err
	}
	c.signRequest(initReq, initBody)
	initReq.Header.Set("Content-Type", "application/json")

	initResp, err := c.httpClient.Do(initReq)
	if err != nil {
		return nil, err
	}
	defer initResp.Body.Close()
	if initResp.StatusCode != http.StatusOK {
		return nil, readAPIError(initResp)
	}

	var sess storage.UploadSession
	if err := json.NewDecoder(initResp.Body).Decode(&sess); err != nil {
		return nil, err
	}

	if concurrency <= 0 {
		concurrency = 4
	}
	type chunkTask struct {
		idx  int
		data []byte
	}
	tasks := make(chan chunkTask, concurrency)
	errCh := make(chan error, concurrency+1)

	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range tasks {
				putURL := fmt.Sprintf("%s/api/uploads/%s/chunks/%d", c.cfg.ServerURL, url.PathEscape(sess.UploadID), t.idx)
				putReq, rErr := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(t.data))
				if rErr != nil {
					errCh <- rErr
					return
				}
				putReq.ContentLength = int64(len(t.data))
				c.signRequest(putReq, t.data)
				putReq.Header.Set("Content-Type", "application/octet-stream")

				putResp, pErr := c.httpClient.Do(putReq)
				if pErr != nil {
					errCh <- pErr
					return
				}
				if putResp.StatusCode != http.StatusOK {
					errCh <- readAPIError(putResp)
					_ = putResp.Body.Close()
					return
				}
				_ = putResp.Body.Close()
			}
		}()
	}

	b3Hasher := blake3.New(32, nil)
	srcF, err := os.Open(localPath)
	if err != nil {
		close(tasks)
		return nil, err
	}
	plainBuf := make([]byte, plainChunkSize)
	for idx := 0; idx < totalChunks; idx++ {
		wantLen := plainChunkSize
		if idx == totalChunks-1 {
			wantLen = int(origSize - int64(idx)*plainChunkSize)
		}
		if _, rErr := io.ReadFull(srcF, plainBuf[:wantLen]); rErr != nil {
			_ = srcF.Close()
			close(tasks)
			return nil, rErr
		}
		encChunk, sErr := crypto.SealChaCha20Poly1305(
			fileKey,
			crypto.BuildChunkNonce(baseNonce8, idx),
			plainBuf[:wantLen],
			crypto.BuildChunkAAD(idx),
		)
		if sErr != nil {
			_ = srcF.Close()
			close(tasks)
			return nil, sErr
		}
		_, _ = b3Hasher.Write(encChunk)
		select {
		case tasks <- chunkTask{idx: idx, data: encChunk}:
		case err := <-errCh:
			srcF.Close()
			close(tasks)
			wg.Wait()
			return nil, err
		}
	}
	_ = srcF.Close()
	close(tasks)
	wg.Wait()
	close(errCh)
	if upErr := <-errCh; upErr != nil {
		return nil, upErr
	}

	cipherBlake3 := hex.EncodeToString(b3Hasher.Sum(nil))
	compBody, _ := json.Marshal(map[string]string{"expected_blake3": cipherBlake3})
	compReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("%s/api/uploads/%s/complete", c.cfg.ServerURL, url.PathEscape(sess.UploadID)),
		bytes.NewReader(compBody))
	if err != nil {
		return nil, err
	}
	c.signRequest(compReq, compBody)
	compReq.Header.Set("Content-Type", "application/json")

	compResp, err := c.httpClient.Do(compReq)
	if err != nil {
		return nil, err
	}
	defer compResp.Body.Close()
	if compResp.StatusCode != http.StatusCreated {
		return nil, readAPIError(compResp)
	}

	var item storage.Item
	if err := json.NewDecoder(compResp.Body).Decode(&item); err != nil {
		return nil, err
	}
	return &item, nil
}

// RunLoop continuously maintains authentication, WebSocket room subscription, and auto-sync to SyncDir.
func (c *Client) RunLoop(ctx context.Context) error {
	backoff := 2 * time.Second
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		if err := c.Authenticate(ctx); err != nil {
			if errors.Is(err, ErrServerIdentityChanged) || errors.Is(err, ErrRoomDestroyed) {
				return err
			}
			log.Printf("[sync] auth failed (%v), retrying in %v", err, backoff)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			if backoff < 30*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 2 * time.Second

		if n, err := c.CatchUp(ctx); err == nil && n > 0 {
			log.Printf("[sync] incrementally synced & decrypted %d item(s)", n)
		} else if errors.Is(err, ErrRoomDestroyed) {
			return err
		}

		if err := c.listenWS(ctx); err != nil && ctx.Err() == nil {
			if errors.Is(err, ErrRoomDestroyed) {
				return err
			}
			log.Printf("[sync] websocket disconnected (%v), reconnecting...", err)
			time.Sleep(2 * time.Second)
		}
	}
}

func (c *Client) listenWS(ctx context.Context) error {
	c.mu.Lock()
	roomID := c.state.RoomID
	jwt := c.sessionJWT
	macKey := c.sessionMACKey
	c.mu.Unlock()

	wsPath := fmt.Sprintf("/api/rooms/%s/ws", url.PathEscape(roomID))
	tsStr := strconv.FormatInt(time.Now().UnixMilli(), 10)
	nonce, _ := crypto.RandomHex(12)
	sig := crypto.ComputeHMACSHA256(auth.BuildRequestSigPayload(http.MethodGet, wsPath, tsStr, nonce, auth.BodyDigest(nil)), macKey)

	wsScheme := "ws://"
	rest := strings.TrimPrefix(c.cfg.ServerURL, "http://")
	if strings.HasPrefix(c.cfg.ServerURL, "https://") {
		wsScheme = "wss://"
		rest = strings.TrimPrefix(c.cfg.ServerURL, "https://")
	}
	wsURL := fmt.Sprintf("%s%s%s?token=%s&ts=%s&nonce=%s&sig=%s",
		wsScheme, rest, wsPath,
		url.QueryEscape(jwt), url.QueryEscape(tsStr), url.QueryEscape(nonce), url.QueryEscape(sig))

	dialer := websocket.Dialer{HandshakeTimeout: 10 * time.Second}
	conn, _, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return err
	}
	defer conn.Close()

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	log.Printf("[sync] connected to E2EE room %q real-time stream -> %s", roomID, c.cfg.SyncDir)

	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		var evt struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal(raw, &evt); err != nil {
			continue
		}
		switch evt.Type {
		case "item_added":
			var it storage.Item
			if err := json.Unmarshal(evt.Payload, &it); err == nil {
				if err := c.handleIncomingItem(ctx, it); err == nil {
					c.advanceCursor(it.CreatedAt)
				}
			}
		case "room_destroyed":
			c.PurgeState()
			return ErrRoomDestroyed
		case "revoked":
			return errors.New("device credential revoked by room owner")
		}
	}
}

func (c *Client) handleIncomingItem(ctx context.Context, it storage.Item) error {
	c.mu.Lock()
	selfID := c.state.DeviceID
	c.mu.Unlock()

	if it.DeviceID == selfID {
		return nil
	}
	if it.ItemType != "file" && it.ItemType != "image" {
		return nil
	}
	if it.SizeBytes > c.cfg.AutoSyncMaxBytes {
		log.Printf("[sync] skipping item %s (%d bytes > auto_sync_max_bytes)", it.ItemID, it.SizeBytes)
		return nil
	}
	if c.cfg.SyncDir == "" {
		return nil
	}
	dest, err := c.SyncItem(ctx, it)
	if err != nil {
		log.Printf("[sync] failed downloading/decrypting item %s: %v", it.ItemID, err)
		return err
	}
	log.Printf("[sync] decrypted & saved -> %s", dest)
	return nil
}

func (c *Client) advanceCursor(ts int64) {
	c.mu.Lock()
	if ts > c.state.LastCursor {
		c.state.LastCursor = ts
		_ = c.saveStateLocked()
	}
	c.mu.Unlock()
}

func (c *Client) loadState() error {
	if c.cfg.StateFile == "" {
		return nil
	}
	data, err := os.ReadFile(c.cfg.StateFile)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return json.Unmarshal(data, &c.state)
}

func (c *Client) saveState() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.saveStateLocked()
}

func (c *Client) saveStateLocked() error {
	if c.cfg.StateFile == "" {
		return nil
	}
	data, err := json.MarshalIndent(c.state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(c.cfg.StateFile, data, 0o600)
}

func uniqueDestPath(dir, filename string) string {
	cand := filepath.Join(dir, filename)
	if _, err := os.Stat(cand); os.IsNotExist(err) {
		return cand
	}
	ext := filepath.Ext(filename)
	stem := strings.TrimSuffix(filename, ext)
	for i := 1; i < 10000; i++ {
		cand = filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return filepath.Join(dir, fmt.Sprintf("%d_%s", time.Now().UnixNano(), filename))
}

func readAPIError(resp *http.Response) error {
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if msg, ok := body["error"].(string); ok && msg != "" {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	return fmt.Errorf("HTTP %d", resp.StatusCode)
}

func runtimePlatform() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	case "linux":
		return "linux"
	default:
		return "web"
	}
}

var _ = api.WSEvent{}
