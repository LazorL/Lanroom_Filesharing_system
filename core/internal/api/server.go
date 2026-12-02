package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"lanroom/core/internal/auth"
	"lanroom/core/internal/crypto"
	"lanroom/core/internal/discovery"
	"lanroom/core/internal/storage"
)

var validRoomIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{2,64}$`)

type contextKey string

const claimsContextKey contextKey = "session_claims"

// ServerConfig holds runtime configuration for the LanRoom HTTP API & PWA server.
type ServerConfig struct {
	ServerID  string
	Version   string
	LocalOnly bool
	HTTPPort  int
	WebFS     fs.FS
}

// Server wires together storage, auth, X25519 key exchange, WebSocket hub, and static PWA serving.
type Server struct {
	cfg       ServerConfig
	store     *storage.Store
	masterKey *crypto.MasterKey
	hubKX     *crypto.HubKeyExchange
	jwt       *auth.JWTManager
	ephemeral *auth.EphemeralStore
	limiter   *auth.AuthRateLimiter
	wsHub     *WSHub
	upgrader  websocket.Upgrader
	mux       *http.ServeMux
}

func NewServer(
	cfg ServerConfig,
	store *storage.Store,
	masterKey *crypto.MasterKey,
	hubKX *crypto.HubKeyExchange,
	jwtMgr *auth.JWTManager,
) *Server {
	if cfg.Version == "" {
		cfg.Version = "0.4.0"
	}
	s := &Server{
		cfg:       cfg,
		store:     store,
		masterKey: masterKey,
		hubKX:     hubKX,
		jwt:       jwtMgr,
		ephemeral: auth.NewEphemeralStore(),
		limiter:   auth.NewAuthRateLimiter(),
		wsHub:     NewWSHub(),
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
		},
		mux: http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.securityHeaders(s.mux)
}

func (s *Server) WSHub() *WSHub {
	return s.wsHub
}

func (s *Server) RateLimiter() *auth.AuthRateLimiter {
	return s.limiter
}

// BroadcastGCResult pushes room_destroyed / item_deleted / room_quota events when background GC cleans up rooms or items.
func (s *Server) BroadcastGCResult(res *storage.GCResult) {
	if res == nil {
		return
	}
	for _, rID := range res.DestroyedRooms {
		s.ephemeral.PurgeRoom(rID)
		s.wsHub.DisconnectRoom(rID, "room_retention_expired")
	}
	if len(res.DeletedItems) == 0 {
		return
	}
	affectedRooms := make(map[string]bool)
	for _, it := range res.DeletedItems {
		affectedRooms[it.RoomID] = true
		s.wsHub.Broadcast(it.RoomID, "item_deleted", map[string]string{
			"item_id": it.ItemID,
			"reason":  "ttl_or_quota_gc",
		})
	}
	for roomID := range affectedRooms {
		if q, err := s.store.GetRoomQuota(roomID); err == nil {
			s.wsHub.Broadcast(roomID, "room_quota", q)
		}
	}
}

func (s *Server) destroyRoomAndNotify(roomID, reason string) error {
	err := s.store.DestroyRoom(roomID)
	s.ephemeral.PurgeRoom(roomID)
	s.wsHub.DisconnectRoom(roomID, reason)
	return err
}

func (s *Server) registerRoutes() {
	// Public discovery (with Hub X25519 public key) & saved room list status check
	s.mux.HandleFunc("GET /api/info", s.handleInfo)
	s.mux.HandleFunc("POST /api/rooms/status", s.handleCheckRoomsStatus)

	// Zero-CA X25519 encrypted authentication & Challenge-Response reconnect
	s.mux.HandleFunc("POST /api/auth/join", s.handleAuthJoin)
	s.mux.HandleFunc("GET /api/auth/challenge", s.handleAuthChallenge)
	s.mux.HandleFunc("POST /api/auth/reconnect", s.handleAuthReconnect)

	// Room lifecycle (destroy & leave retention), timeline, E2EE text, devices, and WebSocket
	s.mux.HandleFunc("DELETE /api/rooms/{id}", s.requireAuth(s.handleDestroyRoom))
	s.mux.HandleFunc("POST /api/rooms/{id}/leave", s.requireAuth(s.handleLeaveRoom))
	s.mux.HandleFunc("GET /api/rooms/{id}/items", s.requireAuth(s.handleListItems))
	s.mux.HandleFunc("POST /api/rooms/{id}/text", s.requireAuth(s.handleCreateText))
	s.mux.HandleFunc("GET /api/rooms/{id}/devices", s.requireAuth(s.handleListDevices))
	s.mux.HandleFunc("POST /api/rooms/{id}/devices/{did}/revoke", s.requireAuth(s.handleRevokeDevice))
	s.mux.HandleFunc("GET /api/rooms/{id}/ws", s.requireAuth(s.handleRoomWS))

	// Binary E2EE chunked upload (pwrite + BLAKE3)
	s.mux.HandleFunc("POST /api/rooms/{id}/uploads/init", s.requireAuth(s.handleInitUpload))
	s.mux.HandleFunc("PUT /api/uploads/{uid}/chunks/{idx}", s.requireAuth(s.handleUploadChunk))
	s.mux.HandleFunc("POST /api/uploads/{uid}/complete", s.requireAuth(s.handleCompleteUpload))

	// One-time download ticket, HTTP Range streaming download, pin & delete
	s.mux.HandleFunc("POST /api/items/{id}/ticket", s.requireAuth(s.handleCreateTicket))
	s.mux.HandleFunc("GET /api/items/{id}/download", s.handleDownloadItem)
	s.mux.HandleFunc("HEAD /api/items/{id}/download", s.handleDownloadItem)
	s.mux.HandleFunc("PATCH /api/items/{id}/pin", s.requireAuth(s.handlePinItem))
	s.mux.HandleFunc("DELETE /api/items/{id}", s.requireAuth(s.handleDeleteItem))

	// Embedded Web PWA
	if s.cfg.WebFS != nil {
		s.mux.HandleFunc("GET /", s.handleWebAssets)
	}
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	lanIPs := discovery.DetectLANIPs()
	ipStrs := make([]string, 0, len(lanIPs))
	var lanURLs []string

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if s.cfg.LocalOnly {
		lanIPs = nil
	}
	for _, ip := range lanIPs {
		sIP := ip.String()
		ipStrs = append(ipStrs, sIP)
		if s.cfg.HTTPPort > 0 {
			lanURLs = append(lanURLs, fmt.Sprintf("%s://%s:%d", scheme, sIP, s.cfg.HTTPPort))
		}
	}

	nonce, _ := crypto.RandomHex(16)
	writeJSON(w, http.StatusOK, map[string]any{
		"server_id":           s.cfg.ServerID,
		"server_public_key":   s.hubKX.PublicKeyHex(),
		"tls_enabled":         r.TLS != nil,
		"e2ee_enabled":        true,
		"version":             s.cfg.Version,
		"http_port":           s.cfg.HTTPPort,
		"lan_ips":             ipStrs,
		"lan_urls":            lanURLs,
		"default_chunk_size":  storage.DefaultChunkSize,
		"max_retention_hours": int(storage.MaxRoomRetention.Hours()),
		"login_nonce":         nonce,
	})
}

type checkRoomsStatusRequest struct {
	Memberships []storage.RoomMembershipQuery `json:"memberships"`
}

func (s *Server) handleCheckRoomsStatus(w http.ResponseWriter, r *http.Request) {
	var req checkRoomsStatusRequest
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Memberships) > 100 {
		req.Memberships = req.Memberships[:100]
	}
	statuses, err := s.store.CheckRoomMemberships(req.Memberships)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check room status")
		return
	}
	for i := range statuses {
		if statuses[i].Exists {
			statuses[i].OnlineCount = len(s.wsHub.OnlineDevices(statuses[i].RoomID))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rooms": statuses})
}

type joinInnerPayload struct {
	RoomID      string `json:"room_id"`
	DisplayName string `json:"display_name"`
	AuthToken   string `json:"auth_token"`
	DeviceName  string `json:"device_name"`
	Platform    string `json:"platform"`
}

func (s *Server) handleAuthJoin(w http.ResponseWriter, r *http.Request) {
	var env crypto.EncryptedEnvelope
	if err := decodeJSON(r, &env, 32*1024); err != nil || env.ClientPublicKey == "" {
		writeError(w, http.StatusBadRequest, "encrypted X25519 envelope required")
		return
	}
	envKey, err := s.hubKX.DeriveSharedKey(env.ClientPublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid client X25519 key")
		return
	}
	var req joinInnerPayload
	if err := crypto.OpenEnvelope(envKey, &env, "lanroom-join-req", &req); err != nil {
		writeError(w, http.StatusBadRequest, "failed to decrypt join envelope")
		return
	}

	req.RoomID = strings.TrimSpace(req.RoomID)
	req.AuthToken = strings.ToLower(strings.TrimSpace(req.AuthToken))
	if !validRoomIDRe.MatchString(req.RoomID) {
		writeError(w, http.StatusBadRequest, "room_id must be 2-64 chars (letters, digits, '-' or '_')")
		return
	}
	if len(req.AuthToken) != 64 {
		writeError(w, http.StatusBadRequest, "valid derived auth_token is required")
		return
	}

	rateKey := clientIPFromRequest(r) + ":join:" + strings.ToLower(req.RoomID)
	if allowed, retrySec := s.limiter.Allow(rateKey); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":           "too many authentication attempts, please wait",
			"retry_after_sec": retrySec,
		})
		return
	}

	room, err := s.store.GetRoom(req.RoomID)
	isOwner := false
	createdRoom := false

	if errors.Is(err, storage.ErrNotFound) {
		pwHash, hErr := auth.HashPassword(req.AuthToken)
		if hErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to hash auth token")
			return
		}
		e2eeSalt, _ := crypto.RandomHex(16)
		disp := strings.TrimSpace(req.DisplayName)
		if disp == "" {
			disp = req.RoomID
		}
		room = &storage.Room{
			RoomID:       req.RoomID,
			DisplayName:  disp,
			PasswordHash: pwHash,
			E2EESalt:     e2eeSalt,
			QuotaBytes:   storage.DefaultRoomQuotaBytes,
			TTLHours:     storage.DefaultRoomTTLHours,
		}
		if cErr := s.store.CreateRoom(room); cErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to create room")
			return
		}
		isOwner = true
		createdRoom = true
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "database error")
		return
	} else {
		ok, vErr := auth.VerifyPassword(req.AuthToken, room.PasswordHash)
		if vErr != nil || !ok {
			locked, retrySec := s.limiter.RecordFailure(rateKey)
			if locked {
				w.Header().Set("Retry-After", strconv.Itoa(retrySec))
				writeJSON(w, http.StatusTooManyRequests, map[string]any{
					"error":           "account temporarily locked after 5 failed attempts",
					"retry_after_sec": retrySec,
				})
				return
			}
			writeError(w, http.StatusUnauthorized, "incorrect room password")
			return
		}
		if owners, oErr := s.store.CountActiveOwners(room.RoomID); oErr == nil && owners == 0 {
			isOwner = true
		}
		if refreshed, rErr := s.store.RefreshRoomRetention(room.RoomID, storage.MaxRoomRetention); rErr == nil {
			room = refreshed
		}
	}

	s.limiter.RecordSuccess(rateKey)

	deviceID := crypto.NewUUID()
	deviceSecret, err := crypto.RandomHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate device secret")
		return
	}
	sealedSecret, err := s.masterKey.Seal(deviceSecret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to seal device secret")
		return
	}

	devName := strings.TrimSpace(req.DeviceName)
	if devName == "" {
		devName = "Browser Device"
	}
	platform := normalizePlatform(req.Platform)

	dev := &storage.Device{
		DeviceID:   deviceID,
		RoomID:     room.RoomID,
		DeviceName: devName,
		Platform:   platform,
		SecretHash: sealedSecret,
		IsOwner:    isOwner,
	}
	if err := s.store.CreateDevice(dev); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save device")
		return
	}

	token, sessionMACKey, exp, err := s.jwt.Issue(room.RoomID, deviceID, isOwner)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue session token")
		return
	}

	respEnv, err := crypto.SealEnvelope(envKey, "", "lanroom-join-resp", map[string]any{
		"server_id":       s.cfg.ServerID,
		"created_room":    createdRoom,
		"room":            room,
		"device_id":       deviceID,
		"device_secret":   deviceSecret,
		"device_name":     devName,
		"is_owner":        isOwner,
		"session_jwt":     token,
		"session_mac_key": sessionMACKey,
		"expires_at":      exp,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encrypt response")
		return
	}
	writeJSON(w, http.StatusOK, respEnv)
}

func (s *Server) handleAuthChallenge(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if deviceID == "" {
		writeError(w, http.StatusBadRequest, "device_id is required")
		return
	}
	ch, err := s.ephemeral.CreateChallenge(deviceID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create challenge")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"server_id":         s.cfg.ServerID,
		"server_public_key": s.hubKX.PublicKeyHex(),
		"device_id":         deviceID,
		"challenge":         ch,
		"expires_in_sec":    30,
	})
}

type reconnectInnerPayload struct {
	DeviceID  string `json:"device_id"`
	Challenge string `json:"challenge"`
	Signature string `json:"signature"`
}

func (s *Server) handleAuthReconnect(w http.ResponseWriter, r *http.Request) {
	var env crypto.EncryptedEnvelope
	if err := decodeJSON(r, &env, 16*1024); err != nil || env.ClientPublicKey == "" {
		writeError(w, http.StatusBadRequest, "encrypted X25519 envelope required")
		return
	}
	envKey, err := s.hubKX.DeriveSharedKey(env.ClientPublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid client X25519 key")
		return
	}
	var req reconnectInnerPayload
	if err := crypto.OpenEnvelope(envKey, &env, "lanroom-reconnect-req", &req); err != nil {
		writeError(w, http.StatusBadRequest, "failed to decrypt reconnect envelope")
		return
	}

	req.DeviceID = strings.TrimSpace(req.DeviceID)
	if req.DeviceID == "" || req.Challenge == "" || req.Signature == "" {
		writeError(w, http.StatusBadRequest, "device_id, challenge, and signature are required")
		return
	}

	rateKey := clientIPFromRequest(r) + ":reconnect:" + req.DeviceID
	if allowed, retrySec := s.limiter.Allow(rateKey); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":           "too many reconnect attempts",
			"retry_after_sec": retrySec,
		})
		return
	}

	if !s.ephemeral.ConsumeChallenge(req.DeviceID, req.Challenge) {
		s.limiter.RecordFailure(rateKey)
		writeError(w, http.StatusUnauthorized, "challenge expired or invalid")
		return
	}

	dev, err := s.store.GetDevice(req.DeviceID)
	if errors.Is(err, storage.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error":          "room or device no longer exists",
			"room_destroyed": true,
		})
		return
	}
	if err != nil {
		s.limiter.RecordFailure(rateKey)
		writeError(w, http.StatusUnauthorized, "unknown device")
		return
	}
	if dev.Revoked {
		writeError(w, http.StatusForbidden, "device credential has been revoked")
		return
	}

	room, err := s.store.GetRoom(dev.RoomID)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			writeError(w, 500, "room lookup failed")
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error":          "room has been destroyed",
			"room_destroyed": true,
		})
		return
	}

	deviceSecret, err := s.masterKey.Open(dev.SecretHash)
	if err != nil || !crypto.VerifyHMACSHA256(req.Challenge, deviceSecret, req.Signature) {
		locked, retrySec := s.limiter.RecordFailure(rateKey)
		if locked {
			w.Header().Set("Retry-After", strconv.Itoa(retrySec))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":           "device temporarily locked after 5 failed reconnects",
				"retry_after_sec": retrySec,
			})
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid challenge signature")
		return
	}

	s.limiter.RecordSuccess(rateKey)
	_ = s.store.TouchDevice(dev.DeviceID)
	if refreshed, rErr := s.store.RefreshRoomRetention(dev.RoomID, storage.MaxRoomRetention); rErr == nil {
		room = refreshed
	}

	token, sessionMACKey, exp, err := s.jwt.Issue(dev.RoomID, dev.DeviceID, dev.IsOwner)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue session token")
		return
	}

	respEnv, err := crypto.SealEnvelope(envKey, "", "lanroom-reconnect-resp", map[string]any{
		"server_id":       s.cfg.ServerID,
		"room":            room,
		"device_id":       dev.DeviceID,
		"device_name":     dev.DeviceName,
		"is_owner":        dev.IsOwner,
		"session_jwt":     token,
		"session_mac_key": sessionMACKey,
		"expires_at":      exp,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encrypt response")
		return
	}
	writeJSON(w, http.StatusOK, respEnv)
}

func (s *Server) handleDestroyRoom(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	roomID := r.PathValue("id")
	if claims.RoomID != roomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}
	if !claims.IsOwner {
		writeError(w, http.StatusForbidden, "only the room owner can destroy the room")
		return
	}
	if err := s.destroyRoomAndNotify(roomID, "destroyed_by_owner"); err != nil && !errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "failed to destroy room")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"destroyed": roomID,
	})
}

type leaveRoomRequest struct {
	Keep bool `json:"keep"`
}

func (s *Server) handleLeaveRoom(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	roomID := r.PathValue("id")
	if claims.RoomID != roomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}

	req := leaveRoomRequest{Keep: true}
	if r.ContentLength > 0 {
		if err := decodeJSON(r, &req, 4096); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
	}

	if req.Keep {
		room, err := s.store.RefreshRoomRetention(roomID, storage.MaxRoomRetention)
		if err != nil {
			writeError(w, http.StatusNotFound, "room no longer exists")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"room_id":    roomID,
			"kept":       true,
			"destroyed":  false,
			"expires_at": room.ExpiresAt,
		})
		return
	}

	if claims.IsOwner {
		if err := s.destroyRoomAndNotify(roomID, "deleted_on_leave"); err != nil && !errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "failed to delete room")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"room_id":   roomID,
			"kept":      false,
			"destroyed": true,
		})
		return
	}

	_ = s.store.RevokeDevice(roomID, claims.DeviceID)
	s.wsHub.DisconnectDevice(roomID, claims.DeviceID, "partner_left_and_removed")
	_, _ = s.store.RefreshRoomRetention(roomID, storage.MaxRoomRetention)
	writeJSON(w, http.StatusOK, map[string]any{
		"room_id":      roomID,
		"kept":         false,
		"destroyed":    false,
		"left_partner": true,
	})
}

func (s *Server) handleListItems(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	roomID := r.PathValue("id")
	if claims.RoomID != roomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}

	sinceMs, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))

	room, err := s.store.GetRoom(roomID)
	if err != nil {
		writeError(w, http.StatusNotFound, "room not found or destroyed")
		return
	}
	items, err := s.store.ListItems(roomID, sinceMs, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list items")
		return
	}
	quota, _ := s.store.GetRoomQuota(roomID)

	writeJSON(w, http.StatusOK, map[string]any{
		"room":  room,
		"quota": quota,
		"items": items,
	})
}

type createTextRequest struct {
	TextContent string `json:"text_content"`
	EncMeta     string `json:"enc_meta"`
}

func (s *Server) handleCreateText(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	roomID := r.PathValue("id")
	if claims.RoomID != roomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}

	var req createTextRequest
	if err := decodeJSON(r, &req, 2*1024*1024); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	var meta struct {
		V                int
		Alg, Kind, Nonce string
	}
	nonceOK := json.Unmarshal([]byte(req.EncMeta), &meta) == nil && meta.V == 1 && meta.Alg == "chacha20-poly1305" && meta.Kind == "text" && validHex(meta.Nonce, 12)
	ct, decErr := base64.StdEncoding.DecodeString(req.TextContent)
	if !nonceOK || decErr != nil || len(ct) < crypto.AuthTagSize {
		writeError(w, http.StatusBadRequest, "valid encrypted text envelope required")
		return
	}

	item, err := s.store.CreateTextItem(roomID, claims.DeviceID, req.TextContent, req.EncMeta)
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "room destroyed")
		return
	}
	if errors.Is(err, storage.ErrQuotaExceeded) {
		writeError(w, http.StatusInsufficientStorage, "room storage quota exceeded")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store text item")
		return
	}

	s.wsHub.Broadcast(roomID, "item_added", item)
	if q, qErr := s.store.GetRoomQuota(roomID); qErr == nil {
		s.wsHub.Broadcast(roomID, "room_quota", q)
	}

	writeJSON(w, http.StatusCreated, item)
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	roomID := r.PathValue("id")
	if claims.RoomID != roomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}
	devs, err := s.store.ListRoomDevices(roomID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list devices")
		return
	}
	online := s.wsHub.OnlineDevices(roomID)
	for i := range devs {
		devs[i].Online = online[devs[i].DeviceID]
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devs})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	roomID := r.PathValue("id")
	targetDID := r.PathValue("did")
	if claims.RoomID != roomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}
	if !claims.IsOwner {
		writeError(w, http.StatusForbidden, "only room owner can revoke devices")
		return
	}
	if err := s.store.RevokeDevice(roomID, targetDID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to revoke device")
		return
	}

	disconnected := s.wsHub.DisconnectDevice(roomID, targetDID, "revoked by room owner")
	s.wsHub.Broadcast(roomID, "device_status", map[string]any{
		"device_id": targetDID,
		"online":    false,
		"revoked":   true,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"revoked":            targetDID,
		"closed_ws_sessions": disconnected,
	})
}

func (s *Server) handleRoomWS(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	roomID := r.PathValue("id")
	if claims.RoomID != roomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}
	if _, err := s.store.GetRoom(roomID); err != nil {
		writeError(w, http.StatusNotFound, "room destroyed")
		return
	}

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	_ = s.store.TouchDevice(claims.DeviceID)

	s.wsHub.Register(roomID, claims.DeviceID, conn, func() bool {
		dev, err := s.store.GetDevice(claims.DeviceID)
		return err == nil && !dev.Revoked && dev.RoomID == roomID
	}, func(rID, dID string, online bool) {
		if !online {
			_, _ = s.store.RefreshRoomRetention(rID, storage.MaxRoomRetention)
		}
		s.wsHub.Broadcast(rID, "device_status", map[string]any{
			"device_id": dID,
			"online":    online,
		})
	})
}

type initUploadRequest struct {
	Filename       string `json:"filename"`
	MimeType       string `json:"mime_type"`
	TotalSize      int64  `json:"total_size"`
	ChunkSize      int64  `json:"chunk_size"`
	ExpectedBlake3 string `json:"expected_blake3"`
	EncMeta        string `json:"enc_meta"`
}

func (s *Server) handleInitUpload(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	roomID := r.PathValue("id")
	if claims.RoomID != roomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}

	var req initUploadRequest
	if err := decodeJSON(r, &req, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !crypto.ValidFileEnvelope(req.EncMeta, req.ChunkSize, req.TotalSize) || req.Filename != "encrypted.bin" || req.MimeType != "application/octet-stream" {
		writeError(w, http.StatusBadRequest, "valid encrypted file envelope required")
		return
	}

	sess, err := s.store.InitUpload(storage.InitUploadParams{
		RoomID:         roomID,
		DeviceID:       claims.DeviceID,
		Filename:       req.Filename,
		MimeType:       req.MimeType,
		TotalSize:      req.TotalSize,
		ChunkSize:      req.ChunkSize,
		ExpectedBlake3: req.ExpectedBlake3,
		EncMeta:        req.EncMeta,
	})
	if errors.Is(err, storage.ErrNotFound) {
		writeError(w, http.StatusNotFound, "room destroyed")
		return
	}
	if errors.Is(err, storage.ErrQuotaExceeded) {
		writeError(w, http.StatusInsufficientStorage, "room storage quota exceeded")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (s *Server) handleUploadChunk(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	uid := r.PathValue("uid")
	idx, err := strconv.Atoi(r.PathValue("idx"))
	if err != nil || idx < 0 {
		writeError(w, http.StatusBadRequest, "invalid chunk index")
		return
	}

	sess, err := s.store.WriteChunk(r.Context(), uid, claims.DeviceID, idx, r.Body, r.Header.Get(auth.DigestHeader))
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrNotFound):
			writeError(w, http.StatusNotFound, "upload session not found")
		case errors.Is(err, storage.ErrForbidden):
			writeError(w, http.StatusForbidden, "upload session belongs to another device")
		case errors.Is(err, storage.ErrInvalidChunk):
			writeError(w, http.StatusBadRequest, "invalid chunk index or byte size")
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"upload_id":      sess.UploadID,
		"chunk_index":    idx,
		"received_count": len(sess.ReceivedChunks),
		"total_chunks":   sess.TotalChunks,
	})
}

type completeUploadRequest struct {
	ExpectedBlake3 string `json:"expected_blake3"`
}

func (s *Server) handleCompleteUpload(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	uid := r.PathValue("uid")

	var req completeUploadRequest
	if err := decodeJSON(r, &req, 8*1024); err != nil || !validHex(req.ExpectedBlake3, 32) {
		writeError(w, 400, "valid ciphertext BLAKE3 digest required")
		return
	}

	item, err := s.store.CompleteUpload(uid, claims.DeviceID, req.ExpectedBlake3)
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrNotFound):
			writeError(w, http.StatusNotFound, "upload session or room not found")
		case errors.Is(err, storage.ErrForbidden):
			writeError(w, http.StatusForbidden, "upload session belongs to another device")
		case errors.Is(err, storage.ErrIncompleteChunks):
			writeError(w, http.StatusBadRequest, "missing upload chunks")
		case errors.Is(err, storage.ErrIntegrityMismatch):
			writeError(w, http.StatusUnprocessableEntity, "422 Integrity Mismatch: BLAKE3 hash verification failed")
		case errors.Is(err, storage.ErrQuotaExceeded):
			writeError(w, http.StatusInsufficientStorage, "room storage quota exceeded")
		default:
			writeError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}

	s.wsHub.Broadcast(item.RoomID, "item_added", item)
	if q, qErr := s.store.GetRoomQuota(item.RoomID); qErr == nil {
		s.wsHub.Broadcast(item.RoomID, "room_quota", q)
	}

	writeJSON(w, http.StatusCreated, item)
}

type createTicketRequest struct {
	Stream bool `json:"stream"`
}

func (s *Server) handleCreateTicket(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	itemID := r.PathValue("id")

	item, err := s.store.GetItem(itemID)
	if err != nil {
		writeError(w, http.StatusNotFound, "item not found")
		return
	}
	if item.RoomID != claims.RoomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}
	if item.StorageRelPath == "" {
		writeError(w, http.StatusBadRequest, "text items do not require file download tickets")
		return
	}

	var req createTicketRequest
	if r.ContentLength > 0 {
		_ = decodeJSON(r, &req, 2048)
	}

	tok, err := s.ephemeral.CreateTicket(itemID, item.RoomID, clientIPFromRequest(r), req.Stream)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create download ticket")
		return
	}
	dlURL := fmt.Sprintf("/api/items/%s/download?ticket=%s", url.PathEscape(itemID), url.QueryEscape(tok))

	writeJSON(w, http.StatusOK, map[string]any{
		"ticket":         tok,
		"expires_in_sec": 30,
		"download_url":   dlURL,
	})
}

func (s *Server) handleDownloadItem(w http.ResponseWriter, r *http.Request) {
	itemID := r.PathValue("id")
	ticket := r.URL.Query().Get("ticket")
	if ticket == "" {
		writeError(w, http.StatusUnauthorized, "missing download ticket")
		return
	}
	isRange := r.Header.Get("Range") != "" || r.Method == http.MethodHead
	roomID, valid := s.ephemeral.ValidateTicket(ticket, itemID, clientIPFromRequest(r), isRange)
	if !valid {
		writeError(w, http.StatusUnauthorized, "invalid, expired, or already-used download ticket")
		return
	}
	if _, err := s.store.GetRoom(roomID); err != nil {
		writeError(w, http.StatusNotFound, "room destroyed")
		return
	}

	item, err := s.store.GetItem(itemID)
	if err != nil || item.StorageRelPath == "" || !crypto.ValidFileEnvelope(item.EncMeta, crypto.PlainChunkSize+crypto.AuthTagSize, item.SizeBytes) {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	fullPath, err := s.store.ResolveItemPath(item.StorageRelPath)
	if err != nil {
		writeError(w, http.StatusForbidden, "invalid storage path")
		return
	}

	f, err := os.Open(fullPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "blob missing on disk")
		return
	}
	defer f.Close()

	safeFilename := storage.SanitizeFilename(item.Filename)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, safeFilename, url.PathEscape(safeFilename)))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	if item.Blake3Hash != "" {
		w.Header().Set("ETag", `"`+item.Blake3Hash+`"`)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")

	http.ServeContent(w, r, safeFilename, time.UnixMilli(item.CreatedAt), f)
}

type pinItemRequest struct {
	Pinned bool `json:"pinned"`
}

func (s *Server) handlePinItem(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	itemID := r.PathValue("id")
	existing, err := s.store.GetItem(itemID)
	if err != nil {
		writeError(w, http.StatusNotFound, "item not found")
		return
	}
	if existing.RoomID != claims.RoomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}
	var req pinItemRequest
	if err := decodeJSON(r, &req, 2048); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	updated, err := s.store.SetItemPinned(itemID, req.Pinned)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update pin state")
		return
	}
	s.wsHub.Broadcast(updated.RoomID, "item_updated", updated)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteItem(w http.ResponseWriter, r *http.Request) {
	claims := getClaims(r)
	itemID := r.PathValue("id")

	existing, err := s.store.GetItem(itemID)
	if err != nil {
		writeError(w, http.StatusNotFound, "item not found")
		return
	}
	if existing.RoomID != claims.RoomID {
		writeError(w, http.StatusForbidden, "cross-room access denied")
		return
	}
	if !claims.IsOwner && existing.DeviceID != claims.DeviceID {
		writeError(w, http.StatusForbidden, "only the uploader or room owner can delete this item")
		return
	}

	deleted, err := s.store.DeleteItem(itemID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete item")
		return
	}
	s.wsHub.Broadcast(deleted.RoomID, "item_deleted", map[string]string{"item_id": itemID})
	if q, qErr := s.store.GetRoomQuota(deleted.RoomID); qErr == nil {
		s.wsHub.Broadcast(deleted.RoomID, "room_quota", q)
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": itemID})
}

func (s *Server) handleWebAssets(w http.ResponseWriter, r *http.Request) {
	cleanPath := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if cleanPath == "" || cleanPath == "." {
		cleanPath = "index.html"
	}
	if _, err := fs.Stat(s.cfg.WebFS, cleanPath); err != nil {
		cleanPath = "index.html"
	}
	if cleanPath == "sw.js" || cleanPath == "index.html" {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeFileFS(w, r, s.cfg.WebFS, cleanPath)
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var token, tsStr, nonce, sigHex string
		authHdr := r.Header.Get("Authorization")
		if strings.HasPrefix(authHdr, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
			tsStr = strings.TrimSpace(r.Header.Get("X-LanRoom-Ts"))
			nonce = strings.TrimSpace(r.Header.Get("X-LanRoom-Nonce"))
			sigHex = strings.TrimSpace(r.Header.Get("X-LanRoom-Sig"))
		} else if strings.HasSuffix(r.URL.Path, "/ws") {
			q := r.URL.Query()
			token = strings.TrimSpace(q.Get("token"))
			tsStr = strings.TrimSpace(q.Get("ts"))
			nonce = strings.TrimSpace(q.Get("nonce"))
			sigHex = strings.TrimSpace(q.Get("sig"))
		}

		if token == "" {
			writeError(w, http.StatusUnauthorized, "missing session token")
			return
		}
		claims, err := s.jwt.Verify(token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid or expired session token")
			return
		}
		target := r.URL.RequestURI()
		digest := r.Header.Get(auth.DigestHeader)
		if authHdr == "" && strings.HasSuffix(r.URL.Path, "/ws") {
			q, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil || len(q) != 4 || len(q["token"]) != 1 || len(q["ts"]) != 1 || len(q["nonce"]) != 1 || len(q["sig"]) != 1 {
				writeError(w, 400, "invalid WebSocket query")
				return
			}
			target = r.URL.EscapedPath()
			digest = auth.BodyDigest(nil)
		}
		if b, err := hex.DecodeString(digest); err != nil || len(b) != 32 {
			writeError(w, 401, "invalid signed content digest")
			return
		}
		if sigErr := s.jwt.VerifyRequestSignature(token, r.Method, target, tsStr, nonce, digest, sigHex); sigErr != nil {
			writeError(w, http.StatusUnauthorized, sigErr.Error())
			return
		}
		if !s.ephemeral.UseRequestNonce(claims.DeviceID + ":" + nonce) {
			writeError(w, http.StatusUnauthorized, "replayed request nonce rejected")
			return
		}
		if _, rErr := s.store.GetRoom(claims.RoomID); rErr != nil {
			if !errors.Is(rErr, storage.ErrNotFound) {
				writeError(w, 500, "room lookup failed")
				return
			}
			writeJSON(w, http.StatusNotFound, map[string]any{
				"error":          "room has been destroyed",
				"room_destroyed": true,
			})
			return
		}
		dev, err := s.store.GetDevice(claims.DeviceID)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			writeError(w, 500, "device lookup failed")
			return
		}
		if err != nil || dev.Revoked {
			writeError(w, http.StatusForbidden, "device credential revoked or missing")
			return
		}
		// Binary PUTs verify the digest while streaming into an uncommitted chunk.
		if r.Method != http.MethodPut {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
			if err != nil {
				writeError(w, 413, "request too large")
				return
			}
			if digest != auth.BodyDigest(body) {
				writeError(w, 401, "request content digest mismatch")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
		ctx := context.WithValue(r.Context(), claimsContextKey, claims)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob:; media-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func getClaims(r *http.Request) *auth.SessionClaims {
	v, _ := r.Context().Value(claimsContextKey).(*auth.SessionClaims)
	return v
}

func clientIPFromRequest(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func normalizePlatform(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "macos", "windows", "ios", "android", "linux", "web":
		return strings.ToLower(strings.TrimSpace(p))
	default:
		return "web"
	}
}

func validHex(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n
}

func decodeJSON(r *http.Request, dst any, maxBytes int64) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBytes))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
