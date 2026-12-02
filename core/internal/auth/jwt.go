package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"lanroom/core/internal/crypto"
)

// SessionClaims represents short-lived session JWT claims for an authenticated device in a room.
type SessionClaims struct {
	SessionID string `json:"sid"`
	RoomID    string `json:"room_id"`
	DeviceID  string `json:"device_id"`
	IsOwner   bool   `json:"is_owner"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// JWTManager signs session JWTs and derives per-session request-signing MAC keys (never sent in cleartext).
type JWTManager struct {
	secret []byte
	ttl    time.Duration
}

func NewJWTManager(secret []byte, ttl time.Duration) (*JWTManager, error) {
	if len(secret) < 32 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
	}
	if ttl <= 0 {
		ttl = 45 * time.Minute
	}
	return &JWTManager{secret: secret, ttl: ttl}, nil
}

var jwtHeaderB64 = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))

// Issue creates a signed short-lived session JWT and returns (token, sessionMACKeyHex, expUnix).
func (m *JWTManager) Issue(roomID, deviceID string, isOwner bool) (string, string, int64, error) {
	now := time.Now()
	exp := now.Add(m.ttl).Unix()
	sid, _ := crypto.RandomHex(12)
	claims := SessionClaims{
		SessionID: sid,
		RoomID:    roomID,
		DeviceID:  deviceID,
		IsOwner:   isOwner,
		IssuedAt:  now.Unix(),
		ExpiresAt: exp,
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", "", 0, err
	}
	unsigned := jwtHeaderB64 + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := m.sign(unsigned)
	token := unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
	return token, m.DeriveSessionMACKey(token), exp, nil
}

// DeriveSessionMACKey derives a stateless per-token HMAC key delivered exclusively inside X25519 encrypted envelopes.
func (m *JWTManager) DeriveSessionMACKey(token string) string {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte("lanroom-session-mac-v1:"))
	mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

const DigestHeader = "X-LanRoom-Content-SHA256"

func BodyDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// BuildRequestSigPayload builds the canonical string signed by X-LanRoom-Sig.
func BuildRequestSigPayload(method, target, tsStr, nonce, digest string) string {
	return strings.Join([]string{"lanroom-request-v2", strings.ToUpper(method), target, tsStr, nonce, digest}, "\n")
}

// VerifyRequestSignature verifies per-request HMAC signature and timestamp freshness (±5 minutes) to prevent HTTP session hijacking.
func (m *JWTManager) VerifyRequestSignature(token, method, target, tsStr, nonce, digest, sigHex string) error {
	if tsStr == "" || len(nonce) < 8 || sigHex == "" {
		return errors.New("missing request signature headers")
	}
	tsMs, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("invalid request timestamp")
	}
	diff := time.Now().UnixMilli() - tsMs
	if diff < -5*60*1000 || diff > 5*60*1000 {
		return errors.New("request timestamp skewed beyond 5 minutes")
	}
	macKey := m.DeriveSessionMACKey(token)
	msg := BuildRequestSigPayload(method, target, tsStr, nonce, digest)
	if !crypto.VerifyHMACSHA256(msg, macKey, sigHex) {
		return errors.New("invalid request signature")
	}
	return nil
}

// Verify checks signature and expiration of a session JWT.
func (m *JWTManager) Verify(token string) (*SessionClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	unsigned := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid jwt signature encoding")
	}
	if !hmac.Equal(sig, m.sign(unsigned)) {
		return nil, errors.New("invalid jwt signature")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid jwt payload encoding")
	}
	var claims SessionClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("invalid jwt claims")
	}
	if time.Now().Unix() > claims.ExpiresAt {
		return nil, errors.New("jwt expired")
	}
	return &claims, nil
}

func (m *JWTManager) sign(unsigned string) []byte {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(unsigned))
	return mac.Sum(nil)
}
