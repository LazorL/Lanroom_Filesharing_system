package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// MasterKey encrypts sensitive device secrets stored in SQLite so database leaks alone cannot impersonate devices.
type MasterKey struct {
	aead cipher.AEAD
}

// LoadOrCreateMasterKey loads a 32-byte key from keyPath or generates one if absent.
func LoadOrCreateMasterKey(keyPath string) (*MasterKey, error) {
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	var raw []byte
	data, err := os.ReadFile(keyPath)
	if err == nil && len(data) == 32 {
		raw = data
	} else {
		raw = make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("generate master key: %w", err)
		}
		if err := os.WriteFile(keyPath, raw, 0o600); err != nil {
			return nil, fmt.Errorf("write master key: %w", err)
		}
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &MasterKey{aead: aead}, nil
}

// Seal encrypts plaintext with AES-256-GCM and encodes nonce||ciphertext in URL-safe base64.
func (m *MasterKey) Seal(plaintext string) (string, error) {
	nonce := make([]byte, m.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := m.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

// Open decrypts a base64-encoded AES-256-GCM value created by Seal.
func (m *MasterKey) Open(encoded string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	ns := m.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	pt, err := m.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// ComputeHMACSHA256 computes HMAC-SHA256(message=challenge, key=secret) as lowercase hex.
func ComputeHMACSHA256(challenge, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(challenge))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMACSHA256 verifies HMAC-SHA256(message=challenge, key=secret) in constant time.
func VerifyHMACSHA256(challenge, secret, signatureHex string) bool {
	provided, err := hex.DecodeString(signatureHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(challenge))
	expected := mac.Sum(nil)
	return hmac.Equal(provided, expected)
}
