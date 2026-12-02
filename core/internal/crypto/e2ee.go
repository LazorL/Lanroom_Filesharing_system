package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
)

const (
	PBKDF2Iterations = 100_000
	PBKDF2KeyLen     = 32
	AuthTagSize      = 16 // ChaCha20-Poly1305 128-bit tag
)

// HubKeyExchange manages the Hub's X25519 keypair for zero-CA encrypted auth handshakes over plain HTTP.
type HubKeyExchange struct {
	priv      *ecdh.PrivateKey
	pubHex    string
	pubBytes  []byte
}

// LoadOrCreateHubX25519 loads a persistent 32-byte X25519 private key or generates a new one.
func LoadOrCreateHubX25519(keyPath string) (*HubKeyExchange, error) {
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	curve := ecdh.X25519()
	var priv *ecdh.PrivateKey

	if raw, err := os.ReadFile(keyPath); err == nil && len(raw) == 32 {
		priv, err = curve.NewPrivateKey(raw)
		if err != nil {
			priv = nil
		}
	}
	if priv == nil {
		var err error
		priv, err = curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate x25519 key: %w", err)
		}
		if err := os.WriteFile(keyPath, priv.Bytes(), 0o600); err != nil {
			return nil, fmt.Errorf("write x25519 key: %w", err)
		}
	}

	pub := priv.PublicKey().Bytes()
	return &HubKeyExchange{
		priv:     priv,
		pubBytes: pub,
		pubHex:   hex.EncodeToString(pub),
	}, nil
}

func (k *HubKeyExchange) PublicKeyHex() string {
	return k.pubHex
}

// DeriveSharedKey computes X25519(serverPriv, clientPub) and derives a 32-byte symmetric envelope key.
func (k *HubKeyExchange) DeriveSharedKey(clientPubHex string) ([]byte, error) {
	cliPubBytes, err := hex.DecodeString(clientPubHex)
	if err != nil || len(cliPubBytes) != 32 {
		return nil, errors.New("invalid client x25519 public key")
	}
	cliPub, err := ecdh.X25519().NewPublicKey(cliPubBytes)
	if err != nil {
		return nil, err
	}
	shared, err := k.priv.ECDH(cliPub)
	if err != nil {
		return nil, err
	}
	return DeriveEnvelopeKey(cliPubBytes, k.pubBytes, shared), nil
}

// ClientEphemeralX25519 generates an ephemeral client X25519 keypair and derives the shared envelope key with serverPubHex.
func ClientEphemeralX25519(serverPubHex string) (clientPubHex string, envKey []byte, err error) {
	srvPubBytes, err := hex.DecodeString(serverPubHex)
	if err != nil || len(srvPubBytes) != 32 {
		return "", nil, errors.New("invalid server x25519 public key")
	}
	curve := ecdh.X25519()
	srvPub, err := curve.NewPublicKey(srvPubBytes)
	if err != nil {
		return "", nil, err
	}
	cliPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	shared, err := cliPriv.ECDH(srvPub)
	if err != nil {
		return "", nil, err
	}
	cliPubBytes := cliPriv.PublicKey().Bytes()
	return hex.EncodeToString(cliPubBytes), DeriveEnvelopeKey(cliPubBytes, srvPubBytes, shared), nil
}

// DeriveEnvelopeKey derives a domain-separated 32-byte symmetric key from X25519 transcript (clientPub || serverPub || shared).
func DeriveEnvelopeKey(clientPub, serverPub, shared []byte) []byte {
	h := sha256.New()
	h.Write([]byte("lanroom-x25519-env-v1:"))
	h.Write(clientPub)
	h.Write(serverPub)
	h.Write(shared)
	return h.Sum(nil)
}

// DeriveAuthToken derives the client-side authentication token from (roomID, password) so raw password never leaves the device.
func DeriveAuthToken(roomID, password string) string {
	dk := pbkdf2.Key([]byte(password), []byte("lanroom-auth:"+roomID), PBKDF2Iterations, PBKDF2KeyLen, sha256.New)
	return hex.EncodeToString(dk)
}

// DeriveRoomMasterKey derives the 32-byte E2EE Room Master Key from (password, e2eeSalt). The Hub never sees this key.
func DeriveRoomMasterKey(password, e2eeSalt string) []byte {
	return pbkdf2.Key([]byte(password), []byte("lanroom-e2ee:"+e2eeSalt), PBKDF2Iterations, PBKDF2KeyLen, sha256.New)
}

// SealChaCha20Poly1305 encrypts plaintext with RFC 8439 ChaCha20-Poly1305 (32-byte key, 12-byte nonce).
func SealChaCha20Poly1305(key, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != chacha20poly1305.NonceSize {
		return nil, errors.New("invalid chacha20poly1305 nonce length")
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// OpenChaCha20Poly1305 decrypts and authenticates RFC 8439 ChaCha20-Poly1305 ciphertext.
func OpenChaCha20Poly1305(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != chacha20poly1305.NonceSize {
		return nil, errors.New("invalid chacha20poly1305 nonce length")
	}
	return aead.Open(nil, nonce, ciphertext, aad)
}

// EncryptedEnvelope is the JSON wire format for X25519 + ChaCha20-Poly1305 encrypted auth requests/responses.
type EncryptedEnvelope struct {
	ClientPublicKey string `json:"client_public_key,omitempty"`
	Nonce           string `json:"nonce"`
	Ciphertext      string `json:"ciphertext"`
}

// SealEnvelope encrypts v as JSON using envKey and aad.
func SealEnvelope(envKey []byte, clientPubHex, aad string, v any) (*EncryptedEnvelope, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct, err := SealChaCha20Poly1305(envKey, nonce, plain, []byte(aad))
	if err != nil {
		return nil, err
	}
	return &EncryptedEnvelope{
		ClientPublicKey: clientPubHex,
		Nonce:           hex.EncodeToString(nonce),
		Ciphertext:      base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// OpenEnvelope decrypts an EncryptedEnvelope into dst using envKey and aad.
func OpenEnvelope(envKey []byte, env *EncryptedEnvelope, aad string, dst any) error {
	nonce, err := hex.DecodeString(env.Nonce)
	if err != nil {
		return errors.New("invalid envelope nonce")
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return errors.New("invalid envelope ciphertext")
	}
	plain, err := OpenChaCha20Poly1305(envKey, nonce, ct, []byte(aad))
	if err != nil {
		return errors.New("envelope decryption failed")
	}
	return json.Unmarshal(plain, dst)
}

// BuildChunkNonce constructs the deterministic 12-byte chunk nonce: baseNonce8 (8 bytes) || uint32_be(chunkIdx).
func BuildChunkNonce(baseNonce8 []byte, chunkIdx int) []byte {
	nonce := make([]byte, 12)
	copy(nonce[:8], baseNonce8[:8])
	binary.BigEndian.PutUint32(nonce[8:12], uint32(chunkIdx))
	return nonce
}

// BuildChunkAAD constructs the chunk Associated Data to prevent chunk reordering or substitution.
func BuildChunkAAD(chunkIdx int) []byte {
	return []byte(fmt.Sprintf("lanroom-chunk-v1:%d", chunkIdx))
}
