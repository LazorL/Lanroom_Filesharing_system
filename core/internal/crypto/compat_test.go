package crypto_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"

	"lanroom/core/internal/crypto"
)

func TestJSAndGoCryptoCompatibility(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping JS compatibility check")
	}

	jsPath, err := filepath.Abs("../../../web/public/crypto.js")
	if err != nil {
		t.Fatalf("resolve crypto.js: %v", err)
	}

	// 1. Prepare Go side vectors
	hubKX, err := crypto.LoadOrCreateHubX25519(filepath.Join(t.TempDir(), "hub_x25519.key"))
	if err != nil {
		t.Fatalf("LoadOrCreateHubX25519: %v", err)
	}

	roomID := "secret-room-01"
	password := "局域网安全口令#2026!"
	e2eeSalt := "aabbccddeeff00112233445566778899"

	wantAuthTok := crypto.DeriveAuthToken(roomID, password)
	wantRoomKey := crypto.DeriveRoomMasterKey(password, e2eeSalt)
	wantRoomKeyHex := hex.EncodeToString(wantRoomKey)

	// Prepare a Go-encrypted chunk using wantRoomKey
	baseNonce8, _ := hex.DecodeString("0102030405060708")
	chunkNonce := crypto.BuildChunkNonce(baseNonce8, 3)
	chunkAAD := crypto.BuildChunkAAD(3)
	plainChunk := []byte("Confidential LanRoom file chunk payload across 64-byte ChaCha20 blocks — 1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ!")
	goCipherChunk, err := crypto.SealChaCha20Poly1305(wantRoomKey, chunkNonce, plainChunk, chunkAAD)
	if err != nil {
		t.Fatalf("SealChaCha20Poly1305: %v", err)
	}

	// BLAKE3 & HMAC vectors
	sizes := []int{0, 1, 64, 65, 1024, 1025, 2500123}
	wantB3 := make(map[int]string)
	for _, sz := range sizes {
		buf := make([]byte, sz)
		for i := range buf {
			buf[i] = byte((i*31 + 7) & 0xff)
		}
		h, _, _ := crypto.StreamBLAKE3(bytes.NewReader(buf))
		wantB3[sz] = h
	}
	challenge := "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
	secret := "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
	wantHMAC := crypto.ComputeHMACSHA256(challenge, secret)

	script := `
const c = require(process.argv[1]);
const input = JSON.parse(process.argv[2]);

const authTok = c.deriveAuthToken(input.roomID, input.password);
const roomKey = c.deriveRoomMasterKey(input.password, input.e2eeSalt);
const roomKeyHex = c.bytesToHex(roomKey);

// Ephemeral X25519 envelope sealed in JS -> to be opened by Go
const ch = c.createEphemeralEnvelopeChannel(input.serverPubHex);
const env = c.sealEnvelope(ch.envKey, ch.clientPublicKeyHex, "join-req", {
  room_id: input.roomID,
  auth_token: authTok,
  device_name: "Browser-JS"
});

// Open Go-encrypted ChaCha20-Poly1305 chunk in JS + verify tamper rejection
const baseNonce8 = c.hexToBytes("0102030405060708");
const chunkNonce = c.buildChunkNonce(baseNonce8, 3);
const chunkAAD = c.buildChunkAAD(3);
const ctBytes = c.hexToBytes(input.goCipherChunkHex);
const openedBytes = c.openChaCha20Poly1305(roomKey, chunkNonce, ctBytes, chunkAAD);

let tamperRejected = false;
try {
  const tampered = new Uint8Array(ctBytes);
  tampered[0] ^= 0x01;
  c.openChaCha20Poly1305(roomKey, chunkNonce, tampered, chunkAAD);
} catch (_) {
  tamperRejected = true;
}

const sizes = [0, 1, 64, 65, 1024, 1025, 2500123];
const b3 = {};
for (const sz of sizes) {
  const buf = new Uint8Array(sz);
  for (let i = 0; i < sz; i++) buf[i] = (i * 31 + 7) & 0xff;
  const h = c.createBlake3Hasher();
  h.update(buf);
  b3[sz] = h.digestHex();
}
const hmac = c.hmacSha256Hex(input.challenge, input.secret);

console.log(JSON.stringify({
  authTok,
  roomKeyHex,
  env,
  openedChunkStr: c.utf8Decode(openedBytes),
  tamperRejected,
  b3,
  hmac
}));
`
	argJSON, _ := json.Marshal(map[string]any{
		"serverPubHex":     hubKX.PublicKeyHex(),
		"roomID":           roomID,
		"password":         password,
		"e2eeSalt":         e2eeSalt,
		"goCipherChunkHex": hex.EncodeToString(goCipherChunk),
		"challenge":        challenge,
		"secret":           secret,
	})

	cmd := exec.Command(nodeBin, "-e", script, jsPath, string(argJSON))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node execution failed: %v\n%s", err, string(out))
	}

	var parsed struct {
		AuthTok        string                   `json:"authTok"`
		RoomKeyHex     string                   `json:"roomKeyHex"`
		Env            crypto.EncryptedEnvelope `json:"env"`
		OpenedChunkStr string                   `json:"openedChunkStr"`
		TamperRejected bool                     `json:"tamperRejected"`
		B3             map[int]string           `json:"b3"`
		HMAC           string                   `json:"hmac"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("parse node output %q: %v", string(out), err)
	}

	if parsed.AuthTok != wantAuthTok {
		t.Fatalf("PBKDF2 AuthTok mismatch: JS=%s vs Go=%s", parsed.AuthTok, wantAuthTok)
	}
	if parsed.RoomKeyHex != wantRoomKeyHex {
		t.Fatalf("PBKDF2 RoomMasterKey mismatch: JS=%s vs Go=%s", parsed.RoomKeyHex, wantRoomKeyHex)
	}
	if parsed.OpenedChunkStr != string(plainChunk) {
		t.Fatalf("JS failed to decrypt Go ChaCha20-Poly1305 chunk: got %q", parsed.OpenedChunkStr)
	}
	if !parsed.TamperRejected {
		t.Fatalf("JS Poly1305 failed to reject tampered ciphertext!")
	}

	// Open JS X25519 + ChaCha20-Poly1305 envelope on the Go Hub side!
	goEnvKey, err := hubKX.DeriveSharedKey(parsed.Env.ClientPublicKey)
	if err != nil {
		t.Fatalf("Hub DeriveSharedKey failed: %v", err)
	}
	var envPayload map[string]string
	if err := crypto.OpenEnvelope(goEnvKey, &parsed.Env, "join-req", &envPayload); err != nil {
		t.Fatalf("Go failed to open JS X25519 envelope: %v", err)
	}
	if envPayload["room_id"] != roomID || envPayload["auth_token"] != wantAuthTok {
		t.Fatalf("unexpected decrypted envelope payload: %+v", envPayload)
	}

	if parsed.HMAC != wantHMAC {
		t.Fatalf("HMAC mismatch")
	}
	for _, sz := range sizes {
		if parsed.B3[sz] != wantB3[sz] {
			t.Fatalf("BLAKE3 mismatch at size=%d", sz)
		}
	}
}
