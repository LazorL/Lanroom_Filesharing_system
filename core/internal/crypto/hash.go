package crypto

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"lukechampine.com/blake3"
)

const streamBufferSize = 128 * 1024 // 128 KB fixed streaming buffer (prevents OOM)

// StreamBLAKE3 computes the 256-bit BLAKE3 hex digest of r using a fixed-size buffer.
func StreamBLAKE3(r io.Reader) (string, int64, error) {
	h := blake3.New(32, nil)
	buf := make([]byte, streamBufferSize)
	n, err := io.CopyBuffer(h, r, buf)
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// FileBLAKE3 computes the 256-bit BLAKE3 hex digest of a file on disk without loading it into memory.
func FileBLAKE3(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	return StreamBLAKE3(f)
}

// RandomHex returns a cryptographically random hex string of nBytes bytes (2*nBytes hex chars).
func RandomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewUUID generates an RFC 4122 v4 UUID string.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
