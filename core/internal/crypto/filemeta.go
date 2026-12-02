package crypto

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

const PlainChunkSize = 4 << 20

type FileEnvelope struct {
	V              int    `json:"v"`
	Alg            string `json:"alg"`
	Kind           string `json:"kind"`
	PlainChunkSize int64  `json:"plain_chunk_size"`
	EncChunkSize   int64  `json:"enc_chunk_size"`
	BaseNonce      string `json:"base_nonce"`
	MetaNonce      string `json:"meta_nonce"`
	WrappedMeta    string `json:"wrapped_meta"`
}

// The server verifies envelope structure. Only a room member can authenticate the contents.
func ValidFileEnvelope(raw string, chunkSize, totalSize int64) bool {
	var e FileEnvelope
	if json.Unmarshal([]byte(raw), &e) != nil || e.V != 1 || e.Kind != "file" || e.Alg != "chacha20-poly1305" ||
		e.PlainChunkSize != PlainChunkSize || e.EncChunkSize != PlainChunkSize+AuthTagSize || chunkSize != e.EncChunkSize || totalSize < 0 {
		return false
	}
	wrapped, err := base64.StdEncoding.DecodeString(e.WrappedMeta)
	if err != nil || len(wrapped) <= AuthTagSize {
		return false
	}
	base, err := hex.DecodeString(e.BaseNonce)
	if err != nil || len(base) != 8 {
		return false
	}
	nonce, err := hex.DecodeString(e.MetaNonce)
	tail := totalSize % chunkSize
	return err == nil && len(nonce) == 12 && (tail == 0 || tail > AuthTagSize)
}
