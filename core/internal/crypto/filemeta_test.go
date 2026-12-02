package crypto

import (
	"encoding/json"
	"testing"
)

func TestFileEnvelopeBounds(t *testing.T) {
	valid := FileEnvelope{V: 1, Kind: "file", Alg: "chacha20-poly1305", PlainChunkSize: PlainChunkSize,
		EncChunkSize: PlainChunkSize + AuthTagSize, BaseNonce: "0000000000000000", MetaNonce: "000000000000000000000000",
		WrappedMeta: "dGVzdC1jaXBoZXJ0ZXh0LXdpdGgtdGFn"}
	for _, tc := range []struct {
		name   string
		modify func(*FileEnvelope)
		valid  bool
	}{
		{"supported", func(*FileEnvelope) {}, true}, {"nonce length", func(e *FileEnvelope) { e.BaseNonce = "00" }, false},
		{"chunk size", func(e *FileEnvelope) { e.EncChunkSize++ }, false}, {"version", func(e *FileEnvelope) { e.V++ }, false},
	} {
		e := valid
		tc.modify(&e)
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if ValidFileEnvelope(string(raw), e.EncChunkSize, 0) != tc.valid {
			t.Error(tc.name)
		}
	}
}
