package server

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func zstdEncode(t *testing.T, src []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(src); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestReadBodyZstd(t *testing.T) {
	h := NewHandler(Config{MaxPayloadBytes: 1 << 20})
	plain := []byte(`{"model":"x","messages":[{"role":"user","content":"hi"}]}`)
	req := httptest.NewRequest("POST", "/v1/chat/completions", bytes.NewReader(zstdEncode(t, plain)))
	req.Header.Set("Content-Encoding", "zstd")
	rec := httptest.NewRecorder()
	got, berr := h.readBody(rec, req)
	if berr != nil {
		t.Fatalf("berr=%v", berr)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q want %q", got, plain)
	}
}

func TestReadBodyZstdTooLarge(t *testing.T) {
	h := NewHandler(Config{MaxPayloadBytes: 1 << 10})
	big := []byte(strings.Repeat("a", 8<<10))
	req := httptest.NewRequest("POST", "/v1/chat/completions", bytes.NewReader(zstdEncode(t, big)))
	req.Header.Set("Content-Encoding", "zstd")
	rec := httptest.NewRecorder()
	_, berr := h.readBody(rec, req)
	if berr == nil || !berr.TooLarge {
		t.Fatalf("want TooLarge, got %v", berr)
	}
}

func TestReadBodyUnsupportedEncoding(t *testing.T) {
	h := NewHandler(Config{MaxPayloadBytes: 1 << 20})
	req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader("x"))
	req.Header.Set("Content-Encoding", "br")
	rec := httptest.NewRecorder()
	_, berr := h.readBody(rec, req)
	if berr == nil || berr.Status != 415 {
		t.Fatalf("want 415, got %v", berr)
	}
}
