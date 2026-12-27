package server

import (
	"bytes"
	"io"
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

func TestReadBodyZstdCloneSecondRead(t *testing.T) {
	h := NewHandler(Config{MaxPayloadBytes: 1 << 20})
	plain := []byte(`{"model":"x","messages":[{"role":"user","content":"hi"}]}`)
	req := httptest.NewRequest("POST", "/v1/messages", bytes.NewReader(zstdEncode(t, plain)))
	req.Header.Set("Content-Encoding", "zstd")
	rec := httptest.NewRecorder()
	got, berr := h.readBody(rec, req)
	if berr != nil {
		t.Fatalf("first readBody berr=%v", berr)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("first readBody got %q want %q", got, plain)
	}
	// /v1/messages、/v1/responses 会 clone 请求后把 body 换成明文再调一次 readBody；
	// 头若没清掉，明文会被当成 zstd 再解一遍（magic number mismatch）。
	r2 := req.Clone(req.Context())
	r2.Body = io.NopCloser(bytes.NewReader(got))
	rec2 := httptest.NewRecorder()
	got2, berr2 := h.readBody(rec2, r2)
	if berr2 != nil {
		t.Fatalf("second readBody berr=%v", berr2)
	}
	if !bytes.Equal(got2, plain) {
		t.Fatalf("second readBody got %q want %q", got2, plain)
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
