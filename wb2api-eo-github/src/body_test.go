package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http/httptest"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func zstdCompress(t *testing.T, src []byte) []byte {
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

func TestReadInboundBodyZstd(t *testing.T) {
	plain := []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`)
	req := httptest.NewRequest("POST", "/v1/chat/completions", bytes.NewReader(zstdCompress(t, plain)))
	req.Header.Set("Content-Encoding", "zstd")
	got, berr := readInboundBody(req)
	if berr != nil {
		t.Fatalf("unexpected error: %+v", berr)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q want %q", got, plain)
	}
}

func TestReadInboundBodyPlain(t *testing.T) {
	plain := []byte(`{"ok":true}`)
	req := httptest.NewRequest("POST", "/v1/chat/completions", bytes.NewReader(plain))
	got, berr := readInboundBody(req)
	if berr != nil || !bytes.Equal(got, plain) {
		t.Fatalf("got %q err %+v", got, berr)
	}
}

func TestReadInboundBodyUnsupportedEncoding(t *testing.T) {
	req := httptest.NewRequest("POST", "/v1/chat/completions", bytes.NewReader([]byte("x")))
	req.Header.Set("Content-Encoding", "br")
	_, berr := readInboundBody(req)
	if berr == nil || berr.Status != 415 {
		t.Fatalf("want 415, got %+v", berr)
	}
}

func TestReadInboundBodyDecompressLimit(t *testing.T) {
	t.Setenv("WB2_MAX_DECOMPRESSED_MB", "1")
	big := bytes.Repeat([]byte("a"), 2<<20)
	req := httptest.NewRequest("POST", "/v1/chat/completions", bytes.NewReader(zstdCompress(t, big)))
	req.Header.Set("Content-Encoding", "zstd")
	_, berr := readInboundBody(req)
	if berr == nil || berr.Status != 413 {
		t.Fatalf("want 413, got %+v", berr)
	}
}

func TestGzipBodyRoundTrip(t *testing.T) {
	src := bytes.Repeat([]byte("hello world "), 200)
	z, err := gzipBody(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(z) >= len(src) {
		t.Fatalf("gzip did not shrink: %d >= %d", len(z), len(src))
	}
	zr, err := gzip.NewReader(bytes.NewReader(z))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, src) {
		t.Fatalf("roundtrip mismatch")
	}
}
