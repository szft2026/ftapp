package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDoChatGzipOutbound(t *testing.T) {
	var gotEnc string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEnc = r.Header.Get("Content-Encoding")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	body := []byte(`{"model":"x","messages":[{"role":"user","content":"` + strings.Repeat("a", 2000) + `"}]}`)
	cfg := GwConfig{UpstreamBase: srv.URL}
	cred := &Credential{Realm: "global", AccessToken: "t", UID: "u"}
	resp, err := DoChat(context.Background(), cfg, cred, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if gotEnc != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", gotEnc)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gotBody))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(zr)
	if !bytes.Equal(out, body) {
		t.Fatalf("decompressed body mismatch")
	}
}
