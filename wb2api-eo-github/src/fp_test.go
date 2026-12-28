package main

// fp_test.go uTLS 指纹拨号的真实握手验证（联网跑）。

import (
	"net/http"
	"testing"
	"time"
)

func TestLiveTLSHandshake(t *testing.T) {
	tr := newUpstreamTransport("")
	c := &http.Client{Transport: tr, Timeout: 25 * time.Second}
	resp, err := c.Get("https://www.codebuddy.ai/v2/plugin/auth/state?platform=workbuddy-ai")
	if err != nil {
		t.Fatalf("handshake/request failed: %v", err)
	}
	defer resp.Body.Close()
	t.Logf("HTTP %d via uTLS spec=%s", resp.StatusCode, OfficialJA4)
	if resp.StatusCode == 0 {
		t.Fatal("no status")
	}

	// 第二次请求复用连接池（idle conn 走同一条 utls 连接）
	resp2, err := c.Get("https://www.codebuddy.ai/healthz")
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	resp2.Body.Close()
	t.Logf("HTTP %d (reused conn)", resp2.StatusCode)
}
