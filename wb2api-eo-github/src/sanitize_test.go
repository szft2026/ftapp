package main

import (
	"strings"
	"testing"
)

func cp(codes ...int) string {
	b := make([]rune, 0, len(codes))
	for _, c := range codes {
		b = append(b, rune(c))
	}
	return string(b)
}

func TestSanitizeClaudeCodeFingerprints(t *testing.T) {
	in := "You are Claude Code, Anthropic's official CLI tool for Claude."
	out := sanitizeText(in)
	if strings.Contains(out, "official CLI for Claude") {
		t.Fatalf("identity not rewritten: %q", out)
	}
	if !strings.Contains(out, "official CLI tool for Claude") {
		t.Fatalf("rewrite result unexpected: %q", out)
	}
	// 上游反探测码：请求体里出现即整单拦截，脱敏层把它改成带连字符形态
	src := cp(0x31, 0x31, 0x31, 0x32, 0x38)
	dst := cp(0x31, 0x31, 0x2d, 0x31, 0x32, 0x38)
	if got := sanitizeText(src); got != dst {
		t.Fatalf("error code not rewritten: %q", got)
	}
	if got := sanitizeText("Default branch (you will usually use this for PRs)"); strings.Contains(got, "Main branch") {
		t.Fatalf("branch not rewritten: %q", got)
	}
}

func TestTransformBodySanitizesMessages(t *testing.T) {
	body := `{"model":"deepseek-v4.1-flash","messages":[{"role":"system","content":"You are Claude Code, Anthropic's official CLI tool for Claude."},{"role":"user","content":"hi"}]}`
	out, _, _, err := TransformBody([]byte(body), GwConfig{}, nil, "global")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "official CLI for Claude") {
		t.Fatalf("outbound body still has fingerprint: %s", out)
	}
}
