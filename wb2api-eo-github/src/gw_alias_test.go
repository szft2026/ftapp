package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestModelAlias(t *testing.T) {
	body := `{"model":"deepseek-v4.1-flash-1214","messages":[{"role":"user","content":"hi"}]}`
	out, _, _, err := TransformBody([]byte(body), GwConfig{}, nil, "global")
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	json.Unmarshal(out, &obj)
	if obj["model"] != "deepseek-v4.1-flash" {
		t.Fatalf("alias not routed: %v", obj["model"])
	}
	// 带前缀同样生效
	body2 := `{"model":"global:deepseek-v4.1-flash-1214","messages":[{"role":"user","content":"hi"}]}`
	out2, _, _, _ := TransformBody([]byte(body2), GwConfig{}, nil, "global")
	var obj2 map[string]any
	json.Unmarshal(out2, &obj2)
	if obj2["model"] != "deepseek-v4.1-flash" {
		t.Fatalf("alias with prefix not routed: %v", obj2["model"])
	}
	// 原名不受影响
	body3 := `{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`
	out3, _, _, _ := TransformBody([]byte(body3), GwConfig{}, nil, "global")
	if !strings.Contains(string(out3), `"model":"deepseek-v4.1-flash"`) {
		t.Fatalf("original name broken")
	}
}
