package main

import "testing"

func TestThinkTagSplit(t *testing.T) {
	think, body := SplitThinkTags("<think:abc>reason</think:abc>hello")
	if think != "reason" || body != "hello" {
		t.Fatalf("think=%q body=%q", think, body)
	}
	// 不以标签开头：原样当正文
	think, body = SplitThinkTags("plain <think:x> text")
	if think != "" || body != "plain <think:x> text" {
		t.Fatalf("think=%q body=%q", think, body)
	}
	// 流式跨片：标签被切在两片里
	var tt ThinkTag
	var th, bd string
	for _, p := range []string{"<thi", "nk:ab", "c>reason", "</think", ":abc>body"} {
		a, b := tt.Feed(p)
		th += a
		bd += b
	}
	a, b := tt.Flush()
	th += a
	bd += b
	if th != "reason" || bd != "body" {
		t.Fatalf("think=%q body=%q", th, bd)
	}
	// 末尾残留：没闭合的标签 flush 时按正文发出去，不丢内容
	think, body = SplitThinkTags("<think:x>half")
	if think != "half" || body != "" {
		t.Fatalf("think=%q body=%q", think, body)
	}
}
