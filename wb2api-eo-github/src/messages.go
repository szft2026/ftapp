package main

// messages.go Anthropic Messages API 入站：POST /v1/messages（+ /v1/messages/count_tokens）
// 把 Anthropic 请求转成 chat 请求，复用 chatCompletions 的多账号池管道，再把结果转回
// Anthropic 格式（非流式 JSON / 流式 SSE 事件序列）。
//
// 覆盖：system、messages（text / image / tool_use / tool_result / thinking 丢弃）、
// tools（input_schema → function）、tool_choice、thinking/effort、stop_sequences、stream。
// 不做：web_search 等 Anthropic 服务端工具（直接丢弃并在 system 里说明）。

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// ---------- 小工具 ----------

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func asNum(v any) float64 {
	f, _ := v.(float64)
	return f
}

func asContentString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var b strings.Builder
		for _, p := range t {
			m, ok := p.(map[string]any)
			if !ok {
				continue
			}
			b.WriteString(blockText(m))
		}
		return b.String()
	default:
		return asString(v)
	}
}

func blockText(m map[string]any) string {
	if t := asString(m["text"]); t != "" || m["text"] != nil {
		return t
	}
	if t := asString(m["thinking"]); t != "" {
		return t
	}
	if c, ok := m["content"]; ok {
		return asContentString(c)
	}
	return ""
}

func mustJSON(v any) string {
	if v == nil {
		return "{}"
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func messageText(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return asContentString(v)
}

func parseToolInput(v any) any {
	switch t := v.(type) {
	case nil:
		return map[string]any{}
	case map[string]any:
		return t
	case string:
		if t == "" {
			return map[string]any{}
		}
		var parsed any
		if json.Unmarshal([]byte(t), &parsed) != nil || parsed == nil {
			return map[string]any{"raw": t}
		}
		if _, ok := parsed.(map[string]any); ok {
			return parsed
		}
		return map[string]any{"value": parsed}
	default:
		return map[string]any{"value": t}
	}
}

func msgID(id string) string {
	if id == "" {
		id = "wb2api"
	}
	if strings.HasPrefix(id, "msg_") {
		return id
	}
	return "msg_" + id
}

func anthropicStop(fr string) string {
	switch fr {
	case "length", "max_tokens":
		return "max_tokens"
	case "tool_calls", "function_call":
		return "tool_use"
	case "content_filter":
		return "refusal"
	default:
		return "end_turn"
	}
}

func anthropicErrType(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return "invalid_request_error"
	case http.StatusUnauthorized:
		return "authentication_error"
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusNotFound:
		return "not_found_error"
	case http.StatusTooManyRequests:
		return "rate_limit_error"
	case http.StatusServiceUnavailable, 529:
		return "overloaded_error"
	default:
		return "api_error"
	}
}

func writeAnthropicError(w http.ResponseWriter, status int, typ, msg string) {
	writeJSON(w, status, map[string]any{
		"type":  "error",
		"error": map[string]any{"type": typ, "message": msg},
	})
}

func anthropicErrorBody(status int, obj map[string]any) []byte {
	msg := "upstream error"
	if e, ok := obj["error"].(map[string]any); ok {
		if m := asString(e["message"]); m != "" {
			msg = m
		}
	}
	raw, _ := json.Marshal(map[string]any{
		"type":  "error",
		"error": map[string]any{"type": anthropicErrType(status), "message": msg},
	})
	return raw
}

func anthropicUsage(v any) map[string]any {
	out := map[string]any{"input_tokens": 0, "output_tokens": 0}
	u, _ := v.(map[string]any)
	if u == nil {
		return out
	}
	if n, ok := u["prompt_tokens"]; ok {
		out["input_tokens"] = n
	}
	if n, ok := u["completion_tokens"]; ok {
		out["output_tokens"] = n
	}
	if n, ok := usageCachedTokens(u); ok {
		out["cache_read_input_tokens"] = n
	}
	if n, ok := u["prompt_cache_write_tokens"]; ok {
		out["cache_creation_input_tokens"] = n
	}
	hit, _ := usageCachedTokens(u)
	sub := hit + asNum(u["prompt_cache_write_tokens"])
	if sub > 0 {
		in := asNum(out["input_tokens"]) - sub
		if in < 0 {
			in = 0
		}
		out["input_tokens"] = in
	}
	return out
}

// ---------- 入站：Anthropic → chat ----------

func messagesToChat(src []byte) ([]byte, error) {
	var obj map[string]any
	if err := json.Unmarshal(src, &obj); err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, k := range []string{"model", "stream", "temperature", "top_p", "max_tokens"} {
		if v, ok := obj[k]; ok {
			out[k] = v
		}
	}
	if v, ok := obj["stop_sequences"]; ok {
		out["stop"] = v
	}
	if md, ok := obj["metadata"].(map[string]any); ok {
		if u, ok := md["user_id"]; ok {
			out["user"] = u
		}
	}
	switch tc := obj["tool_choice"].(type) {
	case string:
		out["tool_choice"] = tc
	case map[string]any:
		if c, ok := mapAnthropicToolChoice(tc); ok {
			out["tool_choice"] = c
		}
		if dis, ok := tc["disable_parallel_tool_use"].(bool); ok && dis {
			out["parallel_tool_calls"] = false
		}
	}
	var tools []any
	var skipped []string
	if raw, ok := obj["tools"].([]any); ok {
		tools, skipped = anthropicTools(raw)
		if len(tools) > 0 {
			out["tools"] = tools
		}
	}
	if e := effortFromMessages(obj); e != "" {
		out["reasoning_effort"] = e
	}
	if rf := responseFormatFromMessages(obj); rf != nil {
		out["response_format"] = rf
	}
	msgs := []any{}
	if sys := systemText(obj["system"]); sys != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": sys})
	}
	if note := skippedToolsNote(skipped); note != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": note})
	}
	if in, ok := obj["messages"].([]any); ok {
		msgs = append(msgs, convertAnthropicMessages(in)...)
	}
	out["messages"] = msgs
	return json.Marshal(out)
}

func responseFormatFromMessages(obj map[string]any) map[string]any {
	oc, _ := obj["output_config"].(map[string]any)
	if oc == nil {
		return nil
	}
	f, _ := oc["format"].(map[string]any)
	if f == nil || asString(f["type"]) != "json_schema" {
		return nil
	}
	schema, ok := f["schema"].(map[string]any)
	if !ok {
		return nil
	}
	return map[string]any{
		"type": "json_schema",
		"json_schema": map[string]any{
			"name":   "response",
			"strict": true,
			"schema": schema,
		},
	}
}

func effortFromMessages(obj map[string]any) string {
	if oc, ok := obj["output_config"].(map[string]any); ok {
		if e := asString(oc["effort"]); e != "" {
			return e
		}
	}
	th, _ := obj["thinking"].(map[string]any)
	if th == nil {
		return ""
	}
	switch strings.ToLower(asString(th["type"])) {
	case "disabled":
		return "none"
	case "enabled":
		n, ok := th["budget_tokens"].(float64)
		if !ok || n <= 0 {
			return ""
		}
		switch {
		case n >= 32000:
			return "xhigh"
		case n >= 16000:
			return "high"
		case n >= 8000:
			return "medium"
		default:
			return "low"
		}
	default:
		return ""
	}
}

func skippedToolsNote(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return "These Anthropic server tools are not available here: " + strings.Join(names, ", ") + ". Do not call them."
}

func systemText(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var b strings.Builder
		for i, p := range t {
			m, ok := p.(map[string]any)
			if !ok {
				continue
			}
			text := asString(m["text"])
			if text == "" {
				continue
			}
			if i > 0 && b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(text)
		}
		return b.String()
	default:
		return ""
	}
}

func mapAnthropicToolChoice(m map[string]any) (any, bool) {
	switch asString(m["type"]) {
	case "auto":
		return "auto", true
	case "any":
		return "required", true
	case "none":
		return "none", true
	case "tool":
		return map[string]any{"type": "function", "function": map[string]any{"name": asString(m["name"])}}, true
	default:
		return nil, false
	}
}

func anthropicTools(tools []any) (out []any, skipped []string) {
	out = make([]any, 0, len(tools))
	for _, t := range tools {
		m, ok := t.(map[string]any)
		if !ok {
			continue
		}
		if _, ok := m["function"].(map[string]any); ok {
			out = append(out, m)
			continue
		}
		if _, ok := m["input_schema"]; !ok {
			if n := asString(m["name"]); n != "" {
				skipped = append(skipped, n)
			} else if ty := asString(m["type"]); ty != "" {
				skipped = append(skipped, ty)
			}
			continue
		}
		fn := map[string]any{"name": asString(m["name"])}
		if d, ok := m["description"]; ok {
			fn["description"] = d
		}
		fn["parameters"] = m["input_schema"]
		out = append(out, map[string]any{"type": "function", "function": fn})
	}
	return out, skipped
}

func convertAnthropicMessages(in []any) []any {
	var out, toolImgs []any
	flushImgs := func() {
		if len(toolImgs) == 0 {
			return
		}
		out = append(out, map[string]any{
			"role":    "user",
			"content": append([]any{map[string]any{"type": "text", "text": "[images from tool results]"}}, toolImgs...),
		})
		toolImgs = nil
	}
	for _, it := range in {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		role := asString(m["role"])
		if role == "" {
			role = "user"
		}
		if blocks, isBlocks := m["content"].([]any); !isBlocks || !hasToolResult(blocks) {
			flushImgs()
		}
		switch c := m["content"].(type) {
		case string:
			out = append(out, map[string]any{"role": role, "content": c})
		case []any:
			msgs, imgs := blocksToMessages(role, c)
			out = append(out, msgs...)
			toolImgs = append(toolImgs, imgs...)
		default:
			if s := asString(m["content"]); s != "" {
				out = append(out, map[string]any{"role": role, "content": s})
			}
		}
	}
	flushImgs()
	return out
}

func hasToolResult(blocks []any) bool {
	for _, b := range blocks {
		if m, ok := b.(map[string]any); ok && asString(m["type"]) == "tool_result" {
			return true
		}
	}
	return false
}

func blocksToMessages(role string, blocks []any) (msgs []any, imgs []any) {
	var toolCalls, toolMsgs, parts []any
	var texts []string
	hasNonText := false
	for _, b := range blocks {
		m, ok := b.(map[string]any)
		if !ok {
			continue
		}
		switch asString(m["type"]) {
		case "thinking", "redacted_thinking":
			continue
		case "tool_use", "server_tool_use":
			toolCalls = append(toolCalls, map[string]any{
				"id":   asString(m["id"]),
				"type": "function",
				"function": map[string]any{
					"name":      asString(m["name"]),
					"arguments": mustJSON(m["input"]),
				},
			})
		case "tool_result":
			txt, toolImgs := splitToolResultImages(m["content"])
			if e, ok := m["is_error"].(bool); ok && e {
				txt = "error: " + txt
			}
			toolMsgs = append(toolMsgs, map[string]any{
				"role":         "tool",
				"tool_call_id": asString(m["tool_use_id"]),
				"content":      txt,
			})
			imgs = append(imgs, toolImgs...)
		case "image":
			hasNonText = true
			parts = append(parts, imagePart(m))
		case "document":
			hasNonText = true
			parts = append(parts, map[string]any{"type": "text", "text": documentText(m)})
		default:
			t := blockText(m)
			texts = append(texts, t)
			parts = append(parts, map[string]any{"type": "text", "text": t})
		}
	}
	out := append([]any{}, toolMsgs...)
	if len(toolCalls) == 0 && len(texts) == 0 && !hasNonText {
		return out, imgs
	}
	msg := map[string]any{"role": role}
	if len(toolCalls) > 0 {
		msg["tool_calls"] = toolCalls
	}
	if hasNonText {
		msg["content"] = parts
	} else if len(texts) > 0 {
		msg["content"] = strings.Join(texts, "")
	} else {
		msg["content"] = ""
	}
	return append(out, msg), imgs
}

func splitToolResultImages(v any) (string, []any) {
	blocks, ok := v.([]any)
	if !ok {
		return asContentString(v), nil
	}
	var texts []string
	var imgs []any
	for _, b := range blocks {
		m, ok := b.(map[string]any)
		if !ok {
			continue
		}
		switch asString(m["type"]) {
		case "image":
			imgs = append(imgs, imagePart(m))
		case "document":
			texts = append(texts, documentText(m))
		default:
			texts = append(texts, blockText(m))
		}
	}
	return strings.Join(texts, ""), imgs
}

func imagePart(m map[string]any) map[string]any {
	url := ""
	if src, ok := m["source"].(map[string]any); ok {
		switch asString(src["type"]) {
		case "base64":
			url = "data:" + asString(src["media_type"]) + ";base64," + asString(src["data"])
		default:
			url = asString(src["url"])
		}
	}
	return map[string]any{"type": "image_url", "image_url": map[string]any{"url": url}}
}

func documentText(m map[string]any) string {
	title := asString(m["title"])
	src, _ := m["source"].(map[string]any)
	var body string
	if src != nil {
		switch asString(src["type"]) {
		case "text":
			body = asString(src["data"])
		case "content":
			body = asContentString(src["content"])
		case "base64":
			body = "[document " + asString(src["media_type"]) + " omitted]"
		case "url":
			body = asString(src["url"])
		}
	}
	if title != "" {
		return title + "\n" + body
	}
	return body
}

// ---------- 出站：chat → Anthropic ----------

func chatCompletionToMessage(obj map[string]any) map[string]any {
	id, _ := obj["id"].(string)
	model, _ := obj["model"].(string)
	var msg map[string]any
	fr := ""
	if chs, ok := obj["choices"].([]any); ok && len(chs) > 0 {
		if c, ok := chs[0].(map[string]any); ok {
			msg, _ = c["message"].(map[string]any)
			fr, _ = c["finish_reason"].(string)
		}
	}
	content := []any{}
	if msg != nil {
		rc, _ := msg["reasoning_content"].(string)
		// reasoning parser 偶发把整段 CoT 当正文下发：正文里的 <think:SUF>…</think:SUF>
		// 归到同一个 thinking 块，别当正文发出去。
		inline, text := SplitThinkTags(messageText(msg["content"]))
		if rc != "" || inline != "" {
			content = append(content, map[string]any{"type": "thinking", "thinking": rc + inline})
		}
		if text != "" {
			content = append(content, map[string]any{"type": "text", "text": text})
		}
		if tcs, ok := msg["tool_calls"].([]any); ok {
			for _, tci := range tcs {
				tc, _ := tci.(map[string]any)
				if tc == nil {
					continue
				}
				fn, _ := tc["function"].(map[string]any)
				name := ""
				var args any
				if fn != nil {
					name = asString(fn["name"])
					args = fn["arguments"]
				}
				content = append(content, map[string]any{
					"type":  "tool_use",
					"id":    asString(tc["id"]),
					"name":  name,
					"input": parseToolInput(args),
				})
			}
		}
	}
	return map[string]any{
		"id":            msgID(id),
		"type":          "message",
		"role":          "assistant",
		"model":         model,
		"content":       content,
		"stop_reason":   anthropicStop(fr),
		"stop_sequence": nil,
		"usage":         anthropicUsage(obj["usage"]),
	}
}

// ---------- messagesWriter：把 chatCompletions 的输出改写成 Anthropic 格式 ----------

type messagesWriter struct {
	http.ResponseWriter
	stream  bool
	status  int
	hdrSent bool
	rest    []byte
	body    []byte
	x       anthState
	tt      ThinkTag // 正文里漏出的 <think:SUF> 标签拆分
}

type anthState struct {
	started, failed, done bool
	id, model, stop       string
	thinkOpen             bool
	thinkIdx              int
	textOpen              bool
	textIdx, next         int
	tools                 map[int]*anthTool
	toolOrder             []int
	usage                 map[string]any
	fed                   bool
	full                  bool
}

type anthTool struct {
	idx            int
	block          int
	id, name       string
	args           strings.Builder
	opened, closed bool
}

func (w *messagesWriter) Header() http.Header { return w.ResponseWriter.Header() }

func (w *messagesWriter) WriteHeader(code int) { w.status = code }

func (w *messagesWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *messagesWriter) Write(p []byte) (int, error) {
	if w.stream && strings.Contains(w.Header().Get("Content-Type"), "event-stream") {
		w.rest = append(w.rest, p...)
		for {
			i := bytes.Index(w.rest, []byte("\n\n"))
			if i < 0 {
				break
			}
			frame := string(bytes.TrimSpace(w.rest[:i]))
			w.rest = w.rest[i+2:]
			if err := w.handleFrame(frame); err != nil {
				return len(p), err
			}
		}
		return len(p), nil
	}
	w.body = append(w.body, p...)
	return len(p), nil
}

func (w *messagesWriter) finish() {
	if w.stream {
		if strings.Contains(w.Header().Get("Content-Type"), "event-stream") || w.hdrSent {
			if w.x.started && !w.x.done && !w.x.failed {
				_ = w.closeAndStop()
			}
			return
		}
		_ = w.emitJSONError()
		return
	}
	w.flushJSON()
}

func (w *messagesWriter) flushJSON() {
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	if len(w.body) == 0 {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	var obj map[string]any
	if json.Unmarshal(w.body, &obj) != nil {
		w.ResponseWriter.WriteHeader(status)
		_, _ = w.ResponseWriter.Write(w.body)
		return
	}
	if _, ok := obj["error"]; ok {
		w.ResponseWriter.WriteHeader(status)
		_, _ = w.ResponseWriter.Write(anthropicErrorBody(status, obj))
		return
	}
	msg := chatCompletionToMessage(obj)
	raw, err := json.Marshal(msg)
	if err != nil {
		w.ResponseWriter.WriteHeader(status)
		_, _ = w.ResponseWriter.Write(w.body)
		return
	}
	w.ResponseWriter.WriteHeader(status)
	_, _ = w.ResponseWriter.Write(raw)
}

func (w *messagesWriter) emitJSONError() error {
	var obj map[string]any
	_ = json.Unmarshal(w.body, &obj)
	msg := "upstream error"
	if e, ok := obj["error"].(map[string]any); ok {
		if m := asString(e["message"]); m != "" {
			msg = m
		}
	}
	status := w.status
	if status == 0 {
		status = http.StatusInternalServerError
	}
	return w.emitError(msg, anthropicErrType(status))
}

func (w *messagesWriter) handleFrame(frame string) error {
	if w.x.failed || w.x.done {
		return nil
	}
	if strings.HasPrefix(frame, "data: [DONE]") {
		return w.closeAndStop()
	}
	payload, ok := strings.CutPrefix(frame, "data: ")
	if !ok {
		return nil
	}
	var obj map[string]any
	if json.Unmarshal([]byte(payload), &obj) != nil {
		return nil
	}
	if errObj, ok := obj["error"]; ok {
		msg := "upstream error"
		if e, ok := errObj.(map[string]any); ok {
			if m := asString(e["message"]); m != "" {
				msg = m
			}
		}
		return w.emitError(msg, "api_error")
	}
	return w.handleChunk(obj)
}

func (w *messagesWriter) handleChunk(obj map[string]any) error {
	if err := w.ensureStart(obj); err != nil {
		return err
	}
	if u, ok := obj["usage"].(map[string]any); ok {
		w.x.usage = normalizeUsageCacheAliases(u)
	}
	chs, _ := obj["choices"].([]any)
	if len(chs) == 0 {
		return nil
	}
	c, _ := chs[0].(map[string]any)
	if c == nil {
		return nil
	}
	emitFields := func(d map[string]any) error {
		if rc, ok := d["reasoning_content"].(string); ok && rc != "" {
			if err := w.emitThinking(rc); err != nil {
				return err
			}
		}
		if s, ok := d["content"].(string); ok && s != "" {
			// 上游 reasoning parser 偶发把整段 CoT 当正文下发（正文首尾带
			// <think:SUF>）。拆开后控制 token 不进 text_delta。
			think, body := w.tt.Feed(s)
			if err := w.emitThinking(think); err != nil {
				return err
			}
			if err := w.emitText(body); err != nil {
				return err
			}
		}
		if tcs, ok := d["tool_calls"].([]any); ok && len(tcs) > 0 {
			return w.onTools(tcs)
		}
		return nil
	}
	if msg, ok := c["message"].(map[string]any); ok && !w.x.fed {
		w.x.full = true
		if err := emitFields(msg); err != nil {
			return err
		}
	} else if !w.x.full {
		if d, _ := c["delta"].(map[string]any); d != nil {
			if err := emitFields(d); err != nil {
				return err
			}
		}
	}
	if fr, ok := c["finish_reason"].(string); ok && fr != "" {
		w.x.stop = fr
	}
	return nil
}

func (w *messagesWriter) ensureStart(obj map[string]any) error {
	if w.x.started {
		return nil
	}
	w.x.started = true
	if obj != nil {
		w.x.id, _ = obj["id"].(string)
		w.x.model, _ = obj["model"].(string)
	}
	return w.emit("message_start", map[string]any{
		"message": map[string]any{
			"id":            msgID(w.x.id),
			"type":          "message",
			"role":          "assistant",
			"content":       []any{},
			"model":         w.x.model,
			"stop_reason":   nil,
			"stop_sequence": nil,
			"usage":         map[string]any{"input_tokens": 0, "output_tokens": 0},
		},
	})
}

func (w *messagesWriter) emitThinking(s string) error {
	if s == "" {
		return nil
	}
	if err := w.ensureThinking(); err != nil {
		return err
	}
	w.x.fed = true
	return w.emit("content_block_delta", map[string]any{
		"index": w.x.thinkIdx,
		"delta": map[string]any{"type": "thinking_delta", "thinking": s},
	})
}

func (w *messagesWriter) emitText(s string) error {
	if s == "" {
		return nil
	}
	if err := w.ensureText(); err != nil {
		return err
	}
	w.x.fed = true
	return w.emit("content_block_delta", map[string]any{
		"index": w.x.textIdx,
		"delta": map[string]any{"type": "text_delta", "text": s},
	})
}

func (w *messagesWriter) ensureThinking() error {
	if w.x.thinkOpen {
		return nil
	}
	if w.x.textOpen {
		if err := w.emit("content_block_stop", map[string]any{"index": w.x.textIdx}); err != nil {
			return err
		}
		w.x.textOpen = false
	}
	w.x.thinkIdx = w.x.next
	w.x.next++
	w.x.thinkOpen = true
	return w.emit("content_block_start", map[string]any{
		"index":         w.x.thinkIdx,
		"content_block": map[string]any{"type": "thinking", "thinking": ""},
	})
}

func (w *messagesWriter) closeThinking() error {
	if !w.x.thinkOpen {
		return nil
	}
	w.x.thinkOpen = false
	return w.emit("content_block_stop", map[string]any{"index": w.x.thinkIdx})
}

func (w *messagesWriter) ensureText() error {
	if err := w.closeThinking(); err != nil {
		return err
	}
	if w.x.textOpen {
		return nil
	}
	w.x.textIdx = w.x.next
	w.x.next++
	w.x.textOpen = true
	return w.emit("content_block_start", map[string]any{
		"index":         w.x.textIdx,
		"content_block": map[string]any{"type": "text", "text": ""},
	})
}

func (w *messagesWriter) onTools(tcs []any) error {
	if w.x.tools == nil {
		w.x.tools = map[int]*anthTool{}
	}
	for _, tci := range tcs {
		tc, _ := tci.(map[string]any)
		if tc == nil {
			continue
		}
		idx := 0
		if v, ok := tc["index"].(float64); ok {
			idx = int(v)
		}
		acc, ok := w.x.tools[idx]
		if !ok {
			acc = &anthTool{idx: idx}
			w.x.tools[idx] = acc
			w.x.toolOrder = append(w.x.toolOrder, idx)
		}
		if id := asString(tc["id"]); id != "" {
			acc.id = id
		}
		fn, _ := tc["function"].(map[string]any)
		args := ""
		if fn != nil {
			if n := asString(fn["name"]); n != "" {
				acc.name = n
			}
			args = asString(fn["arguments"])
		}
		if args != "" {
			acc.args.WriteString(args)
		}
		if !acc.opened && acc.name != "" && (acc.id != "" || acc.args.Len() > 0) {
			if err := w.openTool(acc); err != nil {
				return err
			}
			if acc.args.Len() > 0 {
				if err := w.emit("content_block_delta", map[string]any{
					"index": acc.block,
					"delta": map[string]any{"type": "input_json_delta", "partial_json": acc.args.String()},
				}); err != nil {
					return err
				}
			}
			continue
		}
		if args != "" && acc.opened {
			if err := w.emit("content_block_delta", map[string]any{
				"index": acc.block,
				"delta": map[string]any{"type": "input_json_delta", "partial_json": args},
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *messagesWriter) openTool(acc *anthTool) error {
	if acc.opened {
		return nil
	}
	if err := w.closeThinking(); err != nil {
		return err
	}
	if w.x.textOpen {
		if err := w.emit("content_block_stop", map[string]any{"index": w.x.textIdx}); err != nil {
			return err
		}
		w.x.textOpen = false
	}
	acc.opened = true
	acc.block = w.x.next
	w.x.next++
	if acc.id == "" {
		acc.id = "toolu_" + asString(acc.idx)
	}
	return w.emit("content_block_start", map[string]any{
		"index": acc.block,
		"content_block": map[string]any{
			"type":  "tool_use",
			"id":    acc.id,
			"name":  acc.name,
			"input": map[string]any{},
		},
	})
}

func (w *messagesWriter) closeAndStop() error {
	if w.x.done || w.x.failed {
		return nil
	}
	w.x.done = true
	if !w.x.started {
		if err := w.ensureStart(nil); err != nil {
			return err
		}
	}
	// 拆分器里可能还压着半个标签，收尾前吐完，否则末尾几个字符会丢。
	if think, body := w.tt.Flush(); think != "" || body != "" {
		if err := w.emitThinking(think); err != nil {
			return err
		}
		if err := w.emitText(body); err != nil {
			return err
		}
	}
	if err := w.closeThinking(); err != nil {
		return err
	}
	if w.x.textOpen {
		if err := w.emit("content_block_stop", map[string]any{"index": w.x.textIdx}); err != nil {
			return err
		}
		w.x.textOpen = false
	}
	for _, idx := range w.x.toolOrder {
		acc := w.x.tools[idx]
		if acc.name == "" {
			continue
		}
		if !acc.opened {
			if err := w.openTool(acc); err != nil {
				return err
			}
			if acc.args.Len() > 0 {
				if err := w.emit("content_block_delta", map[string]any{
					"index": acc.block,
					"delta": map[string]any{"type": "input_json_delta", "partial_json": acc.args.String()},
				}); err != nil {
					return err
				}
			}
		}
		if !acc.closed {
			if err := w.emit("content_block_stop", map[string]any{"index": acc.block}); err != nil {
				return err
			}
			acc.closed = true
		}
	}
	if err := w.emit("message_delta", map[string]any{
		"delta": map[string]any{"stop_reason": anthropicStop(w.x.stop), "stop_sequence": nil},
		"usage": anthropicUsage(w.x.usage),
	}); err != nil {
		return err
	}
	return w.emit("message_stop", map[string]any{})
}

func (w *messagesWriter) emitError(msg, typ string) error {
	if w.x.failed || w.x.done {
		return nil
	}
	w.x.failed = true
	w.x.done = true
	return w.emit("error", map[string]any{
		"error": map[string]any{"type": typ, "message": msg},
	})
}

func (w *messagesWriter) emit(event string, payload map[string]any) error {
	if payload == nil {
		payload = map[string]any{}
	}
	payload["type"] = event
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if !w.hdrSent {
		h := w.Header()
		h.Set("Content-Type", "text/event-stream")
		h.Set("Cache-Control", "no-cache")
		h.Set("Connection", "keep-alive")
		w.hdrSent = true
		w.status = http.StatusOK
	}
	if _, err := io.WriteString(w.ResponseWriter, "event: "+event+"\ndata: "+string(raw)+"\n\n"); err != nil {
		return err
	}
	w.Flush()
	return nil
}

// ---------- 入口 ----------

func (g *gateway) messages(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		if k := r.Header.Get("x-api-key"); k != "" {
			r.Header.Set("Authorization", "Bearer "+k)
		}
	}
	if !g.checkAuth(r) {
		writeAnthropicError(w, 401, "authentication_error", "missing or invalid API key")
		return
	}
	if r.Method != http.MethodPost {
		writeAnthropicError(w, 405, "invalid_request_error", "POST only")
		return
	}
	body, berr := readInboundBody(r)
	if berr != nil {
		writeAnthropicError(w, berr.Status, "invalid_request_error", berr.Msg)
		return
	}
	chat, err := messagesToChat(body)
	if err != nil {
		writeAnthropicError(w, 400, "invalid_request_error", err.Error())
		return
	}
	var peek struct {
		Stream bool `json:"stream"`
	}
	_ = json.Unmarshal(chat, &peek)
	r2 := r.Clone(r.Context())
	r2.Body = io.NopCloser(bytes.NewReader(chat))
	r2.ContentLength = int64(len(chat))
	r2.Header.Del("Content-Encoding") // 内部转出的 chat 体已是明文 JSON
	mw := &messagesWriter{ResponseWriter: w, stream: peek.Stream}
	g.chatCompletions(mw, r2)
	mw.finish()
}

func (g *gateway) countTokens(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		if k := r.Header.Get("x-api-key"); k != "" {
			r.Header.Set("Authorization", "Bearer "+k)
		}
	}
	if !g.checkAuth(r) {
		writeAnthropicError(w, 401, "authentication_error", "missing or invalid API key")
		return
	}
	body, berr := readInboundBody(r)
	if berr != nil {
		writeAnthropicError(w, berr.Status, "invalid_request_error", berr.Msg)
		return
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		writeAnthropicError(w, 400, "invalid_request_error", "invalid JSON")
		return
	}
	writeJSON(w, 200, map[string]any{"input_tokens": estimateTokens(obj)})
}

func estimateTokens(v any) int {
	switch x := v.(type) {
	case string:
		return textTokens(x)
	case []any:
		n := 0
		for _, it := range x {
			n += estimateTokens(it)
		}
		return n
	case map[string]any:
		n := 0
		for k, it := range x {
			if k == "data" {
				n += 1600
				continue
			}
			n += estimateTokens(it)
		}
		return n
	}
	return 0
}

func textTokens(s string) int {
	cjk, other := 0, 0
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			cjk++
		} else {
			other++
		}
	}
	return cjk + (other+3)/4
}

