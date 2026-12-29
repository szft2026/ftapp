package main

// responses.go OpenAI Responses API ↔ chat completions 的双向转换。
//
// 入站：/v1/responses（input / instructions / tools 扁平形态）→ chat 请求体
// 出站：chat 聚合体 → response 对象；chat 流 → responses 流式事件序列
//
// 覆盖 Codex 这类客户端的基本用法：文本消息、function_call / function_call_output
// 回放、function 工具声明、stream。未覆盖：内置工具（web_search 等）、
// previous_response_id（需要服务端存会话，EO 单请求模型下不做）。

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func responsesToChat(src []byte) (chatBody []byte, modelEcho string, wantStream bool, err error) {
	var req map[string]any
	if json.Unmarshal(src, &req) != nil {
		return nil, "", false, fmt.Errorf("invalid JSON body")
	}
	if v, ok := req["stream"].(bool); ok {
		wantStream = v
	}
	model, _ := req["model"].(string)
	modelEcho = model

	msgs := make([]any, 0, 8)
	if ins, ok := req["instructions"].(string); ok && strings.TrimSpace(ins) != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": ins})
	}

	switch in := req["input"].(type) {
	case string:
		if in != "" {
			msgs = append(msgs, map[string]any{"role": "user", "content": in})
		}
	case []any:
		var pendingCalls []any // 攒 assistant tool_calls 批
		flushCalls := func() {
			if len(pendingCalls) > 0 {
				msgs = append(msgs, map[string]any{"role": "assistant", "content": nil, "tool_calls": pendingCalls})
				pendingCalls = nil
			}
		}
		for _, it := range in {
			item, ok := it.(map[string]any)
			if !ok {
				continue
			}
			switch t, _ := item["type"].(string); t {
			case "message":
				flushCalls()
				role, _ := item["role"].(string)
				text := flattenContent(item["content"])
				msgs = append(msgs, map[string]any{"role": role, "content": text})
			case "function_call":
				name, _ := item["name"].(string)
				args, _ := item["arguments"].(string)
				callID, _ := item["call_id"].(string)
				pendingCalls = append(pendingCalls, map[string]any{
					"id": callID, "type": "function",
					"function": map[string]any{"name": name, "arguments": args},
				})
			case "function_call_output":
				flushCalls()
				callID, _ := item["call_id"].(string)
				out := flattenContent(item["output"])
				msgs = append(msgs, map[string]any{"role": "tool", "tool_call_id": callID, "content": out})
			case "reasoning":
				// 推理历史不入 chat 请求（上游自己管理思维链）
			default:
				// 兼容不带 type 的旧形态：{role, content}
				if role, ok := item["role"].(string); ok {
					text := flattenContent(item["content"])
					msgs = append(msgs, map[string]any{"role": role, "content": text})
				}
			}
		}
		flushCalls()
	}

	chat := map[string]any{"model": model, "messages": msgs}
	if tools, ok := req["tools"].([]any); ok && len(tools) > 0 {
		var converted []any
		for _, t := range tools {
			tm, ok := t.(map[string]any)
			if !ok {
				continue
			}
			if typ, _ := tm["type"].(string); typ == "function" {
				fn := map[string]any{}
				for _, k := range []string{"name", "description", "parameters", "strict"} {
					if v, ok := tm[k]; ok {
						fn[k] = v
					}
				}
				converted = append(converted, map[string]any{"type": "function", "function": fn})
			}
			// 内置工具（web_search 等）静默丢弃——上游不支持
		}
		if len(converted) > 0 {
			chat["tools"] = converted
		}
	}
	if tc, ok := req["tool_choice"]; ok {
		chat["tool_choice"] = tc
	}
	if v, ok := req["max_output_tokens"].(float64); ok && v > 0 {
		chat["max_tokens"] = int64(v)
	}
	for _, k := range []string{"temperature", "top_p"} {
		if v, ok := req[k]; ok {
			chat[k] = v
		}
	}
	if v, ok := req["stop"]; ok {
		chat["stop"] = v
	}
	// 会话/缓存键透传（对齐源项目 responses.go）：Codex 客户端按会话发 prompt_cache_key，
	// 丢掉就只能靠内容派生会话键；conversation_id 同理。
	for _, k := range []string{"prompt_cache_key", "conversation_id", "conversationId", "metadata", "user"} {
		if v, ok := req[k]; ok {
			chat[k] = v
		}
	}

	chatBody, err = json.Marshal(chat)
	return chatBody, modelEcho, wantStream, err
}

func flattenContent(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, p := range c {
			if pm, ok := p.(map[string]any); ok {
				if t, ok := pm["text"].(string); ok {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	case nil:
		return ""
	}
	return fmt.Sprintf("%v", v)
}

// chatToResponse 聚合体 → response 对象。
func chatToResponse(chat map[string]any) map[string]any {
	chatID, _ := chat["id"].(string)
	model, _ := chat["model"].(string)
	now := time.Now().Unix()

	output := make([]any, 0, 4)
	if msg, ok := chat["choices"].([]any); ok && len(msg) > 0 {
		ch, _ := msg[0].(map[string]any)
		message, _ := ch["message"].(map[string]any)
		if rc, ok := message["reasoning_content"].(string); ok && rc != "" {
			output = append(output, map[string]any{
				"type": "reasoning", "id": "rs_" + chatID,
				"summary": []any{map[string]any{"type": "summary_text", "text": rc}},
			})
		}
		if tcs, ok := message["tool_calls"].([]any); ok {
			for _, tci := range tcs {
				tc, ok := tci.(map[string]any)
				if !ok {
					continue
				}
				fn, _ := tc["function"].(map[string]any)
				name, _ := fn["name"].(string)
				args, _ := fn["arguments"].(string)
				id, _ := tc["id"].(string)
				output = append(output, map[string]any{
					"type": "function_call", "id": "fc_" + id, "call_id": id,
					"name": name, "arguments": args, "status": "completed",
				})
			}
		}
		text, _ := message["content"].(string)
		if text != "" {
			output = append(output, map[string]any{
				"type": "message", "id": "msg_" + chatID, "role": "assistant", "status": "completed",
				"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}},
			})
		}
	}

	resp := map[string]any{
		"id": "resp_" + chatID, "object": "response", "created_at": now,
		"status": "completed", "model": model, "output": output,
		"parallel_tool_calls": true,
	}
	if u, ok := chat["usage"].(map[string]any); ok {
		resp["usage"] = convertResponsesUsage(u)
	}
	return resp
}

// convertResponsesUsage chat usage → Responses API usage 形状（对齐源项目 convertUsage）：
//   - input_tokens_details.cached_tokens：Codex 等客户端据此显示缓存命中
//   - output_tokens_details.reasoning_tokens：思考 token 单独列，不计入正文
func convertResponsesUsage(u map[string]any) map[string]any {
	out := map[string]any{}
	if v, ok := u["prompt_tokens"]; ok {
		out["input_tokens"] = v
	}
	if v, ok := u["completion_tokens"]; ok {
		out["output_tokens"] = v
	}
	if v, ok := u["total_tokens"]; ok {
		out["total_tokens"] = v
	}
	inputDetails := map[string]any{}
	if c, ok := usageCachedTokens(u); ok {
		inputDetails["cached_tokens"] = c
	}
	if d, ok := u["prompt_tokens_details"].(map[string]any); ok {
		for k, v := range d {
			if k != "cached_tokens" && v != nil {
				inputDetails[k] = v
			}
		}
	}
	out["input_tokens_details"] = inputDetails

	outputDetails := map[string]any{"reasoning_tokens": float64(0)}
	if v, ok := usageReasoningTokens(u); ok {
		outputDetails["reasoning_tokens"] = v
	}
	if d, ok := u["completion_tokens_details"].(map[string]any); ok {
		for k, v := range d {
			if k != "reasoning_tokens" && v != nil {
				outputDetails[k] = v
			}
		}
	}
	out["output_tokens_details"] = outputDetails
	return out
}

// usageCachedTokens 取缓存命中数：prompt_tokens_details.cached_tokens →
// prompt_cache_hit_tokens → cache_read_input_tokens → cached_tokens。
func usageCachedTokens(u map[string]any) (float64, bool) {
	best, ok := 0.0, false
	if d, isMap := u["prompt_tokens_details"].(map[string]any); isMap {
		if n, hit := positiveUsageNumber(d["cached_tokens"]); hit {
			best, ok = n, true
		}
	}
	if !ok {
		for _, k := range []string{"prompt_cache_hit_tokens", "cache_read_input_tokens", "cached_tokens"} {
			if n, hit := positiveUsageNumber(u[k]); hit {
				best, ok = n, true
				break
			}
		}
	}
	return best, ok
}

// usageReasoningTokens 取思考 token 数：优先 completion_tokens_details.reasoning_tokens，
// 为 0/缺省时退 completion_thinking_tokens（只认正数）。
func usageReasoningTokens(u map[string]any) (float64, bool) {
	if d, ok := u["completion_tokens_details"].(map[string]any); ok {
		if n, hit := positiveUsageNumber(d["reasoning_tokens"]); hit {
			return n, true
		}
	}
	if n, hit := positiveUsageNumber(u["completion_thinking_tokens"]); hit {
		return n, true
	}
	return 0, false
}

// relayResponsesStream chat SSE → responses SSE 事件序列。
func relayResponsesStream(w http.ResponseWriter, r io.Reader, modelEcho string) error {
	flusher, _ := w.(http.Flusher)
	send := func(ev string, payload map[string]any) error {
		payload["type"] = ev
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev, b); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}

	respID := fmt.Sprintf("resp_%d", time.Now().UnixNano())
	textStarted := false
	callStarted := map[int]bool{}
	seq := -1
	nextIndex := func() int { seq++; return seq }

	send("response.created", map[string]any{"response": map[string]any{
		"id": respID, "object": "response", "status": "in_progress",
		"model": modelEcho, "output": []any{},
	}})
	send("response.in_progress", map[string]any{"response": map[string]any{
		"id": respID, "object": "response", "status": "in_progress",
		"model": modelEcho, "output": []any{},
	}})

	acc := &streamAcc{}
	var lastFinish any
	err := scanSSE(r, func(data []byte) error {
		var chunk map[string]any
		if json.Unmarshal(data, &chunk) != nil {
			return nil
		}
		acc.absorb(chunk)
		choices, _ := chunk["choices"].([]any)
		for _, c := range choices {
			ch, ok := c.(map[string]any)
			if !ok {
				continue
			}
			if fr, ok := ch["finish_reason"]; ok && fr != nil {
				lastFinish = fr
			}
			delta, _ := ch["delta"].(map[string]any)
			if delta == nil {
				continue
			}
			// 工具调用增量
			if tcs, ok := delta["tool_calls"].([]any); ok {
				for _, tci := range tcs {
					tc, ok := tci.(map[string]any)
					if !ok {
						continue
					}
					idx := 0
					if v, ok := tc["index"].(float64); ok {
						idx = int(v)
					}
					if !callStarted[idx] {
						callStarted[idx] = true
						oi := nextIndex()
						send("response.output_item.added", map[string]any{
							"output_index": oi,
							"item": map[string]any{
								"type": "function_call", "id": tc["id"], "call_id": tc["id"],
								"name": "", "arguments": "", "status": "in_progress",
							},
						})
					}
					if fn, ok := tc["function"].(map[string]any); ok {
						if a2, ok := fn["arguments"].(string); ok && a2 != "" {
							send("response.function_call_arguments.delta", map[string]any{"delta": a2})
						}
					}
				}
			}
			if t, ok := delta["content"].(string); ok && t != "" {
				if !textStarted {
					textStarted = true
					oi := nextIndex()
					send("response.output_item.added", map[string]any{
						"output_index": oi,
						"item": map[string]any{
							"type": "message", "role": "assistant", "status": "in_progress",
							"content": []any{},
						},
					})
					send("response.content_part.added", map[string]any{
						"item_id": "msg_" + respID, "output_index": oi, "content_index": 0,
						"part": map[string]any{"type": "output_text", "text": "", "annotations": []any{}},
					})
				}
				send("response.output_text.delta", map[string]any{"delta": t})
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	if textStarted {
		send("response.output_text.done", map[string]any{})
		send("response.content_part.done", map[string]any{})
		send("response.output_item.done", map[string]any{})
	}
	for range callStarted {
		send("response.function_call_arguments.done", map[string]any{})
		send("response.output_item.done", map[string]any{})

	}

	final := acc.finish()
	if modelEcho != "" {
		final["model"] = modelEcho
	}
	if lastFinish != nil {
		if chs, ok := final["choices"].([]any); ok && len(chs) > 0 {
			if ch, ok := chs[0].(map[string]any); ok {
				ch["finish_reason"] = lastFinish
			}
		}
	}
	send("response.completed", map[string]any{"response": chatToResponse(final)})
	_, err = fmt.Fprint(w, "data: [DONE]\n\n")
	if flusher != nil {
		flusher.Flush()
	}
	return err
}
