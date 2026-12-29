package main

// sse.go 上游 SSE 的三种消费：
//   scanSSE       按 data: 帧切分
//   relayStream   白名单重建后逐帧转发给客户端（客户端 stream:true）
//   aggregate     聚合成单个 chat.completion（客户端非流式 / 入站缺省）

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func scanSSE(r io.Reader, fn func(data []byte) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				line = strings.TrimRight(line, "\r\n")
				if strings.HasPrefix(line, "data:") {
					if e := fn([]byte(strings.TrimSpace(line[5:]))); e != nil {
						return e
					}
				}
				return nil
			}
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(line[5:])
		if payload == "" || payload == "[DONE]" {
			if payload == "[DONE]" {
				return nil
			}
			continue
		}
		if e := fn([]byte(payload)); e != nil {
			return e
		}
	}
}

// ---------- 聚合 ----------

type toolCallAcc struct {
	Index    int
	ID       string
	Name     string
	Args     strings.Builder
	Finished bool
}

type streamAcc struct {
	ID           string
	Model        string
	Created      int64
	Content      strings.Builder
	Reasoning    strings.Builder
	ToolCalls    map[int]*toolCallAcc
	FinishReason any
	Usage        map[string]any
	HasAny       bool
}

func (a *streamAcc) newChunk() map[string]any {
	return map[string]any{"id": "", "object": "", "created": int64(0), "model": "", "choices": []any{}}
}

func (a *streamAcc) absorb(chunk map[string]any) {
	if a.ToolCalls == nil {
		a.ToolCalls = map[int]*toolCallAcc{}
	}
	if v, ok := chunk["id"].(string); ok && v != "" && a.ID == "" {
		a.ID = v
	}
	if v, ok := chunk["model"].(string); ok && v != "" {
		a.Model = v
	}
	if v, ok := chunk["created"].(float64); ok && v > 0 {
		a.Created = int64(v)
	}
	if u, ok := chunk["usage"].(map[string]any); ok && len(u) > 0 {
		a.Usage = normalizeUsageCacheAliases(u)
	}
	choices, _ := chunk["choices"].([]any)
	for _, c := range choices {
		ch, ok := c.(map[string]any)
		if !ok {
			continue
		}
		a.HasAny = true
		if fr, ok := ch["finish_reason"]; ok && fr != nil {
			if s, ok := fr.(string); ok && s != "" {
				a.FinishReason = s
			}
		}
		delta, _ := ch["delta"].(map[string]any)
		if delta == nil {
			continue
		}
		if t, ok := delta["content"].(string); ok && t != "" {
			a.Content.WriteString(t)
		}
		if t, ok := delta["reasoning_content"].(string); ok && t != "" {
			a.Reasoning.WriteString(t)
		}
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
				acc := a.ToolCalls[idx]
				if acc == nil {
					acc = &toolCallAcc{Index: idx}
					a.ToolCalls[idx] = acc
				}
				if id, ok := tc["id"].(string); ok && id != "" && acc.ID == "" {
					acc.ID = id
				}
				if fn, ok := tc["function"].(map[string]any); ok {
					if n, ok := fn["name"].(string); ok && n != "" && acc.Name == "" {
						acc.Name = n
					}
					if a2, ok := fn["arguments"].(string); ok {
						acc.Args.WriteString(a2)
					}
				}
			}
		}
	}
}

func (a *streamAcc) finish() map[string]any {
	msg := map[string]any{"role": "assistant"}
	content := a.Content.String()
	if content != "" {
		msg["content"] = content
	} else {
		msg["content"] = nil
	}
	if rc := a.Reasoning.String(); rc != "" {
		msg["reasoning_content"] = rc
	}
	if len(a.ToolCalls) > 0 {
		// 过滤掉 name 分片没到齐的残条目（对齐原项目 toolCallNameMissing 语义）
		var calls []any
		for idx := 0; idx < len(a.ToolCalls); idx++ {
			acc := a.ToolCalls[idx]
			if acc == nil || acc.Name == "" {
				continue
			}
			calls = append(calls, map[string]any{
				"index": idx, "id": acc.ID, "type": "function",
				"function": map[string]any{"name": acc.Name, "arguments": acc.Args.String()},
			})
		}
		if len(calls) > 0 {
			msg["tool_calls"] = calls
		}
	}
	fr := a.FinishReason
	if fr == nil {
		if len(a.ToolCalls) > 0 {
			fr = "tool_calls"
		} else {
			fr = "stop"
		}
	}
	out := map[string]any{
		"id":      a.ID,
		"object":  "chat.completion",
		"created": a.Created,
		"model":   a.Model,
		"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": fr}},
	}
	if a.Usage != nil {
		out["usage"] = a.Usage
	}
	return out
}

// Aggregate 聚合整条上游流为一个 chat.completion 对象。
func Aggregate(r io.Reader) (map[string]any, error) {
	acc := &streamAcc{}
	err := scanSSE(r, func(data []byte) error {
		var chunk map[string]any
		if json.Unmarshal(data, &chunk) != nil {
			return nil
		}
		acc.absorb(chunk)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !acc.HasAny && len(acc.ToolCalls) == 0 && acc.Content.Len() == 0 {
		return nil, fmt.Errorf("empty upstream stream")
	}
	return acc.finish(), nil
}

// ---------- 透传（白名单重建） ----------

func rebuildChunk(chunk map[string]any) (map[string]any, bool) {
	choices, _ := chunk["choices"].([]any)
	outChoices := make([]any, 0, len(choices))
	for _, c := range choices {
		ch, ok := c.(map[string]any)
		if !ok {
			continue
		}
		item := map[string]any{"index": 0}
		if v, ok := ch["index"].(float64); ok {
			item["index"] = int(v)
		}
		if fr, ok := ch["finish_reason"]; ok {
			item["finish_reason"] = fr
		}
		if delta, ok := ch["delta"].(map[string]any); ok {
			d := map[string]any{}
			if v, ok := delta["role"].(string); ok && v != "" {
				d["role"] = v
			}
			if v, ok := delta["content"].(string); ok && v != "" {
				d["content"] = v
			}
			if v, ok := delta["reasoning_content"].(string); ok && v != "" {
				d["reasoning_content"] = v
			}
			if tcs, ok := delta["tool_calls"].([]any); ok {
				var kept []any
				for _, tci := range tcs {
					tc, ok := tci.(map[string]any)
					if !ok {
						continue
					}
					t := map[string]any{"index": tc["index"]}
					if v, ok := tc["id"].(string); ok && v != "" {
						t["id"] = v
					}
					if v, ok := tc["type"].(string); ok && v != "" {
						t["type"] = v
					}
					if fn, ok := tc["function"].(map[string]any); ok {
						f := map[string]any{}
						if v, ok := fn["name"].(string); ok && v != "" {
							f["name"] = v
						}
						if v, ok := fn["arguments"].(string); ok && v != "" {
							f["arguments"] = v
						}
						t["function"] = f
					}
					kept = append(kept, t)
				}
				if len(kept) > 0 {
					d["tool_calls"] = kept
				}
			}
			item["delta"] = d
		}
		outChoices = append(outChoices, item)
	}
	if len(outChoices) == 0 {
		return nil, false
	}
	out := map[string]any{"choices": outChoices}
	for _, k := range []string{"id", "object", "created", "model", "system_fingerprint"} {
		if v, ok := chunk[k]; ok {
			out[k] = v
		}
	}
	if u, ok := chunk["usage"].(map[string]any); ok && len(u) > 0 {
		out["usage"] = normalizeUsageCacheAliases(u)
	}
	return out, true
}

// ---------- usage 缓存命中别名归一 ----------

// normalizeUsageCacheAliases 对齐上游 usage 的缓存命中别名（照源项目 usage.go）。
// 上游有时把真实命中数写在 prompt_tokens_details.cached_tokens，同时把平铺的
// cached_tokens / cache_read_input_tokens 写成 0；只读平铺别名的客户端会看到 0。
// 这里在真实命中值 >0 时把几个别名统一成同一个值。
func normalizeUsageCacheAliases(usage map[string]any) map[string]any {
	best, ok := bestUsageCacheHitTokens(usage)
	if !ok || best <= 0 {
		return usage
	}
	out := make(map[string]any, len(usage)+2)
	for k, v := range usage {
		out[k] = v
	}
	out["cache_read_input_tokens"] = best
	out["cached_tokens"] = best
	out["prompt_cache_hit_tokens"] = best
	pd := cloneUsageDetails(out, "prompt_tokens_details")
	pd["cached_tokens"] = best
	out["prompt_tokens_details"] = pd
	if _, exists := out["input_tokens_details"]; exists {
		id := cloneUsageDetails(out, "input_tokens_details")
		id["cached_tokens"] = best
		out["input_tokens_details"] = id
	}
	return out
}

func bestUsageCacheHitTokens(usage map[string]any) (float64, bool) {
	paths := []struct {
		section string
		key     string
	}{
		{"prompt_tokens_details", "cached_tokens"},
		{"", "prompt_cache_hit_tokens"},
		{"", "cache_read_input_tokens"},
		{"", "cached_tokens"},
		{"input_tokens_details", "cached_tokens"},
	}
	for _, p := range paths {
		var value any
		if p.section == "" {
			value = usage[p.key]
		} else if d, ok := usage[p.section].(map[string]any); ok {
			value = d[p.key]
		}
		if n, ok := positiveUsageNumber(value); ok {
			return n, true
		}
	}
	return 0, false
}

func positiveUsageNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, n > 0
	case float32:
		return float64(n), n > 0
	case int:
		return float64(n), n > 0
	case int64:
		return float64(n), n > 0
	case json.Number:
		f, err := n.Float64()
		return f, err == nil && f > 0
	}
	return 0, false
}

func cloneUsageDetails(usage map[string]any, key string) map[string]any {
	out := map[string]any{}
	if d, ok := usage[key].(map[string]any); ok {
		for k, v := range d {
			out[k] = v
		}
	}
	return out
}

// RelayStream 把上游流转成客户端 SSE。空帧跳过，终止写 [DONE]。
func RelayStream(w http.ResponseWriter, r io.Reader, modelEcho string) error {
	flusher, _ := w.(http.Flusher)
	writeFrame := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}
	err := scanSSE(r, func(data []byte) error {
		var chunk map[string]any
		if json.Unmarshal(data, &chunk) != nil {
			return nil
		}
		out, ok := rebuildChunk(chunk)
		if !ok {
			return nil
		}
		if modelEcho != "" {
			out["model"] = modelEcho
		}
		return writeFrame(out)
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(w, "data: [DONE]\n\n")
	if flusher != nil {
		flusher.Flush()
	}
	return err
}
