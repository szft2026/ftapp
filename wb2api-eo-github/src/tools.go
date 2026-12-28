package main

// tools.go 工具调用兼容层——照抄原项目 internal/upstream/payload.go + tool_pairing.go
// 的判定与改写逻辑，只去掉与历史裁剪、缓存键、脱敏相关的耦合。
//
// 目的不是"美化请求"，而是让请求能过上游：schema 类型瑕疵回 11129、
// tool_call/tool 结果配对断裂回 11148、缺 function.name 回 11133，这三类
// 都是"整条会话每轮 400"，只能在出站前修。

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

// ---------- JSON Schema 归一化 ----------

var reuEscape = regexp.MustCompile(`\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})`)
var nulPattern = regexp.MustCompile(`\\x\{0+\}|\\x00|\\u0{4}|\\u\{0+\}`)

// re2Pattern 把 JS 的 \u 转义译成 RE2 的 \x{...}，译后编不过返回 false。
func re2Pattern(p string) (string, bool) {
	if !strings.Contains(p, `\u`) {
		return p, true
	}
	q := reuEscape.ReplaceAllStringFunc(p, func(m string) string {
		return `\x{` + strings.Trim(m[2:], "{}") + `}`
	})
	if _, err := regexp.Compile(q); err != nil {
		return "", false
	}
	return q, true
}

var schemaContainerKeys = map[string]bool{
	"properties": true, "patternProperties": true, "$defs": true,
	"definitions": true, "dependentSchemas": true,
	"dependentRequired": true, "dependencies": true,
}

var schemaDataKeys = map[string]bool{
	"default": true, "const": true, "enum": true, "example": true, "examples": true,
}

var schemaNumberKeys = []string{
	"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
	"minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties",
}
var schemaBoolKeys = []string{"uniqueItems", "deprecated", "readOnly", "writeOnly"}
var schemaStringKeys = []string{"description", "title", "format", "pattern"}

func coerceSchemaKeywords(n map[string]any) {
	for _, k := range schemaNumberKeys {
		if v, ok := n[k]; ok {
			if num, ok := schemaNumber(v); ok {
				n[k] = num
			} else {
				delete(n, k)
			}
		}
	}
	for _, k := range schemaBoolKeys {
		if v, ok := n[k]; ok {
			if b, ok := schemaBool(v); ok {
				n[k] = b
			} else {
				delete(n, k)
			}
		}
	}
	for _, k := range schemaStringKeys {
		if v, ok := n[k]; ok {
			if _, isStr := v.(string); !isStr {
				delete(n, k)
			}
		}
	}
	if v, ok := n["additionalProperties"]; ok {
		if _, isSchema := v.(map[string]any); !isSchema {
			if b, ok := schemaBool(v); ok {
				n["additionalProperties"] = b
			} else {
				delete(n, "additionalProperties")
			}
		}
	}
	for _, k := range []string{"enum", "examples"} {
		if v, ok := n[k]; ok {
			if _, isList := v.([]any); !isList {
				delete(n, k)
			}
		}
	}
}

func schemaNumber(v any) (any, bool) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, false
		}
		return x, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, false
		}
		return f, true
	}
	return nil, false
}

func schemaBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

// normalizeSchemaTree 与原实现逐条对齐（类型别名、nil 剔除、required、items、
// pattern、enum 推类型、容器/数据键区分）。
func normalizeSchemaTree(node any) {
	switch n := node.(type) {
	case map[string]any:
		coerceSchemaKeywords(n)
		for k, v := range n {
			if v == nil && !schemaDataKeys[k] {
				delete(n, k)
			}
		}
		if t, ok := n["type"].(string); ok {
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "str":
				n["type"] = "string"
			case "int":
				n["type"] = "integer"
			case "float":
				n["type"] = "number"
			case "bool":
				n["type"] = "boolean"
			case "dict":
				n["type"] = "object"
			case "list":
				n["type"] = "array"
			case "":
				if _, hasProps := n["properties"]; hasProps {
					n["type"] = "object"
				}
			}
		}
		if req, hasReq := n["required"]; hasReq {
			if reqList, ok := req.([]any); ok {
				var cleaned []any
				seen := make(map[string]bool, len(reqList))
				for _, item := range reqList {
					if s, ok := item.(string); ok {
						s = strings.TrimSpace(s)
						if s != "" && !seen[s] {
							seen[s] = true
							cleaned = append(cleaned, s)
						}
					}
				}
				if len(cleaned) == 0 {
					delete(n, "required")
				} else {
					n["required"] = cleaned
				}
			} else {
				delete(n, "required")
			}
		}
		if items, hasItems := n["items"]; hasItems {
			if items == nil {
				delete(n, "items")
			} else if itemList, ok := items.([]any); ok {
				var firstDict map[string]any
				for _, it := range itemList {
					if d, ok := it.(map[string]any); ok {
						firstDict = d
						break
					}
				}
				if firstDict != nil {
					n["items"] = firstDict
				} else {
					n["items"] = map[string]any{"type": "string"}
				}
			}
		}
		if p, ok := n["pattern"].(string); ok {
			if strings.Contains(p, `\_`) {
				p = strings.ReplaceAll(p, `\_`, `_`)
			}
			if fixed, compiled := re2Pattern(p); compiled && !nulPattern.MatchString(fixed) && !strings.ContainsRune(fixed, 0) {
				n["pattern"] = fixed
			} else {
				delete(n, "pattern")
			}
		}
		if props, ok := n["patternProperties"].(map[string]any); ok {
			rebuilt := false
			fixed := make(map[string]any, len(props))
			for k, v := range props {
				if strings.Contains(k, `\_`) {
					k = strings.ReplaceAll(k, `\_`, `_`)
					rebuilt = true
				}
				fixed[k] = v
			}
			if rebuilt {
				n["patternProperties"] = fixed
			}
		}
		if _, hasType := n["type"]; !hasType {
			if e, ok := n["enum"].([]any); ok && len(e) > 0 {
				if t := inferEnumType(e); t != "" {
					n["type"] = t
				}
			}
		}
		for k, v := range n {
			if schemaDataKeys[k] {
				continue
			}
			if schemaContainerKeys[k] {
				if c, ok := v.(map[string]any); ok {
					for childKey, child := range c {
						if child == nil {
							delete(c, childKey)
							continue
						}
						normalizeSchemaTree(child)
					}
				}
				continue
			}
			normalizeSchemaTree(v)
		}
	case []any:
		for _, v := range n {
			normalizeSchemaTree(v)
		}
	}
}

func inferEnumType(values []any) string {
	var strs, nums, ints, bools int
	for _, v := range values {
		switch x := v.(type) {
		case string:
			strs++
		case bool:
			bools++
		case float64:
			nums++
			if x == math.Trunc(x) {
				ints++
			}
		default:
			return ""
		}
	}
	n := len(values)
	switch {
	case strs == n:
		return "string"
	case bools == n:
		return "boolean"
	case nums == n && ints == n:
		return "integer"
	case nums == n:
		return "number"
	}
	return ""
}

// normalizeToolParameters 顶层补齐 type:object/properties，并递归规整。
// 原实现对顶层 $ref 会就地展开；这里简化为直接删 $ref 并保留其余键——
// 顶层 $ref 上游一刀拒收（11129），删掉至少退化成可用工具。
func normalizeToolParameters(node any) any {
	if node == nil {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	params, ok := node.(map[string]any)
	if !ok {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	delete(params, "$ref")
	t, ok := params["type"].(string)
	if !ok || strings.TrimSpace(t) == "" {
		params["type"] = "object"
	} else {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "str":
			params["type"] = "string"
		case "int":
			params["type"] = "integer"
		case "float":
			params["type"] = "number"
		case "bool":
			params["type"] = "boolean"
		case "dict":
			params["type"] = "object"
		case "list":
			params["type"] = "array"
		}
	}
	if params["type"] == "object" {
		if _, hasProps := params["properties"].(map[string]any); !hasProps {
			params["properties"] = map[string]any{}
		}
	}
	normalizeSchemaTree(params)
	return params
}

// normalizeToolPatterns 只动 tools 子树里的 parameters。
func normalizeToolPatterns(obj map[string]any) {
	rawTools, ok := obj["tools"].([]any)
	if !ok {
		return
	}
	for _, raw := range rawTools {
		tool, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if fn, ok := tool["function"].(map[string]any); ok {
			fn["parameters"] = normalizeToolParameters(fn["parameters"])
		}
		if _, ok := tool["parameters"]; ok {
			tool["parameters"] = normalizeToolParameters(tool["parameters"])
		}
	}
}

// normalizeToolChoice 上游该字段只认 string：对象形态会 400 11101。
func normalizeToolChoice(obj map[string]any) {
	suppress := func() {
		delete(obj, "tools")
		delete(obj, "functions")
	}
	tc, present := obj["tool_choice"]
	if !present {
		return
	}
	switch v := tc.(type) {
	case string:
		if strings.EqualFold(strings.TrimSpace(v), "none") {
			delete(obj, "tool_choice")
			suppress()
		}
	case map[string]any:
		typ, _ := v["type"].(string)
		typ = strings.ToLower(strings.TrimSpace(typ))
		switch typ {
		case "none":
			delete(obj, "tool_choice")
			suppress()
		case "auto", "required":
			obj["tool_choice"] = typ
		case "function":
			name := ""
			if fn, ok := v["function"].(map[string]any); ok {
				name, _ = fn["name"].(string)
			}
			if name == "" {
				name, _ = v["name"].(string)
			}
			if name = strings.TrimSpace(name); name != "" {
				obj["tool_choice"] = name
			} else {
				obj["tool_choice"] = "auto"
			}
		default:
			delete(obj, "tool_choice")
		}
	default:
		delete(obj, "tool_choice")
	}
}

// ---------- tool_call ↔ tool 结果配对（四步） ----------

// repairToolPairing 按原项目顺序执行：并批 → 早到结果重排 → 插入物后移 → 删孤儿。
func repairToolPairing(messages []any) []any {
	if len(messages) == 0 {
		return messages
	}
	messages, _ = mergeAdjacentToolCalls(messages)
	messages, _ = reorderEarlyToolResults(messages)
	messages, _ = repackToolResultBlocks(messages)
	messages, _ = cleanupOrphanToolCalls(messages)
	return messages
}

func declaredToolCallIDs(raw any) []string {
	m, ok := raw.(map[string]any)
	if !ok || m["role"] != "assistant" {
		return nil
	}
	tcs, _ := m["tool_calls"].([]any)
	var ids []string
	for _, tci := range tcs {
		if tc, ok := tci.(map[string]any); ok {
			if id, _ := tc["id"].(string); id != "" {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func toolCallNameMissing(tc map[string]any) bool {
	fn, ok := tc["function"].(map[string]any)
	if !ok {
		return true
	}
	name, ok := fn["name"].(string)
	if !ok {
		return true
	}
	return strings.TrimSpace(name) == ""
}

// mergeAdjacentToolCalls 「前一条带 tool_calls 的 assistant」与紧随其后的 assistant
// 合并成一条（正文拼接、tool_calls 并批）。
func mergeAdjacentToolCalls(messages []any) ([]any, bool) {
	if len(messages) < 2 {
		return messages, false
	}
	out := make([]any, 0, len(messages))
	changed := false
	for _, raw := range messages {
		m, ok := raw.(map[string]any)
		if !ok || m["role"] != "assistant" || len(out) == 0 {
			out = append(out, raw)
			continue
		}
		prev, ok := out[len(out)-1].(map[string]any)
		if !ok {
			out = append(out, raw)
			continue
		}
		ptc, _ := prev["tool_calls"].([]any)
		tc, _ := m["tool_calls"].([]any)
		if len(ptc) == 0 {
			out = append(out, raw)
			continue
		}
		pc, pOK := prev["content"].(string)
		cc, cOK := m["content"].(string)
		if (!pOK && prev["content"] != nil) || (!cOK && m["content"] != nil) {
			out = append(out, raw)
			continue
		}
		merged := map[string]any{}
		for k, v := range prev {
			merged[k] = v
		}
		if pc != "" || cc != "" {
			merged["content"] = pc + cc
		} else {
			delete(merged, "content")
		}
		merged["tool_calls"] = append(append([]any{}, ptc...), tc...)
		var rcs []string
		if pr, ok := prev["reasoning_content"].(string); ok && pr != "" {
			rcs = append(rcs, pr)
		}
		if cr, ok := m["reasoning_content"].(string); ok && cr != "" {
			rcs = append(rcs, cr)
		}
		if len(rcs) > 0 {
			merged["reasoning_content"] = strings.Join(rcs, "\n")
		} else {
			delete(merged, "reasoning_content")
		}
		out[len(out)-1] = merged
		changed = true
	}
	if !changed {
		return messages, false
	}
	return out, true
}

// reorderEarlyToolResults 把早于其 tool_call 出现的 role:tool 移到对应调用之后。
func reorderEarlyToolResults(messages []any) ([]any, bool) {
	if len(messages) < 2 {
		return messages, false
	}
	decls := map[string][]int{}
	for i, raw := range messages {
		for _, id := range declaredToolCallIDs(raw) {
			decls[id] = append(decls[id], i)
		}
	}
	if len(decls) == 0 {
		return messages, false
	}
	open := map[string]int{}
	group := map[int][]any{}
	early := make([]bool, len(messages))
	anyEarly := false
	for i, raw := range messages {
		for _, id := range declaredToolCallIDs(raw) {
			open[id]++
		}
		m, ok := raw.(map[string]any)
		if !ok || m["role"] != "tool" {
			continue
		}
		id, _ := m["tool_call_id"].(string)
		if open[id] > 0 {
			open[id]--
			continue
		}
		for _, j := range decls[id] {
			if j > i {
				early[i] = true
				anyEarly = true
				group[j] = append(group[j], raw)
				open[id]--
				break
			}
		}
	}
	if !anyEarly {
		return messages, false
	}
	out := make([]any, 0, len(messages))
	var pending []any
	flush := func() {
		if len(pending) == 0 {
			return
		}
		out = append(out, pending...)
		pending = nil
	}
	for i, raw := range messages {
		if early[i] {
			continue
		}
		role := ""
		if m, ok := raw.(map[string]any); ok {
			role, _ = m["role"].(string)
		}
		if len(pending) > 0 && role != "tool" {
			flush()
		}
		out = append(out, raw)
		if g, ok := group[i]; ok {
			pending = g
		}
	}
	flush()
	return out, true
}

// repackToolResultBlocks 把插在 tool_calls 与其结果之间的非 tool 消息挪到整组之后。
func repackToolResultBlocks(messages []any) ([]any, bool) {
	if len(messages) < 3 {
		return messages, false
	}
	out := make([]any, 0, len(messages))
	changed := false
	i := 0
	for i < len(messages) {
		m, ok := messages[i].(map[string]any)
		if !ok || m["role"] != "assistant" {
			out = append(out, messages[i])
			i++
			continue
		}
		tcs, hasCalls := m["tool_calls"].([]any)
		if !hasCalls || len(tcs) == 0 {
			out = append(out, messages[i])
			i++
			continue
		}
		want := map[string]bool{}
		for _, tci := range tcs {
			if tc, ok := tci.(map[string]any); ok {
				if id, _ := tc["id"].(string); id != "" {
					want[id] = true
				}
			}
		}
		out = append(out, messages[i])
		i++
		var results []any
		var between []any
		sawNonTool := false
		for i < len(messages) {
			mm, ok := messages[i].(map[string]any)
			if !ok {
				break
			}
			role, _ := mm["role"].(string)
			if role == "tool" {
				id, _ := mm["tool_call_id"].(string)
				if !want[id] {
					between = append(between, messages[i])
					sawNonTool = true
					i++
					continue
				}
				results = append(results, messages[i])
				if sawNonTool {
					changed = true
				}
				i++
				continue
			}
			if role == "assistant" {
				if next, _ := mm["tool_calls"].([]any); len(next) > 0 {
					break
				}
			}
			if len(results) == 0 && role == "user" {
				break
			}
			between = append(between, messages[i])
			sawNonTool = true
			i++
		}
		out = append(out, results...)
		out = append(out, between...)
	}
	if !changed {
		return messages, false
	}
	return out, true
}

// cleanupOrphanToolCalls 对称裁剪无法配对的工具调用与结果。
func cleanupOrphanToolCalls(messages []any) ([]any, bool) {
	if len(messages) == 0 {
		return messages, false
	}
	callIDs := map[string]bool{}
	resultIDs := map[string]bool{}
	nameBadIDs := map[string]bool{}
	hasTraffic := false
	for _, m := range messages {
		msg, ok := m.(map[string]any)
		if !ok {
			continue
		}
		switch msg["role"] {
		case "tool":
			if id, ok := msg["tool_call_id"].(string); ok && id != "" {
				resultIDs[id] = true
				hasTraffic = true
			}
		case "assistant":
			if tcs, ok := msg["tool_calls"].([]any); ok {
				for _, tci := range tcs {
					tc, ok := tci.(map[string]any)
					if !ok {
						continue
					}
					if id, ok := tc["id"].(string); ok && id != "" {
						callIDs[id] = true
						if toolCallNameMissing(tc) {
							nameBadIDs[id] = true
						}
						hasTraffic = true
					}
				}
			}
		}
	}
	if !hasTraffic {
		return messages, false
	}
	keepCalls := map[string]bool{}
	for id := range callIDs {
		if nameBadIDs[id] {
			continue
		}
		if resultIDs[id] {
			keepCalls[id] = true
		}
	}
	changed := false
	for _, m := range messages {
		msg, ok := m.(map[string]any)
		if !ok {
			continue
		}
		if role, _ := msg["role"].(string); role != "assistant" {
			continue
		}
		tcs, ok := msg["tool_calls"].([]any)
		if !ok || len(tcs) == 0 {
			continue
		}
		keptCalls := make([]any, 0, len(tcs))
		for _, tci := range tcs {
			tc, ok := tci.(map[string]any)
			if !ok {
				continue
			}
			if id, _ := tc["id"].(string); keepCalls[id] {
				keptCalls = append(keptCalls, tc)
			}
		}
		if len(keptCalls) == len(tcs) {
			continue
		}
		changed = true
		if len(keptCalls) == 0 {
			delete(msg, "tool_calls")
			continue
		}
		msg["tool_calls"] = keptCalls
	}
	kept := make([]any, 0, len(messages))
	seenResult := map[string]bool{}
	for _, m := range messages {
		msg, ok := m.(map[string]any)
		if !ok {
			kept = append(kept, m)
			continue
		}
		if role, _ := msg["role"].(string); role == "tool" {
			id, _ := msg["tool_call_id"].(string)
			if !keepCalls[id] || seenResult[id] {
				changed = true
				continue
			}
			seenResult[id] = true
		}
		kept = append(kept, m)
	}
	if !changed {
		return messages, false
	}
	return kept, true
}

// ---------- 11153：工具结果后紧跟 user 的抢救 ----------

var afterToolsRefused = regexp.MustCompile(`(?i)must end with a user message|"code"\s*:\s*"?11153(?:[^0-9]|$)`)

func isAfterToolsRefused(body string) bool { return afterToolsRefused.MatchString(body) }

// replyAfterTools 在「工具结果与尾部 user」之间插一条空 assistant。
func replyAfterTools(obj map[string]any) bool {
	msgs, ok := obj["messages"].([]any)
	if !ok || len(msgs) < 2 {
		return false
	}
	tail := len(msgs)
	for tail > 0 {
		m, ok := msgs[tail-1].(map[string]any)
		if !ok {
			return false
		}
		if role, _ := m["role"].(string); role != "user" {
			break
		}
		tail--
	}
	if tail == len(msgs) || tail == 0 {
		return false
	}
	prev, ok := msgs[tail-1].(map[string]any)
	if !ok {
		return false
	}
	if role, _ := prev["role"].(string); role != "tool" {
		return false
	}
	out := make([]any, 0, len(msgs)+1)
	out = append(out, msgs[:tail]...)
	out = append(out, map[string]any{"role": "assistant", "content": ""})
	out = append(out, msgs[tail:]...)
	obj["messages"] = out
	return true
}
