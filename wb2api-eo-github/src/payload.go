package main

// payload.go 出站请求体变换。三项原样保留：
//   1) 工具调用兼容层（tools.go）——schema 归一化 + 配对四步 + 11153 抢救
//   2) DeepSeek 思考默认——thinking.type=enabled + 缺档补 high，客户端显式档位不覆盖
//   3) 出站强制 stream:true —— 入站缺省非流式由聚合兜底
//
// 已对齐：prompt_cache_key 注入（按 uid + 会话源稳定派生）。
// 没抄的：历史裁剪（keepRounds）、reasoning_content 回填/镜像、掩码脱敏。

import (
	"encoding/json"
	"strings"
)

var effortRank = map[string]int{"off": 0, "minimal": 1, "low": 2, "medium": 3, "high": 4, "xhigh": 5, "max": 6}

const defaultDeepSeekEffort = "high"

func isDeepSeekModel(model string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(model)), "deepseek")
}

// modelAliases 客户端侧别名 → 上游真实模型名。
// deepseek-v4.1-flash-1214 是用户自定的接入名，路由到 global 目录的 deepseek-v4.1-flash。
var modelAliases = map[string]string{
	"deepseek-v4.1-flash-1214": "deepseek-v4.1-flash",
}

// applyModelAlias 别名展开（裸名匹配；realm 前缀剥离后仍生效）。
func applyModelAlias(obj map[string]any) {
	cur, ok := obj["model"].(string)
	if !ok || cur == "" {
		return
	}
	realm, bare := SplitRealmPrefix(cur)
	if mapped, hit := modelAliases[bare]; hit {
		if realm != "" {
			obj["model"] = realm + ":" + mapped
		} else {
			obj["model"] = mapped
		}
	}
}

// SplitRealmPrefix "cn:"/"global:" 前缀剥离（网关侧选号协议，上游只认裸名）。
func SplitRealmPrefix(model string) (realm, bare string) {
	if i := strings.IndexByte(model, ':'); i >= 0 {
		switch model[:i] {
		case "cn", "global":
			return model[:i], model[i+1:]
		}
	}
	return "", model
}

func effortValueOff(obj map[string]any) bool {
	for _, k := range []string{"reasoning_effort", "reasoningEffort"} {
		if v, ok := obj[k].(string); ok {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "off", "none", "disabled":
				return true
			}
		}
	}
	return false
}

func requestedEffort(obj map[string]any) string {
	for _, k := range []string{"reasoning_effort", "reasoningEffort"} {
		if v, ok := obj[k].(string); ok {
			if s := strings.TrimSpace(strings.ToLower(v)); s != "" {
				return s
			}
		}
	}
	return ""
}

// injectThinking 对 deepseek 系注入 thinking.type=enabled + 缺档补默认档。
// 与原实现同语义：显式 enabled/disabled 绝不覆盖 type；disabled 删档位字段。
func injectThinking(obj map[string]any, defaultEffort string) {
	model, _ := obj["model"].(string)
	if !isDeepSeekModel(model) {
		return
	}
	if effortValueOff(obj) {
		delete(obj, "reasoning_effort")
		delete(obj, "reasoningEffort")
		if th, ok := obj["thinking"].(map[string]any); ok {
			th["type"] = "disabled"
		} else {
			obj["thinking"] = map[string]any{"type": "disabled"}
		}
		return
	}
	th, ok := obj["thinking"].(map[string]any)
	typ := ""
	if ok {
		typ, _ = th["type"].(string)
		typ = strings.TrimSpace(typ)
	}
	if typ != "" {
		if strings.EqualFold(typ, "disabled") {
			delete(obj, "reasoning_effort")
			delete(obj, "reasoningEffort")
			return
		}
		ensureDeepSeekEffort(obj, defaultEffort)
		return
	}
	if !ok {
		obj["thinking"] = map[string]any{"type": "enabled"}
	} else {
		th["type"] = "enabled"
	}
	ensureDeepSeekEffort(obj, defaultEffort)
}

func ensureDeepSeekEffort(obj map[string]any, defaultEffort string) {
	if _, has := obj["reasoning_effort"]; has {
		return
	}
	if _, has := obj["reasoningEffort"]; has {
		return
	}
	if defaultEffort == "" {
		defaultEffort = defaultDeepSeekEffort
	}
	obj["reasoning_effort"] = defaultEffort
}

// normalizeReasoningEffort 把档位对齐到模型支持集；未知模型/未知档位一律透传。
// 本网关不请求上游模型目录，efforts 由配置（WB2_EFFORTS）给出，缺省 nil = 不降级。
func normalizeReasoningEffort(obj map[string]any, efforts map[string][]string, model string) string {
	if len(efforts) == 0 {
		return ""
	}
	if effortValueOff(obj) {
		delete(obj, "reasoning_effort")
		delete(obj, "reasoningEffort")
		return ""
	}
	supported, ok := efforts[model]
	if !ok || len(supported) == 0 {
		return ""
	}
	key := ""
	if _, present := obj["reasoning_effort"]; present {
		key = "reasoning_effort"
	} else if _, present := obj["reasoningEffort"]; present {
		key = "reasoningEffort"
	} else {
		return ""
	}
	reqStr, ok := obj[key].(string)
	if !ok {
		return ""
	}
	reqStr = strings.TrimSpace(strings.ToLower(reqStr))
	reqIdx, known := effortRank[reqStr]
	if !known {
		return ""
	}
	best, bestIdx, bestDist := "", -1, 1<<30
	for _, s := range supported {
		idx, k := effortRank[strings.TrimSpace(strings.ToLower(s))]
		if !k {
			continue
		}
		dist := idx - reqIdx
		if dist < 0 {
			dist = -dist
		}
		if dist > bestDist {
			continue
		}
		if dist == bestDist && idx <= bestIdx {
			continue
		}
		best, bestIdx, bestDist = s, idx, dist
	}
	if best == "" {
		return reqStr
	}
	if !strings.EqualFold(best, reqStr) {
		obj[key] = best
	}
	return best
}

// consoleSystemFallback global 域兜底 system（照抄原项目 payload.go）。
const consoleSystemFallback = "Follow the user's instructions and respond in the user's language."

// translateMaxCompletionTokens max_completion_tokens → max_tokens（上游只认后者）。
func translateMaxCompletionTokens(obj map[string]any) {
	alias, has := obj["max_completion_tokens"]
	delete(obj, "max_completion_tokens")
	if !has {
		return
	}
	if _, explicit := obj["max_tokens"]; explicit {
		return
	}
	switch v := alias.(type) {
	case float64:
		if v > 0 && v == float64(int64(v)) {
			obj["max_tokens"] = int64(v)
		}
	case int64:
		if v > 0 {
			obj["max_tokens"] = v
		}
	case int:
		if v > 0 {
			obj["max_tokens"] = int64(v)
		}
	}
}

// clampGPTMinMaxTokens GPT 系 max_tokens < 16 一律 400 11133，抬到下限。
func clampGPTMinMaxTokens(obj map[string]any) {
	model, _ := obj["model"].(string)
	if !strings.Contains(strings.ToLower(model), "gpt-") {
		return
	}
	var v int64
	switch n := obj["max_tokens"].(type) {
	case float64:
		v = int64(n)
	case int64:
		v = n
	case int:
		v = int64(n)
	default:
		return
	}
	if v < 16 {
		obj["max_tokens"] = int64(16)
	}
}

// normalizeRoles developer → system（上游 role 白名单不含 developer，命中 11128）。
func normalizeRoles(obj map[string]any) {
	msgs, ok := obj["messages"].([]any)
	if !ok {
		return
	}
	for _, m := range msgs {
		msg, ok := m.(map[string]any)
		if !ok {
			continue
		}
		if role, _ := msg["role"].(string); strings.EqualFold(role, "developer") {
			msg["role"] = "system"
		}
	}
}

// dropUnknownKeys 上游不认的 OpenAI SDK 伴生键，留着可能读到未知字段。
func dropUnknownKeys(obj map[string]any) {
	delete(obj, "store")
	delete(obj, "prompt_cache_retention")
}

// TransformBody 完整出站变换。返回 (出站 body, requestedEffort, effectiveEffort)。
// accountRealm：账号所属域（global/cn），模型名无显式前缀时用它判定域。
func TransformBody(src []byte, cfg GwConfig, efforts map[string][]string, accountRealm string) ([]byte, string, string, error) {
	return transformBody(src, cfg, efforts, accountRealm, "", "", false)
}

// TransformBodyWithCache 同 TransformBody，另外注入 prompt_cache_key
// （按 uid + 会话源稳定派生 UUIDv4 形态，对齐源项目 cache_key.go）。
// 客户端已带 prompt_cache_key 时不覆盖。
func TransformBodyWithCache(src []byte, cfg GwConfig, efforts map[string][]string, accountRealm, uid, convSource string) ([]byte, string, string, error) {
	return transformBody(src, cfg, efforts, accountRealm, uid, convSource, true)
}

func injectPromptCacheKey(obj map[string]any, uid, convSource string) {
	if v, ok := obj["prompt_cache_key"].(string); ok && v != "" {
		return
	}
	conv := convSource
	if v, ok := obj["conversation_id"].(string); ok && v != "" {
		conv = v
	} else if v, ok := obj["conversationId"].(string); ok && v != "" {
		conv = v
	}
	obj["prompt_cache_key"] = buildStableUUID(uid, conv, "")
}

func transformBody(src []byte, cfg GwConfig, efforts map[string][]string, accountRealm, uid, convSource string, injectCacheKey bool) ([]byte, string, string, error) {
	var obj map[string]any
	if err := json.Unmarshal(src, &obj); err != nil {
		return src, "", "", nil // 非 JSON 直接透传，错误由上游给
	}

	// 模型别名展开（在剥 realm 前缀之前）
	applyModelAlias(obj)

	// 模型名：剥 realm 前缀（剥之前记录 realm）；缺失补 auto（对齐原项目）。
	reqRealm := accountRealm
	if cur, ok := obj["model"].(string); ok {
		r, bare := SplitRealmPrefix(cur)
		if r != "" {
			reqRealm = r
		}
		if bare != cur {
			obj["model"] = bare
		}
	} else if _, exists := obj["model"]; !exists || obj["model"] == "" {
		obj["model"] = "auto"
	}

	translateMaxCompletionTokens(obj)
	clampGPTMinMaxTokens(obj)
	dropUnknownKeys(obj)

	// 出站强制流式（原 payload.go:145）；stream_options 补 include_usage。
	obj["stream"] = true
	if _, has := obj["stream_options"]; !has {
		obj["stream_options"] = map[string]any{"include_usage": true}
	}

	normalizeToolChoice(obj)
	normalizeToolPatterns(obj)
	normalizeRoles(obj)
	// global 域首条非 system 时前置兜底 system（上游渠道校验要求首条 system，
	// 缺失即 400 11-128 "first message is not system prompt"，照抄 ensureConsoleSystem）
	if reqRealm == "global" {
		if msgs, ok := obj["messages"].([]any); ok && len(msgs) > 0 {
			needInject := true
			if first, ok := msgs[0].(map[string]any); ok {
				if role, _ := first["role"].(string); strings.EqualFold(strings.TrimSpace(role), "system") {
					needInject = false
				}
			}
			if needInject {
				obj["messages"] = append([]any{map[string]any{"role": "system", "content": consoleSystemFallback}}, msgs...)
			}
		}
	}

	if msgs, ok := obj["messages"].([]any); ok {
		obj["messages"] = repairToolPairing(msgs)
	}

	// 出站脱敏（对齐原项目 sanitize.go）：客户端（Claude Code 等）system prompt 里的
	// 固定模板句会被上游按逐字匹配判「非官方客户端」→ 400 11-128，这里做最小改写。
	if msgs, ok := obj["messages"].([]any); ok {
		sanitizeMessages(msgs, true)
	}
	sanitizeTools(obj["tools"])

	modelName, _ := obj["model"].(string)
	requested := requestedEffort(obj)
	injectThinking(obj, cfg.DefaultEffort)
	effective := normalizeReasoningEffort(obj, efforts, modelName)

	if injectCacheKey {
		injectPromptCacheKey(obj, uid, convSource)
	}

	out, err := json.Marshal(obj)
	if err != nil {
		return src, requested, effective, err
	}
	return out, requested, effective, nil
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
