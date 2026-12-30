package main

// handler.go 入站路由与 chat 管道（多账号池版）。
//
// 入站行为对齐原项目：
//   - stream 缺省 = false → 非流式 JSON（本地聚合上游流）
//   - 客户端显式 stream:true → SSE 透传
//   - 模型名回显：聚合体/流式 chunk 的 model 恒为客户端原发名（含 realm 前缀）
//   - 11153（must end with a user message）出站前插空 assistant 重试一次
//   - 上游 401 → refresh 一次重试一次
//
// 多账号（对齐原项目 internal/pool）：
//   - 选号：未禁用 / realm 匹配 / 未在本次请求试过 / 不在冷却 / 积分 > 0 / 模型不在模型冷却
//   - 429/14003 → 模型级软冷却 10s→60s，换号
//   - 402/积分不足 → 硬冷却到次日 04:00（CST），换号
//   - 5xx/网络错误 → 30s 软冷却 + fail_count+1，换号
//   - 401 refresh 失败 → 标记 dead，换号

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type gateway struct {
	cfg   GwConfig
	store Store
	pool  *accountPool
	mu    sync.Mutex
	key   string // 缓存的入站 key
}

func newGateway(cfg GwConfig, store Store) *gateway {
	return &gateway{cfg: cfg, store: store, pool: newAccountPool(store, cfg.Strategy)}
}

// effectiveKey 入站 key：环境变量 app_key 优先，没配则从 PG wb2_setting 读。
func (g *gateway) effectiveKey() string {
	if g.cfg.APIKey != "" {
		return g.cfg.APIKey
	}
	g.mu.Lock()
	if g.key != "" {
		k := g.key
		g.mu.Unlock()
		return k
	}
	g.mu.Unlock()
	if ps, ok := g.store.(pgBackend); ok {
		if v, err := ps.getSetting("app_key"); err == nil && strings.TrimSpace(v) != "" {
			k := strings.TrimSpace(v)
			g.mu.Lock()
			g.key = k
			g.mu.Unlock()
			return k
		}
	}
	return ""
}

func (g *gateway) checkAuth(r *http.Request) bool {
	key := g.effectiveKey()
	if key == "" {
		return true // 空key不鉴权，仅本地调试
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return false
	}
	return strings.TrimSpace(h[len("Bearer "):]) == key
}

// queryKeyOK 允许用 ?key=<app_key> 鉴权（方便浏览器/定时器直接 GET /qd?key=...）。
func (g *gateway) queryKeyOK(r *http.Request) bool {
	key := strings.TrimSpace(r.URL.Query().Get("key"))
	if key == "" {
		return false
	}
	ek := g.effectiveKey()
	return ek != "" && key == ek
}

func (g *gateway) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", g.chatCompletions)
	mux.HandleFunc("/chat/completions", g.chatCompletions)
	mux.HandleFunc("/v1/responses", g.responses)
	mux.HandleFunc("/v1/models", g.models)
	mux.HandleFunc("/v1/messages", g.messages)
	mux.HandleFunc("/v1/messages/count_tokens", g.countTokens)
	mux.HandleFunc("/login/start", g.loginStart)
	mux.HandleFunc("/login/poll", g.loginPoll)
	mux.HandleFunc("/signin", g.signin)
	mux.HandleFunc("/qd", g.signin)
	mux.HandleFunc("/qt", g.signin)
	mux.HandleFunc("/accounts", g.accounts)
	mux.HandleFunc("/cz", g.reload)
	mux.HandleFunc("/credit", g.credit)
	// /ip 诊断端点：返回本函数访问外网时的出口 IP
	mux.HandleFunc("/ip", func(w http.ResponseWriter, r *http.Request) {
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Get("https://api.ipify.org?format=json")
		if err != nil {
			writeAPIError(w, 502, "diagnostic_error", err.Error())
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		_ = g.pool.reload()
		accs := g.pool.list()
		healthy := 0
		now := time.Now()
		for _, a := range accs {
			if a.Status == "ok" && !(a.CooldownUntil.Valid && a.CooldownUntil.Time.After(now)) && !(a.CreditRemain.Valid && a.CreditRemain.Int64 <= 0) {
				healthy++
			}
		}
		writeJSON(w, 200, map[string]any{
			"status": "ok", "store": g.store.Name(),
			"accounts": len(accs), "healthy": healthy,
		})
	})
	return mux
}

// ---------- 管理端点 ----------

func (g *gateway) reload(w http.ResponseWriter, r *http.Request) {
	if !g.checkAuth(r) {
		writeAPIError(w, 401, "authentication_error", "invalid api key")
		return
	}
	g.mu.Lock()
	g.key = ""
	g.mu.Unlock()
	if err := g.pool.reload(); err != nil {
		writeAPIError(w, 503, "reload_failed", err.Error())
		return
	}
	accs := g.pool.list()
	writeJSON(w, 200, map[string]any{"ok": true, "store": g.store.Name(), "accounts": len(accs)})
}

func (g *gateway) accounts(w http.ResponseWriter, r *http.Request) {
	if !g.checkAuth(r) {
		writeAPIError(w, 401, "authentication_error", "invalid api key")
		return
	}
	if err := g.pool.reload(); err != nil {
		writeAPIError(w, 503, "store_error", err.Error())
		return
	}
	now := time.Now()
	list := []map[string]any{}
	for _, a := range g.pool.list() {
		item := map[string]any{
			"uid": a.UID, "nickname": a.Nickname, "realm": a.Realm, "status": a.Status,
			"fail_count": a.FailCount, "expires_at": a.ExpiresAt, "expired": a.expired(),
			"cooldown_kind": a.CooldownKind, "cooldown_reason": a.CooldownReason,
			"checkin_streak": a.CheckinStreak,
		}
		if a.CreditRemain.Valid {
			item["credit_remain"] = a.CreditRemain.Int64
		}
		if a.CreditTotal.Valid {
			item["credit_total"] = a.CreditTotal.Int64
		}
		if a.CooldownUntil.Valid {
			item["cooldown_until"] = a.CooldownUntil.Time.Format(time.RFC3339)
			item["cooling"] = a.CooldownUntil.Time.After(now)
		}
		if a.LastUsedAt.Valid {
			item["last_used_at"] = a.LastUsedAt.Time.Format(time.RFC3339)
		}
		if a.LastCheckinDay.Valid {
			item["last_checkin_day"] = a.LastCheckinDay.String
		}
		if len(a.ModelCooldowns) > 0 {
			item["model_cooldowns"] = a.ModelCooldowns
		}
		list = append(list, item)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(list), "accounts": list})
}

// credit 刷新所有账号的积分并写回 PG。
func (g *gateway) credit(w http.ResponseWriter, r *http.Request) {
	if !g.checkAuth(r) {
		writeAPIError(w, 401, "authentication_error", "invalid api key")
		return
	}
	if err := g.pool.reload(); err != nil {
		writeAPIError(w, 503, "store_error", err.Error())
		return
	}
	out := []map[string]any{}
	for _, a := range g.pool.list() {
		item := map[string]any{"uid": a.UID, "nickname": a.Nickname}
		c, err := g.ensureFresh(a)
		if err != nil {
			item["error"] = err.Error()
			out = append(out, item)
			continue
		}
		res, err := fetchCredit(g.cfg, c)
		if err != nil {
			item["error"] = err.Error()
			out = append(out, item)
			continue
		}
		g.pool.setCredit(a.UID, res.Remain, res.Total)
		item["remain"] = res.Remain
		item["total"] = res.Total
		item["unit"] = res.Unit
		out = append(out, item)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "results": out})
}

// signin 给外部定时器调用：遍历所有账号签到 + 刷新积分（幂等，一天多调几次也无害）。
func (g *gateway) signin(w http.ResponseWriter, r *http.Request) {
	if !g.checkAuth(r) && !g.queryKeyOK(r) {
		writeAPIError(w, 401, "authentication_error", "invalid api key")
		return
	}
	if err := g.pool.reload(); err != nil {
		writeAPIError(w, 503, "store_error", err.Error())
		return
	}
	today := cstToday(time.Now())
	out := []map[string]any{}
	for _, a := range g.pool.list() {
		item := map[string]any{"uid": a.UID, "nickname": a.Nickname}
		c, err := g.ensureFresh(a)
		if err != nil {
			item["state"] = "refresh_failed"
			item["detail"] = truncate(err.Error(), 200)
			out = append(out, item)
			continue
		}
		rec := DailyCheckin(g.cfg, c)
		item["state"] = rec.State
		item["credit"] = rec.Credit
		item["streak"] = rec.StreakDays
		if rec.Msg != "" {
			item["msg"] = truncate(rec.Msg, 200)
		}
		if rec.State == "checked" || rec.State == "already" {
			g.pool.setCheckin(a.UID, today, rec.StreakDays, true)
			if cr, err := fetchCredit(g.cfg, c); err == nil {
				g.pool.setCredit(a.UID, cr.Remain, cr.Total)
				item["remain"] = cr.Remain
				item["total"] = cr.Total
			}
		}
		if g.pool.store != nil {
			_ = g.pool.store.logCheckin(a.UID, today, rec.State, rec.Credit, truncate(rec.Msg, 200))
		}
		item["keepalive"] = g.keepalive(a, c)
		out = append(out, item)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "day": today, "count": len(out), "results": out})
}

// keepalive token 保活（对齐原项目 runKeepalive）：临期 7 天内、或距上次刷新超过 30 天时
// 主动 refresh 一次，拿到新的 access token + 新的 refresh token（轮换续期）。
func (g *gateway) keepalive(a *Account, c *Credential) string {
	now := time.Now()
	need := false
	if c.ExpiresAt > 0 && time.Unix(c.ExpiresAt, 0).Sub(now) < 7*24*time.Hour {
		need = true
	}
	if !need && (!a.LastRefreshAt.Valid || now.Sub(a.LastRefreshAt.Time) > 30*24*time.Hour) {
		need = true
	}
	if !need {
		return "skip"
	}
	if err := Refresh(g.cfg, c); err != nil {
		return "failed: " + truncate(err.Error(), 120)
	}
	g.pool.updateCred(c)
	return "refreshed"
}

// ---------- 登录授权 ----------

func (g *gateway) loginStart(w http.ResponseWriter, r *http.Request) {
	site := r.URL.Query().Get("site")
	if site == "" {
		site = g.cfg.SiteName
	}
	url, ticket, err := LoginStart(g.cfg, site)
	if err != nil {
		writeAPIError(w, 502, "upstream_error", err.Error())
		return
	}
	pollURL := publicBaseURL(r) + "/login/poll?ticket=" + ticket
	writeJSON(w, 200, map[string]any{
		"auth_url": url,
		"ticket":   ticket,
		"poll_url": pollURL,
		"site":     site,
		"next":     "浏览器打开 auth_url 完成登录，然后打开 poll_url 完成授权",
	})
}

// publicBaseURL 取外部可访问的地址（云函数内部看到的 r.Host 是平台内网域名，
// 不能直接给客户端用）：优先 eo-pages-host / X-Forwarded-Host，最后才退回 r.Host。
func publicBaseURL(r *http.Request) string {
	if base := strings.TrimRight(strings.TrimSpace(gwGlobal.cfg.PublicURL), "/"); base != "" {
		return base
	}
	host := strings.TrimSpace(r.Header.Get("eo-pages-host"))
	if host == "" {
		host = strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	}
	if host == "" {
		host = r.Host
	}
	scheme := "https"
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	} else if r.TLS == nil && (strings.HasPrefix(host, "127.0.0.1") || strings.HasPrefix(host, "localhost")) {
		scheme = "http"
	}
	return scheme + "://" + host
}

func (g *gateway) loginPoll(w http.ResponseWriter, r *http.Request) {
	ticket := r.URL.Query().Get("ticket")
	if ticket == "" {
		writeAPIError(w, 400, "invalid_request", "missing ticket")
		return
	}
	cred, err := LoginPoll(g.cfg, ticket)
	if err != nil {
		writeAPIError(w, 400, "login_pending", err.Error())
		return
	}
	if cred.UID == "" {
		writeAPIError(w, 400, "login_pending", "账号 uid 缺失，稍后重试或重新授权")
		return
	}
	if err := g.store.Save(cred); err != nil {
		writeAPIError(w, 500, "store_error", err.Error())
		return
	}
	_ = g.pool.reload()
	if r.URL.Query().Get("raw") == "1" && g.checkAuth(r) {
		writeJSON(w, 200, map[string]any{"ok": true, "store": g.store.Name(), "wb2_auth_json": cred})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "uid": cred.UID, "nickname": cred.Nickname,
		"realm": cred.Realm, "domain": cred.Domain, "store": g.store.Name(),
	})
}

func (g *gateway) models(w http.ResponseWriter, r *http.Request) {
	if !g.checkAuth(r) {
		writeAPIError(w, 401, "authentication_error", "invalid api key")
		return
	}
	_ = g.pool.reload()
	prefixes := map[string]bool{}
	for _, a := range g.pool.list() {
		if a.Realm == "cn" {
			prefixes["cn:"] = true
		} else {
			prefixes["global:"] = true
		}
	}
	if len(prefixes) == 0 {
		prefixes["global:"] = true
	}
	now := time.Now().Unix()
	data := []any{}
	ids := []string{"deepseek-v4.1-flash-1214", "deepseek-v4.1-flash", "deepseek-v4.1-flash-sg", "default-model", "primary-model", "balanced-model", "fast-model"}
	for prefix := range prefixes {
		for _, id := range ids {
			data = append(data, map[string]any{"id": prefix + id, "object": "model", "created": now, "owned_by": "workbuddy"})
		}
	}
	writeJSON(w, 200, map[string]any{"object": "list", "data": data})
}

// ---------- 账号刷新 ----------

func (g *gateway) ensureFresh(a *Account) (*Credential, error) {
	c := a.Credential
	if strings.TrimSpace(c.AccessToken) != "" && !c.expired() {
		return &c, nil
	}
	if err := Refresh(g.cfg, &c); err != nil {
		return nil, err
	}
	g.pool.updateCred(&c)
	return &c, nil
}

func isCreditExhausted(body string) bool {
	l := strings.ToLower(body)
	return strings.Contains(l, "insufficient") || strings.Contains(l, "no credit") ||
		strings.Contains(l, "credit exhausted") || strings.Contains(l, "balance") ||
		strings.Contains(body, "积分不足") || strings.Contains(body, "余额不足")
}

// handleUpstreamFailure 按原项目口径把上游错误映射成冷却 + 换号；返回 true 表示换下一个号。
func (g *gateway) handleUpstreamFailure(acc *Account, bareModel string, status int, errBody string) bool {
	switch {
	case status == 429 || isModelBusyBody(errBody):
		g.pool.markModelBusy(acc.UID, bareModel, truncate(errBody, 120))
		return true
	case status == 402 || isCreditExhausted(errBody):
		g.pool.markHard(acc.UID, truncate(errBody, 120))
		return true
	case status >= 500:
		g.pool.markSoft(acc.UID, fmt.Sprintf("upstream %d", status), 30*time.Second)
		return true
	}
	return false
}

func fixAfterTools(body []byte) ([]byte, bool) {
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return nil, false
	}
	if !replyAfterTools(obj) {
		return nil, false
	}
	nb, err := json.Marshal(obj)
	if err != nil {
		return nil, false
	}
	return nb, true
}


// ---------- 会话键 / 轮级 ID（会话粘性用） ----------

func contentText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	return flattenContent(v)
}

// sessionKeyFrom 会话键：客户端给了 conversation_id 就用它；否则用
// 「第一条 system + 第一条 user 消息」的哈希派生（多轮对话前缀不变 → key 稳定）。
func sessionKeyFrom(body []byte, r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("X-Conversation-ID")); v != "" {
		return "h:" + v
	}
	if v := strings.TrimSpace(r.Header.Get("X-Session-Id")); v != "" {
		return "h:" + v
	}
	var obj struct {
		ConversationID  string `json:"conversation_id"`
		ConversationID2 string `json:"conversationId"`
		PromptCacheKey  string `json:"prompt_cache_key"`
		Metadata        struct {
			ConversationID  string `json:"conversation_id"`
			ConversationID2 string `json:"conversationId"`
		} `json:"metadata"`
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &obj) != nil {
		return ""
	}
	if obj.ConversationID != "" {
		return "c:" + obj.ConversationID
	}
	if obj.ConversationID2 != "" {
		return "c:" + obj.ConversationID2
	}
	if obj.Metadata.ConversationID != "" {
		return "c:" + obj.Metadata.ConversationID
	}
	if obj.Metadata.ConversationID2 != "" {
		return "c:" + obj.Metadata.ConversationID2
	}
	if obj.PromptCacheKey != "" {
		return "k:" + obj.PromptCacheKey
	}
	var sys, user string
	for _, m := range obj.Messages {
		switch strings.ToLower(m.Role) {
		case "system":
			if sys == "" {
				sys = contentText(m.Content)
			}
		case "user":
			if user == "" {
				user = contentText(m.Content)
			}
		}
	}
	if sys == "" && user == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("sess|" + sys + "|" + user))
	return "d:" + hex.EncodeToString(sum[:8])
}

// turnRequestID 轮级聚合键：最后一条 user 消息的「序号 + 文本」哈希，
// 同一次发送内的重试/换号保持稳定，用户发下一条消息就变。
func turnRequestID(body []byte) string {
	var obj struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &obj) != nil {
		return ""
	}
	for i := len(obj.Messages) - 1; i >= 0; i-- {
		if strings.EqualFold(obj.Messages[i].Role, "user") {
			sum := sha256.Sum256([]byte("turn|" + strconv.Itoa(i) + "|" + contentText(obj.Messages[i].Content)))
			return hex.EncodeToString(sum[:16])
		}
	}
	return ""
}

// pickWithSticky 选号：先看会话粘性绑定，绑定的号可用就用它（返回其 conversation_id）；
// 否则走正常加权随机。
func (g *gateway) pickWithSticky(tried map[string]bool, model, realm, sessKey string, now time.Time) (*Account, string) {
	if sessKey != "" {
		if b := g.pool.stickyGet(sessKey); b != nil && !tried[b.UID] {
			if a := g.pool.byUID(b.UID); a != nil && accountUsable(a, model, realm, now) {
				return a, b.ConversationID
			}
		}
	}
	return g.pool.pick(tried, model, realm, now), ""
}

// ---------- /v1/chat/completions ----------

func (g *gateway) chatCompletions(w http.ResponseWriter, r *http.Request) {
	if !g.checkAuth(r) {
		writeAPIError(w, 401, "authentication_error", "invalid api key")
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, 405, "invalid_request", "POST only")
		return
	}
	body, berr := readInboundBody(r)
	if berr != nil {
		writeAPIError(w, berr.Status, berr.Code, berr.Msg)
		return
	}

	var peek struct {
		Stream bool   `json:"stream"`
		Model  string `json:"model"`
	}
	_ = json.Unmarshal(body, &peek)
	wantStream := peek.Stream
	modelEcho := strings.TrimSpace(peek.Model)
	realm, bareModel := SplitRealmPrefix(modelEcho)
	sessKey := sessionKeyFrom(body, r)
	turnReq := turnRequestID(body)

	if err := g.pool.reload(); err != nil {
		writeAPIError(w, 503, "store_error", err.Error())
		return
	}

	tried := map[string]bool{}
	var lastMsg string
	lastStatus := 0
	for attempt := 0; attempt < g.cfg.MaxAttempts; attempt++ {
		acc, stickyConv := g.pickWithSticky(tried, bareModel, realm, sessKey, time.Now())
		if acc == nil {
			break
		}
		tried[acc.UID] = true
		cred, err := g.ensureFresh(acc)
		if err != nil {
			g.pool.markDead(acc.UID, "refresh: "+truncate(err.Error(), 160))
			lastMsg, lastStatus = err.Error(), 503
			continue
		}
		out, _, _, err := TransformBodyWithCache(body, g.cfg, nil, cred.Realm, cred.UID, sessKey)
		if err != nil {
			writeAPIError(w, 500, "server_error", err.Error())
			return
		}
		ids := newChatIDs()
		if sessKey != "" {
			// 稳定派生会话级 X-Conversation-ID（对齐源项目）：同一账号同一会话
			// 跨实例/冷启动也是同一个值 → 上游前缀缓存槽稳定。
			ids.conv = buildTimeOrderedUUID(cred.UID, sessKey, "")
		} else if stickyConv != "" {
			ids.conv = stickyConv
		}
		if turnReq != "" {
			ids.convReq = turnReq
		}
		resp, err := g.doChatWithBusyRetry(r.Context(), cred, out, ids)
		if err != nil {
			g.pool.markSoft(acc.UID, "network: "+truncate(err.Error(), 120), 30*time.Second)
			lastMsg, lastStatus = err.Error(), 502
			continue
		}
		if resp.StatusCode == 200 {
			g.pool.markSuccess(acc.UID, bareModel); g.pool.stickySet(sessKey, acc.UID, ids.conv, bareModel)
			g.writeChatOK(w, resp, wantStream, modelEcho)
			return
		}
		errBody := readUpstreamError(resp)
		// 11153：插空 assistant 重试一次（同账号）
		if resp.StatusCode == 400 && isAfterToolsRefused(errBody) {
			if nb, ok := fixAfterTools(out); ok {
				if resp2, err2 := g.doChatWithBusyRetry(r.Context(), cred, nb, ids); err2 == nil {
					if resp2.StatusCode == 200 {
						g.pool.markSuccess(acc.UID, bareModel); g.pool.stickySet(sessKey, acc.UID, ids.conv, bareModel)
						g.writeChatOK(w, resp2, wantStream, modelEcho)
						return
					}
					errBody = readUpstreamError(resp2)
					resp = resp2
				}
			}
		}
		// 401：刷新一次重试
		if resp.StatusCode == 401 {
			if e := Refresh(g.cfg, cred); e == nil {
				g.pool.updateCred(cred)
				if resp2, err2 := g.doChatWithBusyRetry(r.Context(), cred, out, ids); err2 == nil {
					if resp2.StatusCode == 200 {
						g.pool.markSuccess(acc.UID, bareModel); g.pool.stickySet(sessKey, acc.UID, ids.conv, bareModel)
						g.writeChatOK(w, resp2, wantStream, modelEcho)
						return
					}
					errBody = readUpstreamError(resp2)
					resp = resp2
				}
			}
			if resp.StatusCode == 401 {
				g.pool.markDead(acc.UID, "401: "+truncate(errBody, 120))
				lastMsg, lastStatus = errBody, 401
				continue
			}
		}
		if g.handleUpstreamFailure(acc, bareModel, resp.StatusCode, errBody) {
			lastMsg, lastStatus = errBody, resp.StatusCode
			continue
		}
		writeAPIError(w, resp.StatusCode, "upstream_error", truncate(errBody, 2000))
		return
	}
	if lastStatus == 0 {
		lastStatus = 503
	}
	if lastMsg == "" {
		lastMsg = "no available account (all cooling down / no credit / dead)"
	}
	writeAPIError(w, lastStatus, "upstream_error", "no available account: "+truncate(lastMsg, 500))
}

func (g *gateway) writeChatOK(w http.ResponseWriter, resp *http.Response, wantStream bool, modelEcho string) {
	defer resp.Body.Close()
	if wantStream {
		sseHeaders(w)
		if err := RelayStream(w, resp.Body, modelEcho); err != nil {
			fmt.Println("WARN relay:", err)
		}
		return
	}
	agg, err := Aggregate(resp.Body)
	if err != nil {
		writeAPIError(w, 502, "upstream_error", err.Error())
		return
	}
	if modelEcho != "" {
		agg["model"] = modelEcho
	}
	writeJSON(w, http.StatusOK, agg)
}

// isModelBusyBody 判断上游 429 是不是「模型繁忙」的瞬时错误（14003 too many requests）。
func isModelBusyBody(s string) bool {
	return strings.Contains(s, "14003") || strings.Contains(s, "too many requests") || strings.Contains(s, "Model busy")
}

// doChatWithBusyRetry 遇到 429/14003（模型瞬时饱和）时退避重试（最多 3 次，总等待 ~6s）。
func (g *gateway) doChatWithBusyRetry(ctx context.Context, cred *Credential, body []byte, ids *chatIDs) (*http.Response, error) {
	resp, err := DoChat(ctx, g.cfg, cred, body, ids)
	for attempt := 1; attempt <= 3 && err == nil && resp.StatusCode == 429; attempt++ {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()
		if !isModelBusyBody(string(b)) {
			resp.Body = io.NopCloser(bytes.NewReader(b))
			return resp, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt) * time.Second):
		}
		resp, err = DoChat(ctx, g.cfg, cred, body, ids)
	}
	return resp, err
}

// ---------- /v1/responses ----------

func (g *gateway) responses(w http.ResponseWriter, r *http.Request) {
	if !g.checkAuth(r) {
		writeAPIError(w, 401, "authentication_error", "invalid api key")
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, 405, "invalid_request", "POST only")
		return
	}
	body, berr := readInboundBody(r)
	if berr != nil {
		writeAPIError(w, berr.Status, berr.Code, berr.Msg)
		return
	}
	chatBody, modelEcho, wantStream, err := responsesToChat(body)
	if err != nil {
		writeAPIError(w, 400, "invalid_request", err.Error())
		return
	}
	realm, bareModel := SplitRealmPrefix(modelEcho)
	sessKey := sessionKeyFrom(chatBody, r)
	turnReq := turnRequestID(chatBody)

	if err := g.pool.reload(); err != nil {
		writeAPIError(w, 503, "store_error", err.Error())
		return
	}

	tried := map[string]bool{}
	var lastMsg string
	lastStatus := 0
	for attempt := 0; attempt < g.cfg.MaxAttempts; attempt++ {
		acc, stickyConv := g.pickWithSticky(tried, bareModel, realm, sessKey, time.Now())
		if acc == nil {
			break
		}
		tried[acc.UID] = true
		cred, err := g.ensureFresh(acc)
		if err != nil {
			g.pool.markDead(acc.UID, "refresh: "+truncate(err.Error(), 160))
			lastMsg, lastStatus = err.Error(), 503
			continue
		}
		out, _, _, err := TransformBodyWithCache(chatBody, g.cfg, nil, cred.Realm, cred.UID, sessKey)
		if err != nil {
			writeAPIError(w, 500, "server_error", err.Error())
			return
		}
		ids := newChatIDs()
		if sessKey != "" {
			ids.conv = buildTimeOrderedUUID(cred.UID, sessKey, "")
		} else if stickyConv != "" {
			ids.conv = stickyConv
		}
		if turnReq != "" {
			ids.convReq = turnReq
		}
		resp, err := g.doChatWithBusyRetry(r.Context(), cred, out, ids)
		if err != nil {
			g.pool.markSoft(acc.UID, "network: "+truncate(err.Error(), 120), 30*time.Second)
			lastMsg, lastStatus = err.Error(), 502
			continue
		}
		if resp.StatusCode == 200 {
			g.pool.markSuccess(acc.UID, bareModel); g.pool.stickySet(sessKey, acc.UID, ids.conv, bareModel)
			g.writeResponsesOK(w, resp, wantStream, modelEcho)
			return
		}
		errBody := readUpstreamError(resp)
		if resp.StatusCode == 400 && isAfterToolsRefused(errBody) {
			if nb, ok := fixAfterTools(out); ok {
				if resp2, err2 := g.doChatWithBusyRetry(r.Context(), cred, nb, ids); err2 == nil {
					if resp2.StatusCode == 200 {
						g.pool.markSuccess(acc.UID, bareModel); g.pool.stickySet(sessKey, acc.UID, ids.conv, bareModel)
						g.writeResponsesOK(w, resp2, wantStream, modelEcho)
						return
					}
					errBody = readUpstreamError(resp2)
					resp = resp2
				}
			}
		}
		if resp.StatusCode == 401 {
			if e := Refresh(g.cfg, cred); e == nil {
				g.pool.updateCred(cred)
				if resp2, err2 := g.doChatWithBusyRetry(r.Context(), cred, out, ids); err2 == nil {
					if resp2.StatusCode == 200 {
						g.pool.markSuccess(acc.UID, bareModel); g.pool.stickySet(sessKey, acc.UID, ids.conv, bareModel)
						g.writeResponsesOK(w, resp2, wantStream, modelEcho)
						return
					}
					errBody = readUpstreamError(resp2)
					resp = resp2
				}
			}
			if resp.StatusCode == 401 {
				g.pool.markDead(acc.UID, "401: "+truncate(errBody, 120))
				lastMsg, lastStatus = errBody, 401
				continue
			}
		}
		if g.handleUpstreamFailure(acc, bareModel, resp.StatusCode, errBody) {
			lastMsg, lastStatus = errBody, resp.StatusCode
			continue
		}
		writeAPIError(w, resp.StatusCode, "upstream_error", truncate(errBody, 2000))
		return
	}
	if lastStatus == 0 {
		lastStatus = 503
	}
	if lastMsg == "" {
		lastMsg = "no available account (all cooling down / no credit / dead)"
	}
	writeAPIError(w, lastStatus, "upstream_error", "no available account: "+truncate(lastMsg, 500))
}

func (g *gateway) writeResponsesOK(w http.ResponseWriter, resp *http.Response, wantStream bool, modelEcho string) {
	defer resp.Body.Close()
	if wantStream {
		sseHeaders(w)
		if err := relayResponsesStream(w, resp.Body, modelEcho); err != nil {
			fmt.Println("WARN relay responses:", err)
		}
		return
	}
	agg, err := Aggregate(resp.Body)
	if err != nil {
		writeAPIError(w, 502, "upstream_error", err.Error())
		return
	}
	if modelEcho != "" {
		agg["model"] = modelEcho
	}
	writeJSON(w, http.StatusOK, chatToResponse(agg))
}
