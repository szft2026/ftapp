package main

// upstream.go 出站请求。头形态对齐原项目 headers.go 的 chat 路径（摘必要项）。
//
// 明确没做的：uTLS ClientHello 指纹复刻（原项目 tlsfingerprint.go）。
// 那部分要在进程内自定义 TLS 栈，依赖 github.com/refraction-networking/utls；
// 这里先用标准库，头/UA 尽量贴官方客户端。若上游按 JA3 拦，再补 utls。

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// upstreamClient 出站 HTTP 客户端。
// 默认走 uTLS 复刻官方 Node/OpenSSL ClientHello（WB2_TLS_FINGERPRINT=go 回退原生），
// 禁 h2（官方 ClientHello 无 ALPN，与原项目口径一致）。
var upstreamClient = &http.Client{
	// 不设整体 Timeout：流式响应要活多久由 ctx 控制（EO 侧墙上时间另有 120s 上限）
	Transport: newUpstreamTransport(os.Getenv("WB2_TLS_FINGERPRINT")),
}

func newUpstreamTransport(fp string) *http.Transport {
	if _, err := validateTLSFingerprint(fp); err != nil {
		fp = TLSFingerprintNode
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   false,
	}
	if useNodeFingerprint(fp) {
		// uTLS：每次拨号按官方 spec 重建 ClientHello，无 ALPN、cipher/扩展顺序逐字节对齐。
		// 不设 ClientSessionCache：session resumption 会注入 pre_shared_key 扩展改掉 JA3，
		// 官方 ClientHello 的 session_ticket(35) 扩展由 spec 里的 SessionTicketExtension 表达。
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host, _, _ := net.SplitHostPort(addr)
			cfg := &utls.Config{
				ServerName:                         host,
				NextProtos:                         []string{}, // 无 ALPN：官方 Node 主进程形态
				SessionTicketsDisabled:             true,
				PreferSkipResumptionOnNilExtension: true,
			}
			uconn := utls.UClient(raw, cfg, utls.HelloCustom)
			if err := uconn.ApplyPreset(officialHelloSpec()); err != nil {
				raw.Close()
				return nil, err
			}
			if err := uconn.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			return uconn, nil
		}
	}
	return tr
}

// ---------- chat 出站头族（对齐原项目 ChatHeaders 全量） ----------

// buildStableUUID 由 (uid, conversation, purpose) 稳定派生 UUIDv4 形态 36 字符
// （对齐源项目 buildCacheKey：prompt_cache_key 用）。同 (账号, 会话) 恒得同值 → 上游前缀缓存槽稳定。
func buildStableUUID(uid, conversation, purpose string) string {
	in := uid + "|" + conversation
	if purpose != "" {
		in += "|" + purpose
	}
	sum := sha256.Sum256([]byte(in))
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x40 // version 4
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// buildTimeOrderedUUID 由 (uid, conversation, purpose) 稳定派生 UUIDv7 形态 36 字符
// （对齐源项目 buildTimeOrderedUUID：X-Conversation-ID 用）。时间位由哈希派生，
// 同一 (账号, 会话) 恒得同值 → 跨实例/冷启动也是同一个缓存槽。
func buildTimeOrderedUUID(uid, conversation, purpose string) string {
	in := uid + "|" + conversation
	if purpose != "" {
		in += "|" + purpose
	}
	sum := sha256.Sum256([]byte(in))
	const (
		anchorMS = int64(1767225600000)                 // 2026-01-01T00:00:00Z
		windowMS = int64(24 * 30 * 24 * 60 * 60 * 1000) // ≈24 个月
	)
	ms := uint64(anchorMS + int64(binary.BigEndian.Uint64(sum[8:16])%uint64(windowMS)))
	var u [16]byte
	u[0] = byte(ms >> 40)
	u[1] = byte(ms >> 32)
	u[2] = byte(ms >> 24)
	u[3] = byte(ms >> 16)
	u[4] = byte(ms >> 8)
	u[5] = byte(ms)
	copy(u[6:], sum[:10])
	u[6] = (u[6] & 0x0f) | 0x70 // version 7
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// chatIDs 会话级 ID 组：同一入站请求的重试共享同一组（官方一轮内聚合主键不变）。
type chatIDs struct {
	conv    string // X-Conversation-ID（UUIDv7 时间有序）
	convReq string // X-Conversation-Request-ID（32 hex，轮级聚合主键）
	msgID   string // X-Conversation-Message-ID / X-Request-ID
	trace   string // X-Trace-ID / X-B3-TraceId（32 hex）
	span    string // X-B3-SpanId（16 hex）
	parent  string // X-B3-ParentSpanId（16 hex）
	acp     string // acp-connection-id（UUIDv7）
}

func newChatIDs() *chatIDs {
	return &chatIDs{
		conv:    newTimeOrderedID(),
		convReq: newMessageID(),
		msgID:   newMessageID(),
		trace:   newTraceID(),
		span:    newSpanID(),
		parent:  newSpanID(),
		acp:     newTimeOrderedID(),
	}
}

// newMessageID 32 hex：12 位毫秒时间前缀 + 20 hex 随机（对齐 session.NewMessageID）。
func newMessageID() string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%012x%020x", time.Now().UnixMilli(), 1)
	}
	return fmt.Sprintf("%012x%s", time.Now().UnixMilli(), hex.EncodeToString(b))
}

// newTimeOrderedID UUIDv7 形态 36 字符（对齐 session.NewTimeOrderedID）。
func newTimeOrderedID() string {
	var b [16]byte
	ms := uint64(time.Now().UnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	if _, err := rand.Read(b[6:]); err != nil {
		for i := 6; i < 16; i++ {
			b[i] = byte(ms >> uint((i%6)*8))
		}
	}
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func newTraceID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return newMessageID()
	}
	return hex.EncodeToString(b)
}

func newSpanID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%016x", 1)
	}
	return hex.EncodeToString(b)
}

// buildChatHeaders 组装 chat 全量出站头。
func buildChatHeaders(cfg GwConfig, h http.Header, cred *Credential, ids *chatIDs) {
	s := siteFor(siteOfRealm(cfg, cred))
	global := cred.Realm == "global" || strings.Contains(upstreamDomain(cred), ".ai")
	ver := s.Version
	cliVer := "2.181.0"
	brand := "workbuddy-ai"
	if !global {
		cliVer = "2.185.0"
		brand = "WorkBuddy"
	}
	ua := "WorkBuddy/" + ver + " " + brand + "/" + ver + " CLI/" + cliVer

	h.Set("Accept", "application/json")
	h.Set("Content-Type", "application/json")
	h.Set("User-Agent", ua)
	h.Set("X-Requested-With", "XMLHttpRequest")
	h.Set("X-Product", "SaaS")
	h.Set("Authorization", "Bearer "+cred.AccessToken)
	if cred.UID != "" {
		h.Set("X-User-Id", cred.UID)
	} else {
		h.Set("X-No-User-Id", "true")
	}
	// 企业/域头：只发有值的；global 只发 X-Domain（无 X-No-* 哨兵头）
	if global {
		h.Set("X-Domain", "www.workbuddy.ai")
	} else {
		if cred.EnterpriseID != "" {
			h.Set("X-Enterprise-Id", cred.EnterpriseID)
		}
		h.Set("X-Domain", s.Domain)
	}
	// X-Private-Data：国际版发行版 DefaultModelOptimizationOff=true → 个人号发 true
	if global {
		h.Set("X-Private-Data", "true")
	} else {
		h.Set("X-Private-Data", "false")
	}
	// 会话头族：上游渠道校验要求三件套齐全，缺任一头即 400 11-128
	h.Set("X-Conversation-ID", ids.conv)
	h.Set("X-Conversation-Request-ID", ids.convReq)
	h.Set("X-Conversation-Message-ID", ids.msgID)
	h.Set("X-Request-ID", ids.msgID)
	h.Set("X-Root-Request-ID", ids.convReq)
	h.Set("X-Trace-ID", ids.trace)
	h.Set("X-B3-TraceId", ids.trace)
	h.Set("X-B3-SpanId", ids.span)
	h.Set("X-B3-ParentSpanId", ids.parent)
	h.Set("X-B3-Sampled", "1")
	h.Set("b3", ids.trace+"-"+ids.span+"-1-"+ids.parent)
	h.Set("traceparent", "00-"+ids.trace+"-"+ids.span+"-01")
	h.Set("acp-connection-id", ids.acp)
	// baggage：4 成员，buddyId/buddyName 恒空值（OTel 序列化形态）
	h.Set("baggage", "buddyId=,buddyName=,codebuddy.session_id="+ids.conv+
		",codebuddy.conversation_request_id="+ids.convReq)
	// SDK / agent 段指纹（openai-node x-stainless-*，官方两版实测同值）
	h.Set("X-Agent-Type", "main")
	h.Set("X-Agent-Intent", "craft")
	h.Set("X-Stainless-Lang", "js")
	h.Set("X-Stainless-Package-Version", "6.25.0")
	h.Set("X-Stainless-OS", "Windows")
	h.Set("X-Stainless-Arch", "x64")
	h.Set("X-Stainless-Runtime", "node")
	h.Set("X-Stainless-Runtime-Version", "v22.21.1")
	h.Set("X-Stainless-Retry-Count", "0")
	h.Set("X-Agent-Runtime", "local-agent")
	h.Set("X-CodeBuddy-Request", "1")
	h.Set("X-Client-Version", ver)
	h.Set("X-Client-Platform", "windows")
	if global {
		h.Set("X-Client-Product", "workbuddy-ai")
	} else {
		h.Set("X-Client-Product", "WorkBuddy")
	}
}

// chatBase 返回该凭证实际要打的 base。
func chatBase(cfg GwConfig, cred *Credential) string {
	if cfg.UpstreamBase != "" {
		return strings.TrimRight(cfg.UpstreamBase, "/")
	}
	return siteFor(siteOfRealm(cfg, cred)).API
}

func upstreamUA(cfg GwConfig, cred *Credential) string {
	return siteFor(siteOfRealm(cfg, cred)).UserAgent
}

func upstreamDomain(cred *Credential) string {
	if cred != nil && cred.Domain != "" {
		return cred.Domain
	}
	return "www.workbuddy.ai"
}

// gzipMinChatBody 出站 chat body 触发 gzip 压缩的最小字节数（对齐原项目）。
// 真机 chat body 带 Content-Encoding: gzip；极小 body 压了反而更长，故设阈值。
const gzipMinChatBody = 1024

// gzipBody 用标准库 gzip 压缩出站 body（BestSpeed 与原项目一致）。
func gzipBody(src []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(src); err != nil {
		zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DoChat POST /v2/chat/completions，返回未读的响应（调用方负责关闭）。
// body 必须已经过 transform（强制 stream:true）。
// 出站 body ≥1024 字节时 gzip 压缩并带 Content-Encoding: gzip（对齐原项目）。
func DoChat(ctx context.Context, cfg GwConfig, cred *Credential, body []byte, ids *chatIDs) (*http.Response, error) {
	url := chatBase(cfg, cred) + "/v2/chat/completions"
	outBody := body
	gzipped := false
	if len(outBody) >= gzipMinChatBody {
		if z, zerr := gzipBody(outBody); zerr == nil {
			outBody, gzipped = z, true
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(outBody))
	if err != nil {
		return nil, err
	}
	if ids == nil {
		ids = newChatIDs()
	}
	h := req.Header
	buildChatHeaders(cfg, h, cred, ids)
	if gzipped {
		h.Set("Content-Encoding", "gzip")
	}

	resp, err := upstreamClient.Do(req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// readUpstreamError 把上游错误体读成可读文本（限 64KB）。
func readUpstreamError(resp *http.Response) string {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return string(b)
}

func sseHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	// 不用 json.Marshal：它默认把 & 转义成 \u0026，auth_url 在浏览器里直接看会很难复制
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, `{"error":{"message":%q,"type":"server_error"}}`, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(bytes.TrimRight(buf.Bytes(), "\n"))
}

func writeAPIError(w http.ResponseWriter, status int, typ, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{"message": msg, "type": typ},
	})
}
