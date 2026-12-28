package main

// auth.go 设备码授权（对齐原项目 internal/loginsite 的站点表与三端点）。
//
// 流程：
//   1. POST {base}/v2/plugin/auth/state?platform=<platform>  → {state, authUrl}
//   2. 用户在浏览器打开 authUrl 完成登录
//   3. GET  {base}/v2/plugin/auth/token?state=<state>        → {accessToken, refreshToken, expiresIn, domain}
//   4. GET  {base}/v2/plugin/login/account?state=<state>     → {uid, enterpriseId, nickname}
//
// state 跨请求保存：EO 上没有 KV（KV 仅 Edge Functions），所以把 site+state 打包成
// 带 HMAC 的 ticket 交给客户端回传，服务端无需存储——单实例/多实例都成立。

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type Site struct {
	ID        string
	Realm     string
	API       string
	Origin    string
	Platform  string
	UserAgent string
	Domain    string // X-Domain 头（前端主机名，不是 API base）
	Version   string // 授权链接 version 参数 = 官方客户端包版本
}

var (
	siteCN = Site{
		ID: "cn", Realm: "cn",
		API: "https://copilot.tencent.com", Origin: "https://www.codebuddy.cn",
		Platform:  "workbuddy",
		UserAgent: "WorkBuddy/5.13.1 WorkBuddy/5.13.1 CLI/2.185.0",
		Domain:    "www.workbuddy.cn", Version: "5.13.1",
	}
	siteIntl = Site{
		ID: "intl", Realm: "global",
		API: "https://www.codebuddy.ai", Origin: "https://www.codebuddy.ai",
		Platform:  "workbuddy-ai",
		UserAgent: "workbuddy-ai/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0",
		Domain:    "www.codebuddy.ai", Version: "5.12.5",
	}
	siteWorkBuddy = Site{
		ID: "workbuddy", Realm: "global",
		API: "https://www.workbuddy.ai", Origin: "https://www.workbuddy.ai",
		Platform:  "workbuddy-ai",
		UserAgent: "workbuddy-ai/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0",
		Domain:    "www.workbuddy.ai", Version: "5.12.5",
	}
)

func siteFor(id string) Site {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "workbuddy":
		return siteWorkBuddy
	case "cn":
		return siteCN
	}
	return siteIntl
}

func traceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

var loginClient = &http.Client{Timeout: 25 * time.Second}

// doJSON 发一次请求并要求业务信封 code==0。
func doJSON(req *http.Request) (json.RawMessage, error) {
	resp, err := loginClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	// 上游成功体可能直接是数据，也可能包 {code,msg,data}
	var env struct {
		Code *int            `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(b, &env) == nil && env.Code != nil {
		if *env.Code != 0 {
			return nil, fmt.Errorf("upstream code=%d msg=%s", *env.Code, env.Msg)
		}
		if len(env.Data) > 0 {
			return env.Data, nil
		}
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("upstream http %d: %s", resp.StatusCode, truncate(string(b), 200))
	}
	return b, nil
}

func loginHeaders(s Site, extra map[string]string) http.Header {
	h := http.Header{}
	h.Set("Accept", "application/json, text/plain, */*")
	h.Set("User-Agent", s.UserAgent)
	h.Set("X-Product", "SaaS")
	h.Set("X-Request-ID", traceID())
	for k, v := range extra {
		h.Set(k, v)
	}
	return h
}

// ticket 把 site+state 打包成可回传的短票据（HMAC 防篡改）。
type ticketPayload struct {
	SiteID string `json:"s"`
	State  string `json:"t"`
	TS     int64  `json:"i"`
}

func hmacKey(cfg GwConfig) []byte {
	k := cfg.APIKey
	if k == "" {
		k = "wb2api-eo-ticket"
	}
	sum := sha256.Sum256([]byte(k))
	return sum[:]
}

func makeTicket(cfg GwConfig, site, state string) string {
	b, _ := json.Marshal(ticketPayload{SiteID: site, State: state, TS: time.Now().Unix()})
	body := base64.RawURLEncoding.EncodeToString(b)
	m := hmac.New(sha256.New, hmacKey(cfg))
	m.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func parseTicket(cfg GwConfig, t string) (ticketPayload, error) {
	var p ticketPayload
	parts := strings.SplitN(t, ".", 2)
	if len(parts) != 2 {
		return p, fmt.Errorf("bad ticket")
	}
	m := hmac.New(sha256.New, hmacKey(cfg))
	m.Write([]byte(parts[0]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(sig, m.Sum(nil)) {
		return p, fmt.Errorf("bad ticket signature")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, err
	}
	if time.Since(time.Unix(p.TS, 0)) > 15*time.Minute {
		return p, fmt.Errorf("ticket expired")
	}
	return p, nil
}

// decorateAuthURL 补官方授权链接的 version 参数（对齐 loginsite.DecorateAuthURL）。
func decorateAuthURL(raw string, s Site) string {
	if raw == "" || s.Version == "" {
		return raw
	}
	if strings.Contains(raw, "version=") {
		return raw
	}
	sep := "?"
	if strings.Contains(raw, "?") {
		sep = "&"
	}
	return raw + sep + "version=" + s.Version
}

// LoginStart 第一步：拿授权链接。
func LoginStart(cfg GwConfig, siteID string) (authURL, ticket string, err error) {
	s := siteFor(siteID)
	url := fmt.Sprintf("%s/v2/plugin/auth/state?platform=%s", s.API, s.Platform)
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader("{}"))
	if err != nil {
		return "", "", err
	}
	req.Header = loginHeaders(s, map[string]string{
		"Content-Type": "application/json",
		"X-Domain":     s.Domain,
	})
	raw, err := doJSON(req)
	if err != nil {
		return "", "", err
	}
	var st struct {
		State   string `json:"state"`
		AuthURL string `json:"authUrl"`
	}
	if err := json.Unmarshal(raw, &st); err != nil || st.State == "" || st.AuthURL == "" {
		return "", "", fmt.Errorf("auth/state: missing state or authUrl: %s", truncate(string(raw), 200))
	}
	return decorateAuthURL(st.AuthURL, s), makeTicket(cfg, s.ID, st.State), nil
}

// LoginPoll 第二步：取 token + 账号信息，返回可落库的凭证。
func LoginPoll(cfg GwConfig, ticket string) (*Credential, error) {
	p, err := parseTicket(cfg, ticket)
	if err != nil {
		return nil, err
	}
	s := siteFor(p.SiteID)

	req, err := http.NewRequest(http.MethodGet, s.API+"/v2/plugin/auth/token?state="+p.State, nil)
	if err != nil {
		return nil, err
	}
	req.Header = loginHeaders(s, nil) // auth/token 真机不带 x-domain
	raw, err := doJSON(req)
	if err != nil {
		return nil, err
	}
	var tok struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
		ExpiresIn    int64  `json:"expiresIn"`
		Domain       string `json:"domain"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil || tok.AccessToken == "" {
		return nil, fmt.Errorf("登录未完成或返回异常: %s", truncate(string(raw), 200))
	}

	cred := &Credential{
		AccessToken:  tok.AccessToken,
		RefreshToken: tok.RefreshToken,
		Domain:       tok.Domain,
		Realm:        s.Realm,
	}
	if tok.ExpiresIn > 0 {
		cred.ExpiresAt = time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second).Unix()
	}

	// login/account：uid/nickname。失败不阻断（token 已拿到），但 uid 缺失会影响
	// X-User-Id 头，尽量拿。
	ar, err := http.NewRequest(http.MethodGet, s.API+"/v2/plugin/login/account?state="+p.State, nil)
	if err == nil {
		ar.Header = loginHeaders(s, map[string]string{
			"X-Domain":      s.Domain,
			"Authorization": "Bearer " + tok.AccessToken,
		})
		if ab, e := doJSON(ar); e == nil {
			var acct struct {
				UID          string `json:"uid"`
				EnterpriseID string `json:"enterpriseId"`
				Nickname     string `json:"nickname"`
			}
			if json.Unmarshal(ab, &acct) == nil {
				cred.UID, cred.EnterpriseID, cred.Nickname = acct.UID, acct.EnterpriseID, acct.Nickname
			}
		}
	}
	return cred, nil
}

// Refresh 刷新 token（对齐 doRefresh：POST refresh，body `{}`，双发 AT+RT 头）。
func Refresh(cfg GwConfig, cred *Credential) error {
	if strings.TrimSpace(cred.RefreshToken) == "" {
		return fmt.Errorf("no refreshToken")
	}
	s := siteFor(siteOfRealm(cfg, cred))
	url := s.API + "/v2/plugin/auth/token/refresh"
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader("{}"))
	if err != nil {
		return err
	}
	h := loginHeaders(s, map[string]string{
		"Content-Type":          "application/json",
		"Accept":                "application/json, text/plain, */*",
		"X-Refresh-Token":       cred.RefreshToken,
		"X-Auth-Refresh-Source": "plugin",
		"X-Domain":              s.Domain,
	})
	if cred.UID != "" {
		h.Set("X-User-Id", cred.UID)
	}
	if cred.EnterpriseID != "" {
		h.Set("X-Enterprise-Id", cred.EnterpriseID)
	}
	if cred.AccessToken != "" {
		h.Set("Authorization", "Bearer "+cred.AccessToken)
	} else {
		h.Set("X-No-Authorization", "true")
	}
	req.Header = h
	raw, err := doJSON(req)
	if err != nil {
		return err
	}
	var tok struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
		ExpiresIn    int64  `json:"expiresIn"`
		Domain       string `json:"domain"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil || tok.AccessToken == "" {
		return fmt.Errorf("refresh_failed: no accessToken — re-login required")
	}
	cred.AccessToken = tok.AccessToken
	if tok.RefreshToken != "" {
		cred.RefreshToken = tok.RefreshToken
	}
	if tok.Domain != "" {
		cred.Domain = tok.Domain
	}
	if tok.ExpiresIn > 0 && tok.ExpiresIn < 10*365*24*3600 {
		cred.ExpiresAt = time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second).Unix()
	}
	return nil
}

func siteOfRealm(cfg GwConfig, cred *Credential) string {
	if cred != nil && cred.Realm == "cn" {
		return "cn"
	}
	if cred != nil && cred.Domain != "" {
		switch {
		case strings.Contains(cred.Domain, "workbuddy.ai"):
			return "workbuddy"
		case strings.Contains(cred.Domain, "codebuddy.ai"):
			return "intl"
		case strings.Contains(cred.Domain, "workbuddy.cn"), strings.Contains(cred.Domain, "codebuddy.cn"):
			return "cn"
		}
	}
	return cfg.SiteName
}
