package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	mrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	_ "github.com/lib/pq"
	utls "github.com/refraction-networking/utls"
)

// ==================== config.go ====================
// config.go 运行期配置。全部走环境变量，不落配置文件——
// EdgeOne Cloud Functions 没有可写磁盘，配置只能来自环境变量/绑定存储。
//
// 变量命名（用户指定）：
//   app_key            入站鉴权 key
//   app_uid            账号 uid
//   app_accessToken1/2 accessToken 拆两段（单值上限 1000 字符，1403 放不下）
//   app_refreshToken   refreshToken
//   app_time          过期时间戳（unix 秒）
// 站点/域名/realm 内置写死为 workbuddy（www.workbuddy.ai / global），不再需要环境变量。


// defaultMySQLDSN 外部 MySQL DSN（旧方案，已不用；需要时用 app_dsn 环境变量传入）。
// 格式：user:pass@tcp(host:3306)/dbname?charset=utf8mb4&parseTime=true&timeout=5s
const defaultMySQLDSN = ""

type GwConfig struct {
	// 入站鉴权：客户端 Authorization: Bearer <app_key>。空 = 不鉴权（仅限本地试）。
	APIKey string
	// 站点：固定 workbuddy（www.workbuddy.ai），不再走环境变量。
	SiteName string
	// 上游 base 覆盖（调试用）；空 = 按站点表
	UpstreamBase string
	// 默认思考档（deepseek）：对齐原项目 thinking.default_effort 默认 high
	DefaultEffort string
	// 单账号凭证（JSON，见 store.go Credential 结构）。EO 上不想建库时用它起手。
	AuthJSON string
	// 凭证文件路径（本地调试用）
	AuthFile string
	// PostgreSQL Data API（可选，用于把刷新后的 token 写回）
	PGURL string
	PGKey string
	// 外部 MySQL DSN（旧方案，已不用）
	MySQLDSN string
	UID      string
	// PostgreSQL DSN（Aiven），多账号池 + 签到都存这里
	PGDsn string
	// 单次请求最多换几个账号
	MaxAttempts int
	// 选号策略：weighted（默认）/ round_robin / sequential
	Strategy string
	// 对外访问地址（生成 poll_url 用），如 https://your-domain.example.com
	PublicURL string
	// 监听地址（本地调试）
	Listen string
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// authJSONFromParts 从 app_uid / app_accessToken1+2 / app_refreshToken / app_time 组装凭证 JSON。
func authJSONFromParts() string {
	uid := strings.TrimSpace(os.Getenv("app_uid"))
	at := os.Getenv("app_accessToken1") + os.Getenv("app_accessToken2")
	rt := strings.TrimSpace(os.Getenv("app_refreshToken"))
	ts := strings.TrimSpace(os.Getenv("app_time"))
	if uid == "" || at == "" {
		return ""
	}
	var exp int64
	if n, err := strconv.ParseInt(ts, 10, 64); err == nil {
		exp = n
	}
	cred := map[string]any{
		"uid": uid, "accessToken": at, "refreshToken": rt, "expiresAt": exp,
		"domain": "www.workbuddy.ai", "realm": "global",
	}
	b, err := jsonMarshal(cred)
	if err != nil {
		return ""
	}
	return string(b)
}

func LoadConfig() GwConfig {
	maxAttempts := 3
	if v := env("WB2_MAX_ATTEMPTS", ""); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 10 {
			maxAttempts = n
		}
	}
	return GwConfig{
		APIKey:        env("app_key", ""),
		SiteName:      "workbuddy",
		UpstreamBase:  env("WB2_UPSTREAM_BASE", ""),
		DefaultEffort: env("WB2_DEFAULT_EFFORT", "high"),
		AuthJSON:      authJSONFromParts(),
		AuthFile:      env("WB2_AUTH_FILE", "./auths/auth.json"),
		PGURL:         env("wb2_URL", env("WB2_PG_URL", "")),
		PGKey:         env("wb2_SECRET_KEY", env("WB2_PG_KEY", "")),
		MySQLDSN:      env("app_dsn", defaultMySQLDSN),
		UID:           env("app_uid", ""),
		PGDsn:         env("WB2_PG_DSN", ""),
		MaxAttempts:   maxAttempts,
		Strategy:      env("WB2_STRATEGY", "weighted"),
		PublicURL:     env("WB2_PUBLIC_URL", ""),
		Listen:        env("WB2_LISTEN", ":9000"),
	}
}

func maxBodyBytes() int64 {
	if v := env("WB2_MAX_BODY_MB", ""); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n << 20
		}
	}
	// EO 请求体上限 6MB；留 64KB 余量给 JSON 结构开销外的安全边际
	return 6<<20 - 64<<10
}

// ==================== store.go ====================
// store.go 凭证存储。
//
// 为什么不放 EO KV：KV 官方口径「当前仅支持在 Edge Functions 中使用」，
// Go 云函数拿不到；Blob 目前只有 Node SDK。所以这里用三种可实现的方式：
//   1) PG（EO PostgreSQL，PostgREST 兼容的 HTTPS Data API）——强一致，刷新后立即生效；
//   2) 本地文件——仅本地调试；
//   3) 纯环境变量——只读，刷新后的新 token 无法写回，仅用于临时试跑。
//
// 表结构（PG 侧建一次即可）：
//   create table if not exists public.wb2_auth (
//     id text primary key,
//     doc jsonb not null,
//     updated_at timestamptz not null default now()
//   );


// Credential 账号凭证（对齐原项目 auths/workbuddy-<uid>.json 的字段）。
type Credential struct {
	UID          string `json:"uid"`
	EnterpriseID string `json:"enterpriseId,omitempty"`
	Nickname     string `json:"nickname,omitempty"`
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresAt    int64  `json:"expiresAt"` // unix 秒
	Domain       string `json:"domain,omitempty"`
	Realm        string `json:"realm"` // cn | global
}

func (c *Credential) expired() bool {
	return c.ExpiresAt > 0 && time.Now().Unix() > c.ExpiresAt-120 // 提前 2 分钟视为过期
}

type Store interface {
	Load() (*Credential, error)
	Save(*Credential) error
	Name() string
}

// ---------- 内存 + 环境变量 ----------

type memStore struct {
	mu   sync.Mutex
	cred *Credential
	name string
}

func (m *memStore) Name() string { return m.name }
func (m *memStore) Load() (*Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cred == nil {
		return nil, fmt.Errorf("no credential")
	}
	cp := *m.cred
	return &cp, nil
}
func (m *memStore) Save(c *Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *c
	m.cred = &cp
	return nil
}

// ---------- 文件 ----------

type fileStore struct{ path string }

func (f *fileStore) Name() string { return "file:" + f.path }
func (f *fileStore) Load() (*Credential, error) {
	b, err := os.ReadFile(f.path)
	if err != nil {
		return nil, err
	}
	var c Credential
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}
func (f *fileStore) Save(c *Credential) error {
	b, err := json.MarshalIndent(c, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

// openStore 按优先级选一个可用的凭证存储。
func openStore(cfg GwConfig) Store {
	if cfg.PGURL != "" && cfg.PGKey != "" {
		return newPGStore(cfg.PGURL, cfg.PGKey)
	}
	if cfg.PGDsn != "" {
		return newDSNStore(cfg.PGDsn)
	}
	if cfg.AuthJSON != "" {
		var c Credential
		if err := json.Unmarshal([]byte(cfg.AuthJSON), &c); err == nil {
			return &memStore{cred: &c, name: "env"}
		}
	}
	return &fileStore{path: cfg.AuthFile}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ==================== store_pg.go ====================
// store_pg.go PostgreSQL 存储 —— 走 EdgeOne Makers 自带 PostgreSQL 的 Data API（PostgREST 风格，纯 HTTPS）。
//
// 环境变量（项目绑定数据库后自动注入）：
//   wb2_URL          https://<db>.ap-singapore.pg.edgeone.site/rest/v1
//   wb2_SECRET_KEY   sk_...
//
// 表：wb2_auth / wb2_setting / wb2_checkin_log（已用 makers db sql 建好并 grant 给 anon/authenticated）


// pgBackend 账号池存储的统一接口：Data API 版（*pgStore）与 DSN 直连版（*dsnStore）都实现它。
type pgBackend interface {
	Store
	listAccounts() ([]*Account, error)
	upsertCredential(*Credential) error
	updateTokens(uid, at, rt string, exp int64) error
	markSuccess(uid string) error
	markCooldown(uid, kind, reason string, until time.Time) error
	markDead(uid, reason string) error
	setModelCooldowns(uid string, mc map[string]modelCooldown) error
	setCredit(uid string, remain, total int64) error
	setCheckin(uid, day string, streak int, clearHard bool) error
	logCheckin(uid, day, state string, credit int, detail string) error
	getSetting(k string) (string, error)
	setSetting(k, v string) error
}

type pgStore struct {
	base string
	key  string
	hc   *http.Client
	mu   sync.Mutex
}

func newPGStore(base, key string) *pgStore {
	return &pgStore{
		base: strings.TrimRight(strings.TrimSpace(base), "/"),
		key:  strings.TrimSpace(key),
		hc:   &http.Client{Timeout: 15 * time.Second},
	}
}

func (p *pgStore) Name() string { return "pg" }

func (p *pgStore) do(method, path string, body any, prefer string) ([]byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, p.base+path, r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("apikey", p.key)
	req.Header.Set("Authorization", "Bearer "+p.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if prefer != "" {
		req.Header.Set("Prefer", prefer)
	}
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("pg %s %s: http %d %s", method, path, resp.StatusCode, truncate(string(out), 200))
	}
	return out, nil
}

type pgAuthRow struct {
	UID            string          `json:"uid"`
	AccessToken    string          `json:"access_token"`
	RefreshToken   string          `json:"refresh_token"`
	ExpiresAt      int64           `json:"expires_at"`
	Domain         string          `json:"domain"`
	Realm          string          `json:"realm"`
	EnterpriseID   string          `json:"enterprise_id"`
	Nickname       string          `json:"nickname"`
	CreditRemain   *int64          `json:"credit_remain"`
	CreditTotal    *int64          `json:"credit_total"`
	CreditUpdated  *string         `json:"credit_updated"`
	Status         string          `json:"status"`
	FailCount      int             `json:"fail_count"`
	CooldownUntil  *string         `json:"cooldown_until"`
	CooldownKind   string          `json:"cooldown_kind"`
	CooldownReason string          `json:"cooldown_reason"`
	ModelCooldowns json.RawMessage `json:"model_cooldowns"`
	LastUsedAt     *string         `json:"last_used_at"`
	LastCheckinDay *string         `json:"last_checkin_day"`
	CheckinStreak  int             `json:"checkin_streak"`
	LastRefreshAt  *string         `json:"last_refresh_at"`
}

func parseTS(s *string) (t time.Time, ok bool) {
	if s == nil || strings.TrimSpace(*s) == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999", "2006-01-02"} {
		if v, err := time.Parse(layout, strings.TrimSpace(*s)); err == nil {
			return v, true
		}
	}
	return time.Time{}, false
}

func (p *pgStore) listAccounts() ([]*Account, error) {
	out, err := p.do("GET", "/wb2_auth?select=*&order=uid.asc", nil, "")
	if err != nil {
		return nil, err
	}
	var rows []pgAuthRow
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, fmt.Errorf("pg list accounts: %w", err)
	}
	accs := make([]*Account, 0, len(rows))
	for _, r := range rows {
		a := &Account{
			Credential: Credential{
				UID: r.UID, AccessToken: r.AccessToken, RefreshToken: r.RefreshToken,
				ExpiresAt: r.ExpiresAt, Domain: r.Domain, Realm: r.Realm,
				EnterpriseID: r.EnterpriseID, Nickname: r.Nickname,
			},
			Status: r.Status, FailCount: r.FailCount,
			CooldownKind: r.CooldownKind, CooldownReason: r.CooldownReason,
			CheckinStreak:  r.CheckinStreak,
			ModelCooldowns: map[string]modelCooldown{},
		}
		if r.CreditRemain != nil {
			a.CreditRemain.Valid = true
			a.CreditRemain.Int64 = *r.CreditRemain
		}
		if r.CreditTotal != nil {
			a.CreditTotal.Valid = true
			a.CreditTotal.Int64 = *r.CreditTotal
		}
		if t, ok := parseTS(r.CreditUpdated); ok {
			a.CreditUpdated.Valid = true
			a.CreditUpdated.Time = t
		}
		if t, ok := parseTS(r.CooldownUntil); ok {
			a.CooldownUntil.Valid = true
			a.CooldownUntil.Time = t
		}
		if t, ok := parseTS(r.LastUsedAt); ok {
			a.LastUsedAt.Valid = true
			a.LastUsedAt.Time = t
		}
		if t, ok := parseTS(r.LastRefreshAt); ok {
			a.LastRefreshAt.Valid = true
			a.LastRefreshAt.Time = t
		}
		if r.LastCheckinDay != nil && *r.LastCheckinDay != "" {
			d := *r.LastCheckinDay
			if len(d) > 10 {
				d = d[:10]
			}
			a.LastCheckinDay.Valid = true
			a.LastCheckinDay.String = d
		}
		if len(r.ModelCooldowns) > 0 && string(r.ModelCooldowns) != "null" {
			_ = json.Unmarshal(r.ModelCooldowns, &a.ModelCooldowns)
		}
		accs = append(accs, a)
	}
	return accs, nil
}

func (p *pgStore) patch(uid string, fields map[string]any) error {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["updated_at"] = time.Now().UTC().Format(time.RFC3339)
	_, err := p.do("PATCH", "/wb2_auth?uid=eq."+url.QueryEscape(uid), fields, "return=minimal")
	return err
}

func (p *pgStore) upsertCredential(c *Credential) error {
	row := map[string]any{
		"uid":           c.UID,
		"access_token":  c.AccessToken,
		"refresh_token": c.RefreshToken,
		"expires_at":    c.ExpiresAt,
		"domain":        defaultStr(c.Domain, "www.workbuddy.ai"),
		"realm":         defaultStr(c.Realm, "global"),
		"enterprise_id": c.EnterpriseID,
		"nickname":      c.Nickname,
		"status":        "ok",
		"updated_at":    time.Now().UTC().Format(time.RFC3339),
	}
	_, err := p.do("POST", "/wb2_auth?on_conflict=uid", row, "resolution=merge-duplicates,return=minimal")
	return err
}

func (p *pgStore) updateTokens(uid, at, rt string, exp int64) error {
	return p.patch(uid, map[string]any{
		"access_token": at, "refresh_token": rt, "expires_at": exp,
		"last_refresh_at": time.Now().UTC().Format(time.RFC3339),
	})
}

func (p *pgStore) markSuccess(uid string) error {
	return p.patch(uid, map[string]any{
		"last_used_at": time.Now().UTC().Format(time.RFC3339),
		"fail_count":   0,
		"cooldown_until": nil, "cooldown_kind": "", "cooldown_reason": "",
	})
}

func (p *pgStore) markCooldown(uid, kind, reason string, until time.Time) error {
	return p.patch(uid, map[string]any{
		"cooldown_until":  until.UTC().Format(time.RFC3339),
		"cooldown_kind":   kind,
		"cooldown_reason": truncate(reason, 200),
	})
}

func (p *pgStore) markDead(uid, reason string) error {
	return p.patch(uid, map[string]any{"status": "dead", "cooldown_reason": truncate(reason, 200)})
}

func (p *pgStore) setModelCooldowns(uid string, mc map[string]modelCooldown) error {
	b, _ := json.Marshal(mc)
	return p.patch(uid, map[string]any{"model_cooldowns": json.RawMessage(b)})
}

func (p *pgStore) setCredit(uid string, remain, total int64) error {
	return p.patch(uid, map[string]any{
		"credit_remain": remain, "credit_total": total,
		"credit_updated": time.Now().UTC().Format(time.RFC3339),
	})
}

func (p *pgStore) setCheckin(uid, day string, streak int, clearHard bool) error {
	fields := map[string]any{
		"last_checkin_day": day,
		"checkin_streak":   streak,
	}
	if clearHard {
		fields["cooldown_until"] = nil
		fields["cooldown_kind"] = ""
		fields["cooldown_reason"] = ""
	}
	return p.patch(uid, fields)
}

func (p *pgStore) logCheckin(uid, day, state string, credit int, detail string) error {
	row := map[string]any{
		"uid": uid, "day": day, "state": state, "credit": credit, "detail": truncate(detail, 500),
	}
	_, err := p.do("POST", "/wb2_checkin_log?on_conflict=uid,day", row, "resolution=merge-duplicates,return=minimal")
	return err
}

func (p *pgStore) getSetting(k string) (string, error) {
	out, err := p.do("GET", "/wb2_setting?select=v&k=eq."+url.QueryEscape(k), nil, "")
	if err != nil {
		return "", err
	}
	var rows []struct {
		V string `json:"v"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return "", fmt.Errorf("setting %s not found", k)
	}
	return rows[0].V, nil
}

func (p *pgStore) setSetting(k, v string) error {
	_, err := p.do("POST", "/wb2_setting?on_conflict=k", map[string]any{"k": k, "v": v}, "resolution=merge-duplicates,return=minimal")
	return err
}

// ---- Store 接口（单账号兼容） ----

func (p *pgStore) Load() (*Credential, error) {
	accs, err := p.listAccounts()
	if err != nil {
		return nil, err
	}
	if len(accs) == 0 {
		return nil, fmt.Errorf("pg: no accounts")
	}
	c := accs[0].Credential
	return &c, nil
}

func (p *pgStore) Save(c *Credential) error {
	return p.upsertCredential(c)
}

func defaultStr(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// ==================== store_dsn.go ====================
// store_dsn.go 直连 PostgreSQL（Aiven）存储：用 database/sql + lib/pq。
// 仅在没配 EO Data API（wb2_URL/wb2_SECRET_KEY）时使用；配了 Data API 就走 store_pg.go。
// 与 store_pg.go 提供同样的方法集合，accountPool 里的 *pgStore 被提成接口 pgBackend 兼容两者。


type dsnStore struct {
	dsn string
	mu  sync.Mutex
	db  *sql.DB
	// schema 是否已确保（每个进程只跑一次）
	schemaOnce sync.Once
	schemaErr  error
}

func newDSNStore(dsn string) *dsnStore {
	return &dsnStore{dsn: strings.TrimSpace(dsn)}
}

func (p *dsnStore) Name() string { return "pg-dsn" }

// 注意：EO CLI 会重写 Go 源码，多行 raw string 常量会被截断，所以每条 SQL 写成单行。
var pgSchemaStatements = []string{
	"create table if not exists wb2_auth (uid text primary key, access_token text not null default '', refresh_token text not null default '', expires_at bigint not null default 0, domain text not null default 'www.workbuddy.ai', realm text not null default 'global', enterprise_id text not null default '', nickname text not null default '', credit_remain bigint, credit_total bigint, credit_updated timestamptz, status text not null default 'ok', fail_count int not null default 0, cooldown_until timestamptz, cooldown_kind text not null default '', cooldown_reason text not null default '', model_cooldowns jsonb not null default '{}'::jsonb, last_used_at timestamptz, last_checkin_day date, checkin_streak int not null default 0, last_refresh_at timestamptz, created_at timestamptz not null default now(), updated_at timestamptz not null default now())",
	"create table if not exists wb2_setting (k text primary key, v text not null)",
	"create table if not exists wb2_checkin_log (id bigserial primary key, uid text not null, day date not null, state text not null, credit int, detail text, created_at timestamptz not null default now(), unique (uid, day))",
	"alter table wb2_auth add column if not exists last_refresh_at timestamptz",
}

func (p *dsnStore) conn() (*sql.DB, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.db != nil {
		return p.db, nil
	}
	db, err := sql.Open("postgres", p.dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(5 * time.Minute)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("pg ping: %w", err)
	}
	p.schemaOnce.Do(func() {
		for _, stmt := range pgSchemaStatements {
			if _, err := db.Exec(stmt); err != nil {
				p.schemaErr = err
				return
			}
		}
	})
	if p.schemaErr != nil {
		db.Close()
		return nil, fmt.Errorf("pg schema: %w", p.schemaErr)
	}
	p.db = db
	return db, nil
}

func (p *dsnStore) listAccounts() ([]*Account, error) {
	db, err := p.conn()
	if err != nil {
		return nil, err
	}
	rows, err := db.Query(`select uid, access_token, refresh_token, expires_at,
		coalesce(domain,''), coalesce(realm,''), coalesce(enterprise_id,''), coalesce(nickname,''),
		credit_remain, credit_total, credit_updated, coalesce(status,'ok'), coalesce(fail_count,0),
		cooldown_until, coalesce(cooldown_kind,''), coalesce(cooldown_reason,''),
		coalesce(model_cooldowns::text,'{}'), last_used_at, last_checkin_day::text, coalesce(checkin_streak,0), last_refresh_at
		from wb2_auth order by uid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Account
	for rows.Next() {
		a := &Account{ModelCooldowns: map[string]modelCooldown{}}
		var mcText string
		if err := rows.Scan(&a.UID, &a.AccessToken, &a.RefreshToken, &a.ExpiresAt,
			&a.Domain, &a.Realm, &a.EnterpriseID, &a.Nickname,
			&a.CreditRemain, &a.CreditTotal, &a.CreditUpdated, &a.Status, &a.FailCount,
			&a.CooldownUntil, &a.CooldownKind, &a.CooldownReason,
			&mcText, &a.LastUsedAt, &a.LastCheckinDay, &a.CheckinStreak, &a.LastRefreshAt); err != nil {
			return nil, err
		}
		if strings.TrimSpace(mcText) != "" {
			_ = json.Unmarshal([]byte(mcText), &a.ModelCooldowns)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *dsnStore) upsertCredential(c *Credential) error {
	db, err := p.conn()
	if err != nil {
		return err
	}
	_, err = db.Exec(`insert into wb2_auth
		(uid, access_token, refresh_token, expires_at, domain, realm, enterprise_id, nickname, updated_at)
		values ($1,$2,$3,$4,$5,$6,$7,$8, now())
		on conflict (uid) do update set
		  access_token=excluded.access_token, refresh_token=excluded.refresh_token,
		  expires_at=excluded.expires_at, domain=excluded.domain, realm=excluded.realm,
		  enterprise_id=excluded.enterprise_id, nickname=excluded.nickname,
		  status='ok', updated_at=now()`,
		c.UID, c.AccessToken, c.RefreshToken, c.ExpiresAt,
		defaultStr(c.Domain, "www.workbuddy.ai"), defaultStr(c.Realm, "global"),
		c.EnterpriseID, c.Nickname)
	return err
}

func (p *dsnStore) updateTokens(uid, at, rt string, exp int64) error {
	db, err := p.conn()
	if err != nil {
		return err
	}
	_, err = db.Exec(`update wb2_auth set access_token=$2, refresh_token=$3, expires_at=$4, last_refresh_at=now(), updated_at=now() where uid=$1`,
		uid, at, rt, exp)
	return err
}

func (p *dsnStore) markSuccess(uid string) error {
	db, err := p.conn()
	if err != nil {
		return err
	}
	_, err = db.Exec(`update wb2_auth set last_used_at=now(), fail_count=0,
		cooldown_until=null, cooldown_kind='', cooldown_reason='', updated_at=now() where uid=$1`, uid)
	return err
}

func (p *dsnStore) markCooldown(uid, kind, reason string, until time.Time) error {
	db, err := p.conn()
	if err != nil {
		return err
	}
	_, err = db.Exec(`update wb2_auth set cooldown_until=$2, cooldown_kind=$3, cooldown_reason=$4,
		fail_count=fail_count+1, updated_at=now() where uid=$1`, uid, until, kind, reason)
	return err
}

func (p *dsnStore) markDead(uid, reason string) error {
	db, err := p.conn()
	if err != nil {
		return err
	}
	_, err = db.Exec(`update wb2_auth set status='dead', cooldown_reason=$2, updated_at=now() where uid=$1`, uid, reason)
	return err
}

func (p *dsnStore) setModelCooldowns(uid string, mc map[string]modelCooldown) error {
	db, err := p.conn()
	if err != nil {
		return err
	}
	b, _ := json.Marshal(mc)
	_, err = db.Exec(`update wb2_auth set model_cooldowns=$2::jsonb, updated_at=now() where uid=$1`, uid, string(b))
	return err
}

func (p *dsnStore) setCredit(uid string, remain, total int64) error {
	db, err := p.conn()
	if err != nil {
		return err
	}
	_, err = db.Exec(`update wb2_auth set credit_remain=$2, credit_total=$3, credit_updated=now(), updated_at=now() where uid=$1`,
		uid, remain, total)
	return err
}

func (p *dsnStore) setCheckin(uid, day string, streak int, clearHard bool) error {
	db, err := p.conn()
	if err != nil {
		return err
	}
	if clearHard {
		_, err = db.Exec(`update wb2_auth set last_checkin_day=$2::date, checkin_streak=greatest(checkin_streak, $3),
			cooldown_until=case when cooldown_kind='hard' then null else cooldown_until end,
			cooldown_kind=case when cooldown_kind='hard' then '' else cooldown_kind end,
			cooldown_reason=case when cooldown_kind='hard' then '' else cooldown_reason end,
			updated_at=now() where uid=$1`, uid, day, streak)
		return err
	}
	_, err = db.Exec(`update wb2_auth set last_checkin_day=$2::date, checkin_streak=greatest(checkin_streak, $3), updated_at=now() where uid=$1`,
		uid, day, streak)
	return err
}

func (p *dsnStore) logCheckin(uid, day, state string, credit int, detail string) error {
	db, err := p.conn()
	if err != nil {
		return err
	}
	_, err = db.Exec(`insert into wb2_checkin_log (uid, day, state, credit, detail)
		values ($1, $2::date, $3, $4, $5)
		on conflict (uid, day) do update set state=excluded.state, credit=excluded.credit, detail=excluded.detail, created_at=now()`,
		uid, day, state, credit, detail)
	return err
}

func (p *dsnStore) getSetting(k string) (string, error) {
	db, err := p.conn()
	if err != nil {
		return "", err
	}
	var v string
	if err := db.QueryRow(`select v from wb2_setting where k=$1`, k).Scan(&v); err != nil {
		return "", err
	}
	return v, nil
}

func (p *dsnStore) setSetting(k, v string) error {
	db, err := p.conn()
	if err != nil {
		return err
	}
	_, err = db.Exec(`insert into wb2_setting (k, v) values ($1, $2)
		on conflict (k) do update set v=excluded.v`, k, v)
	return err
}

func (p *dsnStore) Load() (*Credential, error) {
	accs, err := p.listAccounts()
	if err != nil {
		return nil, err
	}
	if len(accs) == 0 {
		return nil, fmt.Errorf("pg: no accounts")
	}
	c := accs[0].Credential
	return &c, nil
}

func (p *dsnStore) Save(c *Credential) error { return p.upsertCredential(c) }

// ==================== pool.go ====================
// pool.go 多账号池：选号、冷却、换号（对齐原项目 internal/pool 的核心语义）。
//
// 选号：候选先过滤（未禁用 / realm 匹配 / 未在本次请求试过 / 不在冷却 / 积分 > 0 /
// 该模型不在模型级冷却），再按权重取前 5 名加权随机。
// 冷却：401 refresh 失败 → dead；429/14003 → 模型级软冷却（10s→60s）；402/积分耗尽 →
// 硬冷却到次日 04:00（CST，等签到）；5xx/网络 → 短软冷却 + fail_count+1。


type modelCooldown struct {
	Until  time.Time `json:"until"`
	Reason string    `json:"reason,omitempty"`
	Hits   int       `json:"hits,omitempty"`
}

type Account struct {
	Credential
	CreditRemain   sql.NullInt64
	CreditTotal    sql.NullInt64
	CreditUpdated  sql.NullTime
	Status         string
	FailCount      int
	CooldownUntil  sql.NullTime
	CooldownKind   string
	CooldownReason string
	ModelCooldowns map[string]modelCooldown
	LastUsedAt     sql.NullTime
	LastCheckinDay sql.NullString
	CheckinStreak  int
	LastRefreshAt  sql.NullTime
}

const (
	CoolHard  = "hard"
	CoolSoft  = "soft"
	CoolModel = "model_busy"
)

// 签到 / 硬冷却都按北京时间算
var cstZone = time.FixedZone("CST", 8*3600)

func nextDay4AM(now time.Time) time.Time {
	local := now.In(cstZone)
	if local.Hour() < 4 {
		return time.Date(local.Year(), local.Month(), local.Day(), 4, 0, 0, 0, cstZone)
	}
	return time.Date(local.Year(), local.Month(), local.Day()+1, 4, 0, 0, 0, cstZone)
}

func cstToday(now time.Time) string {
	return now.In(cstZone).Format("2006-01-02")
}

// accountPool 账号池（内存态 + PG 持久化）。
type accountPool struct {
	mu       sync.Mutex
	accounts []*Account
	sticky   map[string]*stickyBinding
	store    pgBackend // nil = 单账号模式
	single   Store    // mem/file 兜底
	loaded   bool
	rr       map[string]int // round_robin 游标
	strategy string
}

func newAccountPool(store Store, strategy string) *accountPool {
	p := &accountPool{single: store, strategy: NormalizeStrategy(strategy), rr: map[string]int{}, sticky: map[string]*stickyBinding{}}
	if ps, ok := store.(pgBackend); ok {
		p.store = ps
		p.single = nil
	}
	return p
}

func NormalizeStrategy(raw string) string {
	switch raw {
	case "round_robin", "rr":
		return "round_robin"
	case "sequential", "seq":
		return "sequential"
	default:
		return "weighted"
	}
}

// reload 从存储重新加载账号列表（每次请求开头调用，保证多实例共享状态）。
func (p *accountPool) reload() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.store != nil {
		accs, err := p.store.listAccounts()
		if err != nil {
			return err
		}
		p.accounts = accs
		p.loaded = true
		return nil
	}
	if p.single != nil && !p.loaded {
		c, err := p.single.Load()
		if err != nil {
			return err
		}
		p.accounts = []*Account{{Credential: *c, Status: "ok", ModelCooldowns: map[string]modelCooldown{}}}
		p.loaded = true
	}
	return nil
}

func (p *accountPool) list() []*Account {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*Account, len(p.accounts))
	copy(out, p.accounts)
	return out
}

func (p *accountPool) byUID(uid string) *Account {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range p.accounts {
		if a.UID == uid {
			return a
		}
	}
	return nil
}

// pick 选一个可用账号；没有可用返回 nil。
func (p *accountPool) pick(tried map[string]bool, model, realm string, now time.Time) *Account {
	p.mu.Lock()
	defer p.mu.Unlock()
	var cands []*Account
	var softFallback []*Account
	for _, a := range p.accounts {
		if a.UID == "" || tried[a.UID] {
			continue
		}
		if a.Status != "" && a.Status != "ok" {
			continue
		}
		if realm != "" && a.Realm != "" && a.Realm != realm {
			continue
		}
		// 积分耗尽：直接跳过（等签到刷新）
		if a.CreditRemain.Valid && a.CreditRemain.Int64 <= 0 {
			continue
		}
		if a.CooldownUntil.Valid && a.CooldownUntil.Time.After(now) {
			// 软冷却中的账号留作兜底候选（原项目的「全冷却兜底」）
			if a.CooldownKind != CoolHard {
				softFallback = append(softFallback, a)
			}
			continue
		}
		if mc, ok := a.ModelCooldowns[model]; ok && mc.Until.After(now) {
			continue
		}
		cands = append(cands, a)
	}
	if len(cands) == 0 {
		if len(softFallback) > 0 {
			// 全冷却兜底：挑冷却截止最早的那个
			sort.SliceStable(softFallback, func(i, j int) bool {
				return softFallback[i].CooldownUntil.Time.Before(softFallback[j].CooldownUntil.Time)
			})
			return softFallback[0]
		}
		return nil
	}
	sort.SliceStable(cands, func(i, j int) bool { return accountWeight(cands[i], now) > accountWeight(cands[j], now) })
	switch p.strategy {
	case "round_robin":
		key := realm + "|" + model
		i := p.rr[key] % len(cands)
		p.rr[key] = i + 1
		return cands[i]
	case "sequential":
		return cands[0]
	}
	top := cands
	if len(top) > 5 {
		top = top[:5]
	}
	total := 0.0
	for _, a := range top {
		total += accountWeight(a, now)
	}
	r := mrand.Float64() * total
	for _, a := range top {
		r -= accountWeight(a, now)
		if r <= 0 {
			return a
		}
	}
	return top[0]
}

// accountWeight 权重：积分多、久未使用、连败少的号更容易被选中。
func accountWeight(a *Account, now time.Time) float64 {
	w := 1.0
	if a.CreditRemain.Valid && a.CreditRemain.Int64 > 0 {
		w += math.Min(float64(a.CreditRemain.Int64)/100.0, 20.0)
	}
	if a.LastUsedAt.Valid {
		idle := now.Sub(a.LastUsedAt.Time).Hours()
		if idle > 0 {
			w += math.Min(idle, 24) * 0.25
		}
	} else {
		w += 6
	}
	w /= 1.0 + float64(a.FailCount)*0.5
	if w < 0.1 {
		w = 0.1
	}
	return w
}

func (p *accountPool) persist(fn func(pgBackend) error) {
	if p.store == nil {
		return
	}
	if err := fn(p.store); err != nil {
		fmt.Println("WARN pool persist:", err)
	}
}

func (p *accountPool) markSuccess(uid, model string) {
	now := time.Now()
	var mcCopy map[string]modelCooldown
	changed := false
	p.mu.Lock()
	if a := p.byUIDLocked(uid); a != nil {
		a.LastUsedAt = sql.NullTime{Time: now, Valid: true}
		a.FailCount = 0
		a.CooldownUntil = sql.NullTime{}
		a.CooldownKind = ""
		a.CooldownReason = ""
		if len(a.ModelCooldowns) > 0 {
			if model != "" {
				if _, ok := a.ModelCooldowns[model]; ok {
					delete(a.ModelCooldowns, model)
					changed = true
				}
			}
			for k, v := range a.ModelCooldowns {
				if !v.Until.After(now) {
					delete(a.ModelCooldowns, k)
					changed = true
				}
			}
			if changed {
				mcCopy = map[string]modelCooldown{}
				for k, v := range a.ModelCooldowns {
					mcCopy[k] = v
				}
			}
		}
	}
	p.mu.Unlock()
	p.persist(func(s pgBackend) error { return s.markSuccess(uid) })
	if changed {
		p.persist(func(s pgBackend) error { return s.setModelCooldowns(uid, mcCopy) })
	}
}

func (p *accountPool) markSoft(uid, reason string, d time.Duration) {
	until := time.Now().Add(d)
	p.mu.Lock()
	if a := p.byUIDLocked(uid); a != nil {
		a.CooldownUntil = sql.NullTime{Time: until, Valid: true}
		a.CooldownKind = CoolSoft
		a.CooldownReason = truncate(reason, 200)
		a.FailCount++
	}
	p.mu.Unlock()
	p.persist(func(s pgBackend) error { return s.markCooldown(uid, CoolSoft, truncate(reason, 200), until) })
}

// markModelBusy 429/14003：模型级软冷却 10s→60s（指数），只停这个模型。
func (p *accountPool) markModelBusy(uid, model, reason string) {
	now := time.Now()
	var until time.Time
	p.mu.Lock()
	if a := p.byUIDLocked(uid); a != nil {
		if a.ModelCooldowns == nil {
			a.ModelCooldowns = map[string]modelCooldown{}
		}
		mc := a.ModelCooldowns[model]
		mc.Hits++
		d := 10 * time.Second
		for i := 1; i < mc.Hits && d < time.Minute; i++ {
			d *= 2
		}
		if d > time.Minute {
			d = time.Minute
		}
		until = now.Add(d)
		mc.Until = until
		mc.Reason = truncate(reason, 200)
		a.ModelCooldowns[model] = mc
		mcCopy := map[string]modelCooldown{}
		for k, v := range a.ModelCooldowns {
			mcCopy[k] = v
		}
		p.mu.Unlock()
		p.persist(func(s pgBackend) error { return s.setModelCooldowns(uid, mcCopy) })
		return
	}
	p.mu.Unlock()
}

// markHard 积分耗尽：硬冷却到次日 04:00（CST），等签到恢复。
func (p *accountPool) markHard(uid, reason string) {
	until := nextDay4AM(time.Now())
	p.mu.Lock()
	if a := p.byUIDLocked(uid); a != nil {
		a.CooldownUntil = sql.NullTime{Time: until, Valid: true}
		a.CooldownKind = CoolHard
		a.CooldownReason = truncate(reason, 200)
		a.CreditRemain = sql.NullInt64{Int64: 0, Valid: true}
		a.FailCount++
	}
	p.mu.Unlock()
	p.persist(func(s pgBackend) error { return s.markCooldown(uid, CoolHard, truncate(reason, 200), until) })
	p.persist(func(s pgBackend) error { return s.setCredit(uid, 0, 0) })
}

func (p *accountPool) markDead(uid, reason string) {
	p.mu.Lock()
	if a := p.byUIDLocked(uid); a != nil {
		a.Status = "dead"
		a.CooldownReason = truncate(reason, 200)
	}
	p.mu.Unlock()
	p.persist(func(s pgBackend) error { return s.markDead(uid, truncate(reason, 200)) })
}

// updateCred 刷新 token 后更新内存 + 持久化。
func (p *accountPool) updateCred(c *Credential) {
	p.mu.Lock()
	if a := p.byUIDLocked(c.UID); a != nil {
		a.Credential = *c
		a.LastRefreshAt = sql.NullTime{Time: time.Now(), Valid: true}
	}
	p.mu.Unlock()
	p.persist(func(s pgBackend) error { return s.updateTokens(c.UID, c.AccessToken, c.RefreshToken, c.ExpiresAt) })
}

func (p *accountPool) setCredit(uid string, remain, total int64) {
	p.mu.Lock()
	if a := p.byUIDLocked(uid); a != nil {
		a.CreditRemain = sql.NullInt64{Int64: remain, Valid: true}
		a.CreditTotal = sql.NullInt64{Int64: total, Valid: true}
		a.CreditUpdated = sql.NullTime{Time: time.Now(), Valid: true}
	}
	p.mu.Unlock()
	p.persist(func(s pgBackend) error { return s.setCredit(uid, remain, total) })
}

func (p *accountPool) setCheckin(uid, day string, streak int, clearHard bool) {
	p.mu.Lock()
	if a := p.byUIDLocked(uid); a != nil {
		a.LastCheckinDay = sql.NullString{String: day, Valid: true}
		if streak > a.CheckinStreak {
			a.CheckinStreak = streak
		}
		if clearHard && a.CooldownKind == CoolHard {
			a.CooldownUntil = sql.NullTime{}
			a.CooldownKind = ""
			a.CooldownReason = ""
		}
	}
	p.mu.Unlock()
	p.persist(func(s pgBackend) error { return s.setCheckin(uid, day, streak, clearHard) })
}

func (p *accountPool) byUIDLocked(uid string) *Account {
	for _, a := range p.accounts {
		if a.UID == uid {
			return a
		}
	}
	return nil
}

// ---------- 会话粘性（单实例内存，TTL 30 分钟滑动续期） ----------

const stickyTTL = 30 * time.Minute

type stickyBinding struct {
	UID            string
	ConversationID string
	Model          string
	LastActive     time.Time
}

func (p *accountPool) stickyGet(key string) *stickyBinding {
	if key == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.sticky[key]
	if b == nil {
		return nil
	}
	if time.Since(b.LastActive) > stickyTTL {
		delete(p.sticky, key)
		return nil
	}
	cp := *b
	return &cp
}

func (p *accountPool) stickySet(key, uid, convID, model string) {
	if key == "" || uid == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sticky == nil {
		p.sticky = map[string]*stickyBinding{}
	}
	if len(p.sticky) > 5000 {
		for k, b := range p.sticky {
			if time.Since(b.LastActive) > stickyTTL {
				delete(p.sticky, k)
			}
		}
	}
	b := p.sticky[key]
	if b == nil {
		b = &stickyBinding{}
		p.sticky[key] = b
	}
	b.UID = uid
	if convID != "" {
		b.ConversationID = convID
	}
	b.Model = model
	b.LastActive = time.Now()
}

// accountUsable 账号此刻是否可接单（与 pick 的过滤口径一致）。
func accountUsable(a *Account, model, realm string, now time.Time) bool {
	if a == nil || a.UID == "" {
		return false
	}
	if a.Status != "" && a.Status != "ok" {
		return false
	}
	if realm != "" && a.Realm != "" && a.Realm != realm {
		return false
	}
	if a.CreditRemain.Valid && a.CreditRemain.Int64 <= 0 {
		return false
	}
	if a.CooldownUntil.Valid && a.CooldownUntil.Time.After(now) {
		return false
	}
	if mc, ok := a.ModelCooldowns[model]; ok && mc.Until.After(now) {
		return false
	}
	return true
}

// ==================== checkin.go ====================
// checkin.go 每日签到（对齐原项目 internal/upstream/checkin_*）。
//
// 上游：POST {base}/billing/meter/daily-checkin（cn 域 /v2 前缀；global 先无前缀 404 再回落）
// 成功回执是平铺 JSON：{"credit":100,"streak_days":44,"is_streak_day":false}
// 重复签到：HTTP 400 {"code":10001,"msg":"今天已签到，请明天再来"}
// 必须区分 checked / already / pending / failed，不能只看 HTTP 状态码。


type CheckinReceipt struct {
	State      string // checked | already | pending | failed
	Credit     int
	StreakDays int
	Code       int
	Msg        string
}

var checkinClient = &http.Client{Timeout: 20 * time.Second, Transport: upstreamClient.Transport}

func billingHeaders(req *http.Request, cfg GwConfig, cred *Credential) {
	h := req.Header
	h.Set("Authorization", "Bearer "+cred.AccessToken)
	h.Set("Accept", "application/json")
	h.Set("Content-Type", "application/json")
	h.Set("X-Request-ID", newTraceID())
	h.Set("X-User-Id", cred.UID)
	h.Set("X-Domain", upstreamDomain(cred))
	h.Set("X-Product", "SaaS")
	h.Set("User-Agent", upstreamUA(cfg, cred))
	h.Set("X-Client-Version", siteFor(siteOfRealm(cfg, cred)).Version)
	h.Set("X-Client-Platform", "windows")
	h.Set("X-Client-Product", "workbuddy-ai")
	if cred.EnterpriseID != "" {
		h.Set("X-Enterprise-Id", cred.EnterpriseID)
		h.Set("X-Tenant-Id", cred.EnterpriseID)
	}
}

func checkinPaths(cred *Credential) []string {
	if cred != nil && cred.Realm == "cn" {
		return []string{"/v2/billing/meter/daily-checkin"}
	}
	return []string{"/billing/meter/daily-checkin", "/v2/billing/meter/daily-checkin"}
}

func containsAnyStr(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

var (
	checkinFailureMarkers  = []string{"失败", "fail", "not started", "未开启", "不支持"}
	checkinAlreadyMarkers  = []string{"已签到", "already", "already checked", "请明天再来"}
	checkinPendingMarkers  = []string{"处理中", "processing", "请勿重复"}
)

func classifyCheckin(status int, body []byte) CheckinReceipt {
	rec := CheckinReceipt{State: "failed"}
	var env struct {
		Code       *int            `json:"code"`
		Msg        string          `json:"msg"`
		Credit     *int            `json:"credit"`
		StreakDays *int            `json:"streak_days"`
		Data       json.RawMessage `json:"data"`
	}
	_ = json.Unmarshal(body, &env)
	rec.Msg = env.Msg
	if env.Code != nil {
		rec.Code = *env.Code
	}
	if env.Credit != nil {
		rec.Credit = *env.Credit
	}
	if env.StreakDays != nil {
		rec.StreakDays = *env.StreakDays
	}
	// data 信封里也可能带 credit / streak_days
	if len(env.Data) > 0 {
		var d struct {
			Credit     *int `json:"credit"`
			StreakDays *int `json:"streak_days"`
		}
		if json.Unmarshal(env.Data, &d) == nil {
			if d.Credit != nil {
				rec.Credit = *d.Credit
			}
			if d.StreakDays != nil {
				rec.StreakDays = *d.StreakDays
			}
		}
	}
	if rec.Msg == "" {
		rec.Msg = truncate(string(body), 200)
	}
	lower := strings.ToLower(rec.Msg)
	switch {
	case containsAnyStr(lower, checkinPendingMarkers...):
		rec.State = "pending"
	case containsAnyStr(lower, checkinFailureMarkers...):
		rec.State = "failed"
	case containsAnyStr(lower, checkinAlreadyMarkers...):
		rec.State = "already"
	case status >= 400:
		rec.State = "failed"
	case env.Code != nil && *env.Code != 0:
		rec.State = "failed"
	default:
		rec.State = "checked"
	}
	return rec
}

// DailyCheckin 调上游签到，返回分类后的回执。
func DailyCheckin(cfg GwConfig, cred *Credential) CheckinReceipt {
	base := chatBase(cfg, cred)
	paths := checkinPaths(cred)
	var last CheckinReceipt
	for i, path := range paths {
		req, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader([]byte("{}")))
		if err != nil {
			return CheckinReceipt{State: "failed", Msg: err.Error()}
		}
		billingHeaders(req, cfg, cred)
		resp, err := checkinClient.Do(req)
		if err != nil {
			return CheckinReceipt{State: "failed", Msg: err.Error()}
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == 404 && i < len(paths)-1 {
			continue
		}
		last = classifyCheckin(resp.StatusCode, body)
		return last
	}
	return last
}

// CheckinActivity 签到活动状态（只读，可选调用）。
func CheckinActivity(cfg GwConfig, cred *Credential) (map[string]any, error) {
	base := chatBase(cfg, cred)
	paths := []string{"/billing/meter/checkin-activity-status", "/v2/billing/meter/checkin-activity-status"}
	if cred != nil && cred.Realm == "cn" {
		paths = []string{"/v2/billing/meter/checkin-activity-status"}
	}
	var lastErr error
	for i, path := range paths {
		req, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader([]byte("{}")))
		if err != nil {
			return nil, err
		}
		billingHeaders(req, cfg, cred)
		resp, err := checkinClient.Do(req)
		if err != nil {
			return nil, err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode == 404 && i < len(paths)-1 {
			lastErr = err
			continue
		}
		if resp.StatusCode >= 300 {
			return nil, &upstreamStatusError{status: resp.StatusCode, body: string(body)}
		}
		var env struct {
			Code *int            `json:"code"`
			Msg  string          `json:"msg"`
			Data json.RawMessage `json:"data"`
		}
		if json.Unmarshal(body, &env) == nil && env.Code != nil && *env.Code != 0 {
			return nil, &upstreamStatusError{status: 400, body: env.Msg}
		}
		raw := body
		if len(env.Data) > 0 {
			raw = env.Data
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	return nil, lastErr
}

type upstreamStatusError struct {
	status int
	body   string
}

func (e *upstreamStatusError) Error() string {
	return "upstream " + http.StatusText(e.status) + ": " + truncate(e.body, 200)
}

// ==================== auth.go ====================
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

// ==================== upstream.go ====================
// upstream.go 出站请求。头形态对齐原项目 headers.go 的 chat 路径（摘必要项）。
//
// 明确没做的：uTLS ClientHello 指纹复刻（原项目 tlsfingerprint.go）。
// 那部分要在进程内自定义 TLS 栈，依赖 github.com/refraction-networking/utls；
// 这里先用标准库，头/UA 尽量贴官方客户端。若上游按 JA3 拦，再补 utls。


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

// ==================== tlsfingerprint.go ====================
// tlsfingerprint.go 出站 TLS ClientHello 指纹复刻（Node 22 / OpenSSL 3.x）。
// 照抄原项目 internal/upstream/tlsfingerprint.go，零逻辑改动。
//
// 真机证据（2026-11-01 抓包）：
//
//	国内 www.workbuddy.cn   JA3 71dc8c533dd919ae9f4963224a4ba8fd
//	国际 www.workbuddy.ai   JA3 71dc8c533dd919ae9f4963224a4ba8fd
//	                        JA4 t13d0a1200_5d04281c6031_b76c5ee2507d
//
// 两版完全同值——一套 spec 覆盖 CN 与 GL。
// 关键前提：官方 chat 走 Node 主进程，ClientHello **不带 ALPN**（与禁 h2 一致）。


const (
	TLSFingerprintNode = "node"
	TLSFingerprintGo   = "go"
)

const (
	OfficialJA3MD5 = "71dc8c533dd919ae9f4963224a4ba8fd"
	OfficialJA3    = "771," +
		"4865-4866-4867-49199-49195-49200-49196-49191-52393-52392-49161-49171-49162-49172-156-157-47-53," +
		"0-23-65281-10-11-35-13-51-45-43," +
		"29-23-24," +
		"0"
	OfficialJA4 = "t13d0a1200_5d04281c6031_b76c5ee2507d"
)

// officialCipherSuites 官方 18 个 cipher，顺序即真机顺序（TLS1.3 三套件排最前）。
var officialCipherSuites = []uint16{
	tls.TLS_AES_128_GCM_SHA256,                        // 0x1301
	tls.TLS_AES_256_GCM_SHA384,                        // 0x1302
	tls.TLS_CHACHA20_POLY1305_SHA256,                  // 0x1303
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,         // 0xc02f
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,       // 0xc02b
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,         // 0xc030
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,       // 0xc02c
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,         // 0xc027
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, // 0xcca9
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,   // 0xcca8
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,          // 0xc009
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,            // 0xc013
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,          // 0xc00a
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,            // 0xc014
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,               // 0x009c
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,               // 0x009d
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,                  // 0x002f
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,                  // 0x0035
}

// officialSigAlgs 官方 signature_algorithms 9 项（JA4 第三段由它决定，逐字节照抄）。
var officialSigAlgs = []utls.SignatureScheme{
	0x0403, // ecdsa_secp256r1_sha256
	0x0804, // rsa_pss_rsae_sha256
	0x0401, // rsa_pkcs1_sha256
	0x0503, // ecdsa_secp384r1_sha384
	0x0805, // rsa_pss_rsae_sha384
	0x0501, // rsa_pkcs1_sha384
	0x0806, // rsa_pss_rsae_sha512
	0x0601, // rsa_pkcs1_sha512
	0x0201, // rsa_pkcs1_sha1
}

// officialHelloSpec 复刻官方 ClientHello：扩展顺序即真机顺序，
// 顺序错 JA3 的扩展段就对不上（JA3 用出现序，JA4 用排序后）。
func officialHelloSpec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin:         tls.VersionTLS12,
		TLSVersMax:         tls.VersionTLS13,
		CipherSuites:       officialCipherSuites,
		CompressionMethods: []byte{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},                      // 0
			&utls.UtlsExtendedMasterSecretExtension{}, // 23
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient}, // 65281
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519,    // 29
				utls.CurveP256, // 23
				utls.CurveP384, // 24
			}}, // 10
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},                        // 11
			&utls.SessionTicketExtension{},                                                    // 35
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: officialSigAlgs}, // 13
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.X25519},
			}}, // 51
			&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}}, // 45
			&utls.SupportedVersionsExtension{Versions: []uint16{
				tls.VersionTLS13,
				tls.VersionTLS12,
			}}, // 43
		},
	}
}

func useNodeFingerprint(fp string) bool {
	return strings.ToLower(strings.TrimSpace(fp)) != TLSFingerprintGo
}

func validateTLSFingerprint(fp string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(fp)); v {
	case "", TLSFingerprintNode:
		return TLSFingerprintNode, nil
	case TLSFingerprintGo:
		return TLSFingerprintGo, nil
	default:
		return "", fmt.Errorf("WB2_TLS_FINGERPRINT 取值 %q 无效（可选 node / go）", fp)
	}
}

// ==================== credit.go ====================
// credit.go 积分查询（照抄原项目国际版口径）：
//   POST {base}/billing/meter/get-user-resource-summary  {}  → 当前周期聚合 remain/total
// 明细（paid/free packages 的到期批次）这里不做——只要「还剩多少积分」。
//
// 结果写回 MySQL wb2_auth.credit_remain / credit_total / credit_updated，
// 以后直接看表就知道哪个号没积分。


type creditResult struct {
	Remain int64  `json:"remain"`
	Total  int64  `json:"total"`
	Unit   string `json:"unit,omitempty"`
	Error  string `json:"error,omitempty"`
}

// flexFloat 上游容量字段可能是 JSON 数字也可能是字符串小数（"335.47000026"）。
type flexFloat float64

func (f *flexFloat) UnmarshalJSON(raw []byte) error {
	s := strings.TrimSpace(string(raw))
	if s == "null" || s == `""` {
		*f = 0
		return nil
	}
	s = strings.Trim(s, `"`)
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		*f = 0
		return nil
	}
	*f = flexFloat(v)
	return nil
}

type summaryPackage struct {
	PackageCode         string    `json:"PackageCode"`
	CycleTotalCapacity  flexFloat `json:"CycleTotalCapacity"`
	CycleRemainCapacity flexFloat `json:"CycleRemainCapacity"`
	CapacityUnit        string    `json:"CapacityUnit"`
}

type summaryReply struct {
	Packages []summaryPackage `json:"Packages"`
}

// fetchCredit 查国际版当前周期积分（remain/total）。
func fetchCredit(cfg GwConfig, cred *Credential) (*creditResult, error) {
	base := chatBase(cfg, cred)
	url := base + "/billing/meter/get-user-resource-summary"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader([]byte("{}")))
	if err != nil {
		return nil, err
	}
	h := req.Header
	h.Set("Authorization", "Bearer "+cred.AccessToken)
	h.Set("Accept", "application/json")
	h.Set("Content-Type", "application/json")
	h.Set("X-Request-ID", newTraceID())
	h.Set("X-User-Id", cred.UID)
	h.Set("X-Domain", upstreamDomain(cred))
	h.Set("X-Product", "SaaS")
	h.Set("User-Agent", upstreamUA(cfg, cred))
	h.Set("X-Client-Version", siteFor(siteOfRealm(cfg, cred)).Version)
	h.Set("X-Client-Platform", "windows")
	h.Set("X-Client-Product", "workbuddy-ai")
	if cred.EnterpriseID != "" {
		h.Set("X-Enterprise-Id", cred.EnterpriseID)
		h.Set("X-Tenant-Id", cred.EnterpriseID)
	}

	client := &http.Client{Timeout: 20 * time.Second, Transport: upstreamClient.Transport}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("credit http %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	// 信封 {code,msg,data}；data 里是 {Packages:[...]}
	var env struct {
		Code *int            `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	raw := body
	if json.Unmarshal(body, &env) == nil && env.Code != nil {
		if *env.Code != 0 {
			return nil, fmt.Errorf("credit code=%d msg=%s", *env.Code, env.Msg)
		}
		if len(env.Data) > 0 {
			raw = env.Data
		}
	}
	var sum summaryReply
	if err := json.Unmarshal(raw, &sum); err != nil {
		return nil, fmt.Errorf("credit parse: %w (%s)", err, truncate(string(raw), 120))
	}
	out := &creditResult{}
	for _, p := range sum.Packages {
		r := int64(p.CycleRemainCapacity)
		s := int64(p.CycleTotalCapacity)
		if r < 0 {
			r = 0
		}
		if r > s && s > 0 {
			r = s
		}
		out.Remain += r
		out.Total += s
		if out.Unit == "" && p.CapacityUnit != "" {
			out.Unit = p.CapacityUnit
		}
	}
	return out, nil
}

// ==================== tools.go ====================
// tools.go 工具调用兼容层——照抄原项目 internal/upstream/payload.go + tool_pairing.go
// 的判定与改写逻辑，只去掉与历史裁剪、缓存键、脱敏相关的耦合。
//
// 目的不是"美化请求"，而是让请求能过上游：schema 类型瑕疵回 11129、
// tool_call/tool 结果配对断裂回 11148、缺 function.name 回 11133，这三类
// 都是"整条会话每轮 400"，只能在出站前修。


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

// ==================== payload.go ====================
// payload.go 出站请求体变换。三项原样保留：
//   1) 工具调用兼容层（tools.go）——schema 归一化 + 配对四步 + 11153 抢救
//   2) DeepSeek 思考默认——thinking.type=enabled + 缺档补 high，客户端显式档位不覆盖
//   3) 出站强制 stream:true —— 入站缺省非流式由聚合兜底
//
// 已对齐：prompt_cache_key 注入（按 uid + 会话源稳定派生）。
// 没抄的：历史裁剪（keepRounds）、reasoning_content 回填/镜像、掩码脱敏。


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

// ==================== sanitize.go ====================
// sanitize.go 出站请求体脱敏：剥离上游内容审核黑名单指纹。
//
// 背景：客户端（Claude Code 类 CLI）在 system prompt 注入若干固定模板句，
// 上游内容审核按逐字精确匹配拦截（非语义审核），一字改动即可绕过。
// 策略：键值/header 型指纹整段剥离；承载语义的模板句最小改写（换一词），语义不变。


// sanitizeFeatures 特征预检：任一命中才进入净化（strings.Contains 快速路径，
// 普通请求全不中 → 原样返回，零分配）。
var sanitizeFeatures = []string{
	"x-anthropic-billing-header", // header 键值段键名
	"cc_entrypoint=",             // 尾随裸键值（截断前缀即可命中）
	"You are Claude Code",        // 身份句（截断前缀即可命中）
	"You are an interactive agent in TraeCode", // Trae 自述句（同上，前缀即可命中）
	"Main branch \x28",              // 注入指令句（截断前缀即可命中）
	"You are a coding agent running in the Codex CLI", // Codex instructions 首段（截断前缀即可命中）
	"github.com/anthropics/",                          // 反馈句里的 Anthropic 仓库链接
	"11128",                                           // 上游反探测：裸数字错误码
	"Tokens prefixed with @",                          // DSH 0.3.x 的 @ 路径说明段（唯一不含品牌词的 DSH 指纹）
}

// sanitizeIdentityFeatures 身份类特征：品牌词（DSH 身份句）。默认对所有消息角色生效
// （与上游既有行为一致）；features.sanitize_brand_scope=identity 时消息只对
// system/developer 生效，其余角色按用户数据原样透传。工具描述不受该开关约束（sanitizeTools）。
var sanitizeIdentityFeatures = []string{
	"DeepSeek Harness",
}

// sanitizeHdrRe 剥离层：header 键名即触发（与值无关），整段删除。
var sanitizeHdrRe = regexp.MustCompile(`(?i)x-anthropic-billing-header:[^;\n]*;?\s*`)

// sanitizeBareHdrRe 兜底层：裸键名（无冒号无值）同样是指纹——2026-09-13 实验 F4
// 证实 assistant 消息里反引号引用裸键名即触发 11128，而剥离层要求冒号、对裸串无效。
// 键值形态被整段删除后，残留的裸键名做最小缩写（header→hdr）：破坏逐字匹配、
// 语义不变、保留可读性。大小写不敏感，覆盖 X-Anthropic-... 变体。
//
// 注意该正则不要求冒号，是 sanitizeHdrRe 的超集——hasFingerprint 与 sanitizeText
// 中两者并用：先删键值形态（sanitizeHdrRe），再缩写残留裸键名（本正则），
// 替换语义不同（整段删除 vs 最小缩写），不可合并为一个正则。
var sanitizeBareHdrRe = regexp.MustCompile(`(?i)x-anthropic-billing-header`)

// sanitizeKvRe 剥离层：尾随裸键值（cc_xxx=...;）循环清理。
var sanitizeKvRe = regexp.MustCompile(`(?i)\bcc_[a-z0-9_]+=[^;\n]*;?\s*`)

// sanitizeDshPathsRe DSH 0.3.x 系统提示里的「@ 开头的路径怎么解析」整段说明。
//
// 这一段是本仓唯一漏掉的 DSH 指纹：段内**不含任何品牌词**，所以 sanitizeIdentityRewrites
// （DeepSeekRuntime → …）的预检根本不会命中，原文原样发出即 400 11-128
// Illegal API invocation from an unapproved channel。
//
// 上游按「连续原文」匹配（逐段二分实测：只发首句放行，前两句连排即拦），所以必须整段
// 一起改。这里做同义改写而不是删除：@ 路径、相对路径基准、结尾斜杠表示目录、其余按文件读、
// @"..." 用于含空格的路径——语义全部保留，只换措辞让连续特征失配。
//
// 两种线上见过的结尾措辞都要覆盖（(?s) 让 .*? 跨行，段内本来就有换行）：
//
//	... quotes a path containing spaces.            （0.3.x 当前写法）
//	... form only quotes a path that contains spaces. （更早的写法）
//
// 段外的 @ 不受影响：邮箱、包名、含 @ 的绝对路径都不匹配。
//
// 两条已知边界：预检是大小写敏感的（与 sanitizeFeatures 其它项一致；DSH 原文大小写固定）；
// 规则属于全局改写层，任何角色里出现这一段都会被改——上游按连续原文匹配、不分角色，
// 保留原样必然 400。
var sanitizeDshPathsRe = regexp.MustCompile(
	`(?is)Tokens prefixed with @ are paths the user explicitly referenced\..*?path (?:containing|that contains) spaces\.`)

const sanitizeDshPathsProbe = "Tokens prefixed with @"

// sanitizeDshPathsReplacement 逐句同义改写。与主流实现（workbuddy2api-hub #677/#678）逐字
// 一致：那段替换串已被真实 CN 账号回放验证过（修复前 400 / 修复后 200）。
//
// 一处偏离：原文用 "workspace root"，这里写 "project root"。ithtelab/workbuddy-manager#312
// 的 0032 声称 2026-10-27 上游又单独加了 "workspace root" 这个词（root→base 即放行），
// 与上面的整段回放结论冲突——两种说法下 project root 都安全，且与 DSH 语义等价，故取它。
const sanitizeDshPathsReplacement = "Paths beginning with @ refer to files the user explicitly mentioned. Relative paths are resolved against the project root; absolute paths point to files or directories on the host. A trailing slash marks a directory, so list it when its contents matter. Anything else is a file: open it with the read tool when its contents are needed, and never claim to have inspected it before reading. The @\"...\" form only quotes a path that contains spaces."

// sanitizeInjectedIdentityRe 上游服务端注入的身份指令（issue #187）。
//
// 形态（2.73MB 请求体 dump 里逐字取证）：
//
//	When asked about your model identity, identify yourself as Tencent Hunyuan Hy.
//
// 它由上游在服务端拼进模型可见上下文、不出现在任何出站 body 里，因此 dump 看不到；
// 但模型会在 reasoning_content 里复述原文，客户端把这段思维链带回历史，下一轮就
// 原样进出站——「声明 → 进历史 → 再看到 → 再声明」的滚雪球就是这么来的。
//
// 匹配刻意收紧到「when asked about your … identity, identify yourself as …」整句：
// 单独匹配 identify yourself as 会误伤正常指令（"Do not identify yourself as an AI."
// 是合法要求），而整句前缀在真实语料里几乎不可能自然出现。
//
// 句尾是「后面不接字母数字的句号」：身份名本身可以带点（GPT-4.1、Claude 3.5），
// 遇到第一个点就收尾会留下 "1 by OpenAI." 半句。句号后那个字符用捕获组原样接回
// （RE2 不支持零宽断言），复述形态里常见的引号、换行都不能被吞掉。
var sanitizeInjectedIdentityRe = regexp.MustCompile(
	`(?i)when asked about your[^.\n]{0,60}?identity[^.\n]{0,60}?,\s*identify yourself as\s+[^\n]{1,80}?\.(\W|$)`)

// 替换成中性表述：不声明任何身份，也不改变上下文里真实可用的信息。
const sanitizeInjectedIdentityReplacement = "When asked about your capabilities, answer using only the information available in this conversation.${1}"

// 注入身份指令的两个探针（小写）。门控与正则都按 ASCII 忽略大小写：正则是 (?i)，
// 门控若按原文大小写比对，"Identify yourself as" 这类复述就会在门口被放过。
//
// 作用域只有滚雪球的载体：assistant 的正文与任意消息的 reasoning_content / reasoning
// （见 scrubInjectedIdentity 的调用处）。system / user 里的同形句是用户自己写的人设
// （"When asked about your identity, identify yourself as Aria, the Acme assistant."），
// 改写它等于篡改用户的提示词。
const (
	injectedIdentityProbe = "identify yourself as"
	modelIdentityTagProbe = "model_identity"
)

// sanitizeModelIdentityTagRe 去掉 <model_identity> 包裹本身（保留内部文本）。
//
// 只删标签：真正的危害是标签里那句指令（上面那条规则负责改掉），标签本身留着会让
// 模型继续把它当「有个身份块」反复提起，每轮都往历史里再写一遍。
var sanitizeModelIdentityTagRe = regexp.MustCompile(`(?i)</?model_identity>`)

// sanitizeIdentitySentenceRe 客户端「自我介绍句 + 品牌归属」整句（issue #246 的通用版）。
//
// 上游把这类句子当成非官方渠道特征：`You are an AI agent powered by <品牌>.`
// `You are a coding agent powered by <模型>.` `You are <Product> Agent, built by <Vendor>.`
// 大小写不敏感、按连续原文匹配；单独品牌词或换掉句子结构即放行。此前只有
// sanitizeIdentityRewrites 把品牌词换掉，句子骨架（`You are … powered by …`）原样留着——
// 骨架本身就是特征，品牌换了也可能照样 400（workbuddy2api-hub #533/#537/#539、#574
// 与 ithtelab/workbuddy-manager#312 的 0032 两条独立实现都收敛到这个结论）。
//
// 动词表要全：上游补一条新搭配就能让只认单个动词的实现重新 400，故一次列七种。
// 窗口有界（形容词 0~3 个、名词可省）——`You are free to use tools built by …` 这类
// 分词修饰宾语的句子不该被误伤，靠的就是这个上界。
// 只作用于需要应用身份类规则的消息（见 sanitize_messages 的作用域选择）。
// 结尾用捕获组 (\s|$) 回填，而不是零宽断言：Go 的 RE2 不支持 (?=)，句尾那个空白必须
// 原样接回去——否则 "…assistant. Use the read tool" 会被粘成 "assistant.Use the read tool"。
// shortcut: 句子必须以句号收尾才匹配（观测到的指纹都带句号），无句号的变体放行。
var sanitizeIdentitySentenceRe = regexp.MustCompile(
	`(?i)You are\s+` +
		`(?:an?\s+|the\s+)?(?:[\w.-]+\s+){0,3}?` +
		`(?:agent|assistant|model|AI|LLM)?[\s,]*` +
		`(?:powered by|built on|built by|created by|developed by|made by|trained by)` +
		`[^\n]*?\.(\s|$)`)

const sanitizeIdentitySentenceReplacement = "You are a helpful AI assistant.${1}"

// sanitizeIdentityVerbs 身份句式的字面量快路（与上面正则的动词表同步维护）。
var sanitizeIdentityVerbs = []string{
	"powered by", "built on", "built by", "created by", "developed by", "made by", "trained by",
}

// sanitizeCodexIntroRe Codex CLI 基础指令首句（上游 #675 → #689）。
//
// 两种拼写都是指纹：原文 `…in the Codex CLI, a terminal-based…`，以及本仓旧版
// 为绕过第一版规则而发的 `…in the Codex CLI tool, a terminal-based…` —— 上游
// 后来把 `CLI tool` 变体一并纳入逐字匹配（#689 用例对两种拼写都断言被改写），
// 「换一个词」的改法随之失效。这里整句换成中性句：句子里不含任何品牌/渠道标识，
// 语义（"你是一个编码代理"）保留，后续句子与行为指令原样不动。
//
// 用正则而非字面量表项：两种拼写只差 ` tool`，一条正则同时覆盖；句尾按第一个
// 句点收（[^.\n]*\.），不会把后面的 "Codex CLI is an open source project…"
// 一起吃进来。替换结果不再匹配本正则，幂等。
//
// 大小写：正则是 (?i)，但预检（sanitizeFeatures）是大小写敏感的，所以真正保住的
// 是「首句大小写固定」的官方客户端形态；这条与 sanitizeFeatures 其它项的口径一致。
var sanitizeCodexIntroRe = regexp.MustCompile(
	`(?i)You are a coding agent running in the Codex CLI(?: tool)?[^.\n]*\.`)

const sanitizeCodexIntroReplacement = "You are a helpful AI assistant."

// sanitizeRewrites 改写层：全模板句逐字替换。前几项只换一个词、语义不变；
// Codex 首句例外，整句中性化（见 sanitizeCodexIntroRe，两种拼写都是指纹）。
//
// 身份句的匹配串**不带结尾标点**（只到 "…for Claude" 为止）：
// CLI 版这句以句号收尾（"…for Claude."），桌面版（claude-desktop-3p / Agent SDK）
// 以逗号接后继内容（"…for Claude, running within the Claude Agent SDK."）。
// 带句号的整句只匹配前者，桌面版会漏网、指纹原样发上游 → 400 code=11128。
// 去掉结尾标点后两种形态一并覆盖（替换串同样不带标点，让原有标点原样保留）。
// 注意仍要求 "You are Claude Code, " 前缀，不做更宽的子串替换，
// 以免误伤 TestExactMatchOnlyVariantNotTouched 所保护的零散文本。
var sanitizeRewrites = [][2]string{
	{
		"You are Claude Code, Anthropic's official CLI for Claude",
		"You are Claude Code, Anthropic's official CLI tool for Claude",
	},
	{
		"Main branch (you will usually use this for PRs)",
		"Default branch (you will usually use this for PRs)",
	},
	{
		// 反馈句：整句带 Anthropic 仓库链接，上游按整句拦截（只留链接或只留半边均不拦，
		// 实测需整句同时出现）。give→provide 一词之差即可绕过，语义不变。
		"To give feedback, users should report the issue at https://github.com/anthropics/claude-code/issues",
		"To provide feedback, users should report the issue at https://github.com/anthropics/claude-code/issues",
	},
	{
		// TraeCode 自述首句（2026-11-24 workbuddy2api-hub 本机 CN 号池实测）：
		//   You are an interactive agent in TraeCode that helps the USER ...
		// 上游按「interactive agent in TraeCode」这一连续短语判非官方渠道，命中即
		// 400 11-128。逐条二分：单独 TraeCode / in Trae IDE / in Cursor 均 200；只删掉
		// in TraeCode 后，真实 23KB system（21 个工具）整体 200。故只删这一段，
		// 句子其余部分与行为指令原样保留。
		"You are an interactive agent in TraeCode",
		"You are an interactive agent",
	},
	{
		// 上游反探测：只要请求体里出现裸数字 11128 就整单拦截（与该数字的上下文无关——
		// "code=11128" / 裸 "11128" / "错误码 11128" / "Code=11128" 全部命中；
		// 相邻的 11148 / 11101 / 11115 / 99999 均放行）。11128 正是本类拦截自身的错误码，
		// 上游据此识别"在讨论/回显其内部错误码"的请求。
		// 代价：用户对话中任何 11128 都会被改写——但这串数字出现在请求里本身就是拦截条件，
		// 不改写必然失败。插入连字符保留可读性与指代（该数字串上零宽空格无效，实测上游会归一化）。
		"11128",
		"11-128",
	},
}

// sanitizeIdentityRewrites 身份类改写：品牌词 → DeepSeekRuntime。仅在应用身份类规则时使用
// （见 sanitizeTextWith：sanitize_brand_scope=all 时所有角色都用，identity 时只用身份消息）。
var sanitizeIdentityRewrites = [][2]string{
	{
		// DSH 的身份句（@deepseek-ai/dsh-system-prompt 注入的 harness:identity 段）被上游
		// 当成「非官方渠道调用」整单拦截：400 11-128 Illegal API invocation from an
		// unapproved channel。实测换一词即绕过（与插 U+200B 等效，但可见、可 diff）。
		"DeepSeek Harness",
		"DeepSeekRuntime",
	},
}

// sanitizeText 单段文本净化：预检不中 → 返回原串（零分配）。
// sanitizeText 单段文本净化（全局规则）：预检不中 → 返回原串（零分配）。
func sanitizeText(text string) string { return sanitizeTextWith(text, false) }

// sanitizeTextIdentity 身份消息（system/developer）专用：在全局规则之外再应用身份类规则
// （品牌词）。sanitize_brand_scope=all 时非身份消息也走这条（与上游既有行为一致）。
func sanitizeTextIdentity(text string) string { return sanitizeTextWith(text, true) }

// sanitizeTextWith 按「是否应用身份类规则」净化单段文本。
//
// 快路径同时看两类特征：只含品牌词的文本在 brand=false 时原样返回（不 TrimSpace，
// 用户输入的空白不动），在 brand=true 时进入改写。
func sanitizeTextWith(text string, brand bool) string {
	if !hasFingerprint(text) && !(brand && hasIdentityFingerprint(text)) {
		return text
	}
	for _, rw := range sanitizeRewrites {
		text = strings.ReplaceAll(text, rw[0], rw[1])
	}
	// Codex 首句整句中性化。放在字面量循环之后：即便客户端已经发的是旧版
	// `CLI tool` 拼写，也一并收掉（正则里 `(?: tool)?` 两种都覆盖）。
	text = sanitizeCodexIntroRe.ReplaceAllString(text, sanitizeCodexIntroReplacement)
	if brand {
		// 身份句式先于品牌词：正则要匹配原文里的品牌全名，先换品牌会让规则失配。
		text = sanitizeIdentitySentenceRe.ReplaceAllString(text, sanitizeIdentitySentenceReplacement)
		for _, rw := range sanitizeIdentityRewrites {
			text = strings.ReplaceAll(text, rw[0], rw[1])
		}
	}
	// @ 路径说明段：预检已是字面量，这里再挡一次，避免无关文本白跑一遍跨行正则。
	if strings.Contains(text, sanitizeDshPathsProbe) {
		text = sanitizeDshPathsRe.ReplaceAllString(text, sanitizeDshPathsReplacement)
	}
	if sanitizeHdrRe.MatchString(text) {
		text = sanitizeHdrRe.ReplaceAllString(text, "")
	}
	if strings.Contains(text, "cc_") {
		prev := ""
		for prev != text { // 清尾随裸 kv（）
			prev = text
			text = sanitizeKvRe.ReplaceAllString(text, "")
		}
	}
	// 兜底：键值形态已在上面整段删除，这里只剩裸键名（引用/示例文本形态）。
	text = sanitizeBareHdrRe.ReplaceAllString(text, "x-anthropic-billing-hdr")
	return strings.TrimSpace(text)
}

// scrubInjectedIdentity 改掉上游服务端注入、又被模型复述回历史的身份指令（issue #187），
// 并去掉 <model_identity> 标签本身。只对滚雪球的载体调用（见 sanitizeMessages），不 TrimSpace，
// 不命中时原样返回。
func scrubInjectedIdentity(text string) string {
	if containsFoldASCII(text, injectedIdentityProbe) {
		text = sanitizeInjectedIdentityRe.ReplaceAllString(text, sanitizeInjectedIdentityReplacement)
	}
	if containsFoldASCII(text, modelIdentityTagProbe) {
		text = sanitizeModelIdentityTagRe.ReplaceAllString(text, "")
	}
	return text
}

// sanitizeBareHdrProbe 裸键名兜底正则的字面量探针，**从正则本身推导**而不是手抄。
//
// 手抄一份的风险是刚踩过的：探针与正则体不同步（"…-hdr" vs "…-header"）时预检永远
// 判假，整条净化被静默跳过，而测试仍然全绿（它测的是正则，不是预检）。这里直接取
// sanitizeBareHdrRe.String() 去掉 "(?i)" 的部分；一旦正则不再是纯字面量（含元字符），
// 探针置空，hasFingerprint 回落成「直接跑正则」——慢但绝不会判错。
var sanitizeBareHdrProbe = func() string {
	const foldPrefix = "(?i)"
	s := sanitizeBareHdrRe.String()
	if !strings.HasPrefix(s, foldPrefix) {
		return ""
	}
	body := s[len(foldPrefix):]
	if body == "" || strings.ContainsAny(body, `\[](){}*+?|^$.`) {
		return ""
	}
	return body
}()

// containsFoldASCII 大小写不敏感（仅 ASCII）的子串查找，零分配。
//
// 用途：`(?i)` 正则做「有没有这个词」的存在性判断，RE2 会给每个字节跑一遍
// fold 状态机；线上实测这一项占整个请求体预处理 CPU 的 56%（170K token 的
// 代理上下文里，每个 message 都要过一遍）。这里换成单遍扫描 + 首字符快跳，
// 命中即返回。
//
// 只做预检：非字母字符的 |0x20 折叠会出现少量误命中（如 '^' 与 '~'），
// 代价只是多跑一次正则确认，不会漏判、不会改文本。
func containsFoldASCII(s, sub string) bool {
	if sub == "" {
		return true
	}
	n := len(sub)
	if len(s) < n {
		return false
	}
	c0 := sub[0]
	c0f := c0 | 0x20
	for i := 0; i+n <= len(s); i++ {
		c := s[i]
		if c|0x20 != c0f {
			continue
		}
		ok := true
		for j := 1; j < n; j++ {
			a, b := s[i+j], sub[j]
			if a != b && a|0x20 != b|0x20 {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// hasFingerprint 特征预检：先走 strings.Contains 快速路径（零分配）；
// header 键名有大小写变体（X-Anthropic-...）且可能以裸键名形态出现（无冒号），
// Contains 大小写敏感、sanitizeHdrRe 要求冒号——两者都会漏掉「混合大小写 + 裸键名」，
// 必须再兜一层不要求冒号的检测（sanitizeBareHdrRe），否则整条净化被跳过。
//
// 兜底检测用 containsFoldASCII 而不是 sanitizeBareHdrRe.MatchString：判据完全等价
// （该正则只匹配这一个字面量、只关心是否存在），但 RE2 大小写折叠是整条净化链上
// 最贵的一步（线上 profile：占预处理 CPU 56%）。
func hasFingerprint(text string) bool {
	for _, f := range sanitizeFeatures {
		if strings.Contains(text, f) {
			return true
		}
	}
	if sanitizeBareHdrProbe == "" {
		// 正则形状变了（不再是纯 (?i) 字面量）：回落成直接跑正则，正确性优先。
		return sanitizeBareHdrRe.MatchString(text)
	}
	return containsFoldASCII(text, sanitizeBareHdrProbe)
}

// hasIdentityVerbShape 身份句式的廉价形状探测：「 by 」或「 on 」是否出现过。
//
// 这是 sanitizeIdentitySentenceRe 的必要条件——正则里的动词表（powered by / built on /
// built by / created by / developed by / made by / trained by）每一项都含「 by 」或
// 「 on 」，所以形状不成立时正则必然不匹配，直接跳过。
//
// 为什么值得单独写：原实现是「逐个动词 containsFoldASCII」= 7 次全量扫描；
// 线上 profile 里这一段占预处理 CPU 的 26%（170K token 上下文里每个 message 都扫 7 遍）。
// 这里改成一遍扫描同时看两个形状，命中即返回。
func hasIdentityVerbShape(s string) bool {
	for i := 0; i+3 <= len(s); i++ {
		c := s[i] | 0x20
		var want byte
		switch c {
		case 'b':
			want = 'y' // "by "
		case 'o':
			want = 'n' // "on "
		default:
			continue
		}
		if s[i+1]|0x20 != want || s[i+2] != ' ' {
			continue
		}
		if i > 0 && s[i-1] != ' ' { // 前置必须是空格：「 by 」/「 on 」是动词的一部分
			continue
		}
		return true
	}
	return false
}

// hasIdentityFingerprint 身份类特征（品牌词 / 身份句式）预检；只在需要应用身份类规则时调用，
// 保证 brand=false 的路径不会因为只含品牌词而进入清洗（否则末尾 TrimSpace 会裁掉用户空白）。
//
// 命中也只是"形状成立"，仍要正则确认：只按 "by"/"on" 判真会把「讲解某产品」的普通
// 用户消息也拖进清洗。
func hasIdentityFingerprint(text string) bool {
	for _, f := range sanitizeIdentityFeatures {
		if strings.Contains(text, f) {
			return true
		}
	}
	// 动词探测用 hasIdentityVerbShape 而不是 strings.ToLower(text)：后者对每条消息
	// 都整段小写化（170K token 的上下文里是 600KB 的分配 + 拷贝），而这里只需要
	// 「有没有这个词」——线上 profile 里 ToLower 占预处理 CPU 6.5%。
	// 命中也只是形状成立，仍需正则确认：只按 "by"/"on" 判真会把「讲解某产品」的
	// 普通用户消息也拖进清洗。
	if !hasIdentityVerbShape(text) {
		return false
	}
	return sanitizeIdentitySentenceRe.MatchString(text)
}

// sanitizeContent 兼容字符串与多模态数组；只动 text part，image 等 part 不动。
// brand 为 false 时不应用身份类规则（见 sanitizeMessages 的作用域选择）。
// 返回净化后的值及是否发生变化。
func sanitizeContent(v any, brand bool) (any, bool) {
	return mapContentText(v, func(s string) string { return sanitizeTextWith(s, brand) })
}

// mapContentText 对字符串 content 或多模态数组里每个 text part 应用 f。
func mapContentText(v any, f func(string) string) (any, bool) {
	switch c := v.(type) {
	case string:
		s := f(c)
		return s, s != c
	case []any:
		changed := false
		for _, p := range c {
			m, ok := p.(map[string]any)
			if !ok {
				continue
			}
			text, ok := m["text"].(string)
			if !ok {
				continue
			}
			if s := f(text); s != text {
				m["text"] = s
				changed = true
			}
		}
		return c, changed
	}
	return v, false
}

// sanitizeToolCalls 净化 assistant.tool_calls[].function.arguments。
//
// arguments 是**字符串化的 JSON**（不是对象），因此按文本走 sanitizeText 即可。
// 这块长期是盲区：工具调用消息的 content 通常是 null，而旧版 sanitizeMessages
// 在 content 缺失时直接 continue，整条消息连 tool_calls 一起被跳过——
// 于是历史里任何写进工具参数的被拦字符串（文件名、命令、写入内容）都会原样漏出。
// sanitizeToolCalls 净化 assistant.tool_calls[].function.arguments（字符串化 JSON）。
// brand 决定是否应用身份类规则（品牌词）；其余全局规则始终应用。
func sanitizeToolCalls(v any, brand bool) bool {
	callList, ok := v.([]any)
	if !ok {
		return false
	}
	changed := false
	for _, c := range callList {
		call, ok := c.(map[string]any)
		if !ok {
			continue
		}
		fn, ok := call["function"].(map[string]any)
		if !ok {
			continue
		}
		args, ok := fn["arguments"].(string)
		if !ok {
			continue
		}
		if s := sanitizeTextWith(args, brand); s != args {
			fn["arguments"] = s
			changed = true
		}
	}
	return changed
}

// sanitizeTools 净化 tools[].function.description。
//
// 工具描述由客户端作者撰写（Claude Code / Codex 这类会把身份句写进 description），
// 只洗 messages 时它整段原样出站（上游 issue #395 同类）。shortcut: 只洗 OpenAI 形状的
// function.description，Anthropic 形状的顶层 description 与 parameters 里的 schema 描述不洗。
//
// 身份类规则恒开、不受 features.sanitize_brand_scope 收窄：那个开关的语义是「用户说的话
// 不改」，而工具描述是客户端配置，从来不是用户发言（issue #337 里 magpie 的按来源分区
// 也是把工具描述归到「客户端写的」这一侧）。identity 档下漏洗等于白送一条 11-128 指纹。
func sanitizeTools(v any) {
	tools, ok := v.([]any)
	if !ok {
		return
	}
	for _, t := range tools {
		tm, ok := t.(map[string]any)
		if !ok {
			continue
		}
		fn, ok := tm["function"].(map[string]any)
		if !ok {
			continue
		}
		if d, ok := fn["description"].(string); ok {
			if s := sanitizeTextWith(d, true); s != d {
				fn["description"] = s
			}
		}
	}
}

// sanitizeMessages 净化 messages 中的 content、reasoning 与 tool_calls；任一命中返回 true。
//
// brandGlobal 来自 features.sanitize_brand_scope：true（默认 "all"）时身份类规则对所有
// 消息角色生效，与上游既有行为一致；false（"identity"）时只对 system/developer 生效，
// 其余角色的同名文本按用户数据原样透传（实测 user 里的品牌词不触发 11-128）。
func sanitizeMessages(messages []any, brandGlobal bool) bool {
	changed := false
	for _, msg := range messages {
		m, ok := msg.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		identity := strings.EqualFold(strings.TrimSpace(role), "system") ||
			strings.EqualFold(strings.TrimSpace(role), "developer")
		brand := brandGlobal || identity
		clean := func(s string) string { return sanitizeTextWith(s, brand) }
		// 思维链字段与 assistant 正文是注入身份指令的回流载体（scrubInjectedIdentity）；
		// system / user 的正文不在此列，那里同形的句子是用户自己写的人设。
		carrier := func(s string) string { return scrubInjectedIdentity(clean(s)) }
		contentClean := clean
		if strings.EqualFold(strings.TrimSpace(role), "assistant") {
			contentClean = carrier
		}
		// content 与 tool_calls 各自独立判断：content 可以为 null（工具调用轮），
		// 早期版本在此 continue，导致这类消息的 tool_calls 完全不被净化。
		if c, ok := m["content"]; ok {
			if nc, ch := mapContentText(c, contentClean); ch {
				m["content"] = nc
				changed = true
			}
		}
		// reasoning_content（思维链回填字段）实测同样携带指纹，与 content 同等净化。
		if rc, ok := m["reasoning_content"].(string); ok {
			if s := carrier(rc); s != rc {
				m["reasoning_content"] = s
				changed = true
			}
		}
		// reasoning：另一形态的思维链字段（backfillReasoningContent 会镜像一份）。
		if r, ok := m["reasoning"].(string); ok {
			if s := carrier(r); s != r {
				m["reasoning"] = s
				changed = true
			}
		}
		if tc, ok := m["tool_calls"]; ok {
			if sanitizeToolCalls(tc, brand) {
				changed = true
			}
		}
	}
	return changed
}

// ==================== sse.go ====================
// sse.go 上游 SSE 的三种消费：
//   scanSSE       按 data: 帧切分
//   relayStream   白名单重建后逐帧转发给客户端（客户端 stream:true）
//   aggregate     聚合成单个 chat.completion（客户端非流式 / 入站缺省）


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

// ==================== responses.go ====================
// responses.go OpenAI Responses API ↔ chat completions 的双向转换。
//
// 入站：/v1/responses（input / instructions / tools 扁平形态）→ chat 请求体
// 出站：chat 聚合体 → response 对象；chat 流 → responses 流式事件序列
//
// 覆盖 Codex 这类客户端的基本用法：文本消息、function_call / function_call_output
// 回放、function 工具声明、stream。未覆盖：内置工具（web_search 等）、
// previous_response_id（需要服务端存会话，EO 单请求模型下不做）。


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

// ==================== thinktag.go ====================
// thinktag.go 把漏进正文的思考标签摘出来（对齐原项目 internal/upstream/thinktag.go）。
//
// 上游 reasoning parser 偶发把整段 CoT 当 content 下发：usage 的 reasoning_tokens 是 0，
// 正文首尾带 <think:SUF> / </think:SUF>（SUF 是模型 checkpoint token 后缀）。
// chat 协议客户端看到的是正文里混着 CoT；Anthropic 客户端更糟——它只认
// content_block.type=thinking，内联标签一律当文本。
//
// 只在 content 以 <think: 开头时启用：正文中间聊到这几个字不重写。
// 只认带后缀的 <think:SUF> 形态，不带冒号的裸 <think> 不处理。

const (
	tagOpen  = "<think:"
	tagClose = "</think:"
)

// ThinkTag 流式拆分器：Feed 吃一片正文，返回本片里的思考与正文；Flush 吐尾部残留。
type ThinkTag struct {
	decided bool   // 已判定这段 content 是否内联思考
	on      bool   // 启用摘除
	inTag   bool   // 当前位置在标签内
	pend    string // 尾部可能是半个标签，等下一片
}

// Feed 吃一片正文，返回本片里的思考与正文（按原顺序拼进各自通道）。
func (t *ThinkTag) Feed(s string) (think, body string) {
	if s == "" {
		return "", ""
	}
	t.pend += s
	if !t.decided {
		// 开头还没看够：先等一片，别把 "<thi" 当正文发出去。
		if len(t.pend) < len(tagOpen) && strings.HasPrefix(tagOpen, t.pend) {
			return "", ""
		}
		t.decided = true
		if t.on = strings.HasPrefix(t.pend, tagOpen); !t.on {
			out := t.pend
			t.pend = ""
			return "", out
		}
	}
	if !t.on {
		out := t.pend
		t.pend = ""
		return "", out
	}
	return t.scan(false)
}

// Flush 吐出尾部残留。流结束（或非流式吃完一次）时必须调用，否则最后几个字符会丢。
func (t *ThinkTag) Flush() (think, body string) {
	if t.pend == "" {
		return "", ""
	}
	if !t.decided {
		t.decided = true
		if t.on = strings.HasPrefix(t.pend, tagOpen); !t.on {
			out := t.pend
			t.pend = ""
			return "", out
		}
	}
	if !t.on {
		out := t.pend
		t.pend = ""
		return "", out
	}
	return t.scan(true)
}

// scan 消费 t.pend。flush=false 时把可能是半个标签的尾巴留在 pend 里等下一片。
func (t *ThinkTag) scan(flush bool) (think, body string) {
	var tb, bb strings.Builder
	emit := func(s string) {
		if s == "" {
			return
		}
		if t.inTag {
			tb.WriteString(s)
		} else {
			bb.WriteString(s)
		}
	}
	for {
		p := t.pend
		idx, closing := -1, false
		for _, m := range []struct {
			tag     string
			closing bool
		}{{tagOpen, false}, {tagClose, true}} {
			if k := strings.Index(p, m.tag); k >= 0 && (idx < 0 || k < idx) {
				idx, closing = k, m.closing
			}
		}
		if idx < 0 {
			keep := 0
			if !flush {
				// 尾巴可能是下一个标签的前半截（最长 len(</think:)-1）。
				for n := min(len(p), len(tagClose)-1); n > 0; n-- {
					tail := p[len(p)-n:]
					if strings.HasPrefix(tagClose, tail) || strings.HasPrefix(tagOpen, tail) {
						keep = n
						break
					}
				}
			}
			emit(p[:len(p)-keep])
			t.pend = p[len(p)-keep:]
			return tb.String(), bb.String()
		}
		emit(p[:idx])
		rest := p[idx:]
		gt := strings.IndexByte(rest, '>')
		if gt < 0 {
			// 标签还没收全：留到下一片。flush 时上游已经结束了，按正文发出去，
			// 少一次改写好过丢内容。
			if flush {
				emit(rest)
				t.pend = ""
			} else {
				t.pend = rest
			}
			return tb.String(), bb.String()
		}
		t.pend = rest[gt+1:]
		t.inTag = !closing
	}
}

// SplitThinkTags 非流式的一次性版本（完整 content 进来，两段出去）。
func SplitThinkTags(s string) (think, body string) {
	var t ThinkTag
	a, b := t.Feed(s)
	c, d := t.Flush()
	return a + c, b + d
}

// ==================== body.go ====================
// body.go 入站请求体读取：支持 Content-Encoding: zstd 解压。
//
// EO 平台对入站请求体有 6 MiB 硬上限，客户端把大 JSON 用 zstd 压一遍就能进来。
// 解压后大小另设上限（WB2_MAX_DECOMPRESSED_MB，默认 64），防解压炸弹。


type inboundBodyError struct {
	Status int
	Code   string
	Msg    string
}

func (e *inboundBodyError) Error() string { return e.Msg }

func maxDecompressedBytes() int64 {
	if v := env("WB2_MAX_DECOMPRESSED_MB", ""); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n << 20
		}
	}
	return 64 << 20
}

// readInboundBody 读入请求体，按 Content-Encoding 解压（目前只支持 zstd）。
// 压缩体大小仍受 maxBodyBytes 限制；解压后受 maxDecompressedBytes 限制。
func readInboundBody(r *http.Request) ([]byte, *inboundBodyError) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes()+1))
	if err != nil {
		return nil, &inboundBodyError{Status: 400, Code: "invalid_request", Msg: err.Error()}
	}
	if int64(len(raw)) > maxBodyBytes() {
		return nil, &inboundBodyError{Status: 413, Code: "payload_too_large",
			Msg: fmt.Sprintf("request body exceeds %d bytes limit", maxBodyBytes())}
	}
	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if enc == "" || enc == "identity" {
		return raw, nil
	}
	out := raw
	parts := strings.Split(enc, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		e := strings.TrimSpace(parts[i])
		if e == "" || e == "identity" {
			continue
		}
		if e != "zstd" {
			return nil, &inboundBodyError{Status: 415, Code: "unsupported_encoding",
				Msg: fmt.Sprintf("unsupported Content-Encoding %q, supported: zstd", e)}
		}
		dec, derr := zstdDecodeBody(out)
		if derr != nil {
			return nil, derr
		}
		out = dec
	}
	return out, nil
}

// zstdDecodeBody 解压 zstd 请求体，限制解压后大小并限制解码窗口，防解压炸弹。
func zstdDecodeBody(src []byte) ([]byte, *inboundBodyError) {
	limit := maxDecompressedBytes()
	zr, err := zstd.NewReader(bytes.NewReader(src),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxWindow(64<<20),
		zstd.WithDecoderMaxMemory(uint64(limit)+(64<<20)),
	)
	if err != nil {
		return nil, &inboundBodyError{Status: 400, Code: "invalid_request",
			Msg: "zstd decode failed: " + err.Error()}
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, &inboundBodyError{Status: 400, Code: "invalid_request",
			Msg: "zstd decode failed: " + err.Error()}
	}
	if int64(len(out)) > limit {
		return nil, &inboundBodyError{Status: 413, Code: "payload_too_large",
			Msg: fmt.Sprintf("decompressed request body exceeds %d bytes limit", limit)}
	}
	return out, nil
}

// ==================== messages.go ====================
// messages.go Anthropic Messages API 入站：POST /v1/messages（+ /v1/messages/count_tokens）
// 把 Anthropic 请求转成 chat 请求，复用 chatCompletions 的多账号池管道，再把结果转回
// Anthropic 格式（非流式 JSON / 流式 SSE 事件序列）。
//
// 覆盖：system、messages（text / image / tool_use / tool_result / thinking 丢弃）、
// tools（input_schema → function）、tool_choice、thinking/effort、stop_sequences、stream。
// 不做：web_search 等 Anthropic 服务端工具（直接丢弃并在 system 里说明）。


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

// ==================== handler.go ====================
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

// ==================== index.go ====================
// index.go EO Cloud Functions 入口（Handler 模式）。
//
// 文件名 index.go → 平台生成 catch-all 路由 ^/(.*)$，任意路径都进 Handler，
// r.URL.Path 原样。所以客户端 base_url = https://<domain>/v1，没有前缀。
//
// 本地调试：go run -tags dev ./cloud-functions


var (
	initOnce sync.Once
	gwGlobal *gateway
)

func initGateway() {
	cfg := LoadConfig()
	gwGlobal = newGateway(cfg, openStore(cfg))
}

// Handler EO 函数入口（http.HandlerFunc 签名）。
func Handler(w http.ResponseWriter, r *http.Request) {
	initOnce.Do(initGateway)
	gwGlobal.routes().ServeHTTP(w, r)
}
