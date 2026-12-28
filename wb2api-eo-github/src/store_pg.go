package main

// store_pg.go PostgreSQL 存储 —— 走 EdgeOne Makers 自带 PostgreSQL 的 Data API（PostgREST 风格，纯 HTTPS）。
//
// 环境变量（项目绑定数据库后自动注入）：
//   wb2_URL          https://<db>.ap-singapore.pg.edgeone.site/rest/v1
//   wb2_SECRET_KEY   sk_...
//
// 表：wb2_auth / wb2_setting / wb2_checkin_log（已用 makers db sql 建好并 grant 给 anon/authenticated）

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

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
