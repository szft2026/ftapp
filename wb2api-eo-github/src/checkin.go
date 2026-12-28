package main

// checkin.go 每日签到（对齐原项目 internal/upstream/checkin_*）。
//
// 上游：POST {base}/billing/meter/daily-checkin（cn 域 /v2 前缀；global 先无前缀 404 再回落）
// 成功回执是平铺 JSON：{"credit":100,"streak_days":44,"is_streak_day":false}
// 重复签到：HTTP 400 {"code":10001,"msg":"今天已签到，请明天再来"}
// 必须区分 checked / already / pending / failed，不能只看 HTTP 状态码。

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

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
