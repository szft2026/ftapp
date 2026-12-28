package main

// credit.go 积分查询（照抄原项目国际版口径）：
//   POST {base}/billing/meter/get-user-resource-summary  {}  → 当前周期聚合 remain/total
// 明细（paid/free packages 的到期批次）这里不做——只要「还剩多少积分」。
//
// 结果写回 MySQL wb2_auth.credit_remain / credit_total / credit_updated，
// 以后直接看表就知道哪个号没积分。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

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
