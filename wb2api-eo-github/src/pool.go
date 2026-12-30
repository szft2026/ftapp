package main

// pool.go 多账号池：选号、冷却、换号（对齐原项目 internal/pool 的核心语义）。
//
// 选号：候选先过滤（未禁用 / realm 匹配 / 未在本次请求试过 / 不在冷却 / 积分 > 0 /
// 该模型不在模型级冷却），再按权重取前 5 名加权随机。
// 冷却：401 refresh 失败 → dead；429/14003 → 模型级软冷却（10s→60s）；402/积分耗尽 →
// 硬冷却到次日 04:00（CST，等签到）；5xx/网络 → 短软冷却 + fail_count+1。

import (
	"database/sql"
	"fmt"
	"math"
	mrand "math/rand"
	"sort"
	"sync"
	"time"
)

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
