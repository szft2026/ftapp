package main

// store_dsn.go 直连 PostgreSQL（Aiven）存储：用 database/sql + lib/pq。
// 仅在没配 EO Data API（wb2_URL/wb2_SECRET_KEY）时使用；配了 Data API 就走 store_pg.go。
// 与 store_pg.go 提供同样的方法集合，accountPool 里的 *pgStore 被提成接口 pgBackend 兼容两者。

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "github.com/lib/pq"
)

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
