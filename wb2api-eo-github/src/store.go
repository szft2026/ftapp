package main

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

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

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
