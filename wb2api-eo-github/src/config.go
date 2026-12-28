package main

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

import (
	"os"
	"strconv"
	"strings"
)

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
