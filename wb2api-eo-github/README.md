# wb2api-eo

WorkBuddy / CodeBuddy → OpenAI / Anthropic 兼容 API 网关，跑在 **腾讯云 EdgeOne Makers（海外区）Cloud Functions (Go)** 上。

多账号池 + 自动换号 + 签到 + token 保活 + 会话粘性；授权数据存 PostgreSQL（EO 自带 PG 的 Data API，或任意可直连的 PG DSN）。

上游实现参考 [misakano7545/workbuddy2api-panel](https://github.com/misakano7545/workbuddy2api-panel)，这里是按 EdgeOne 单文件云函数约束重写的最小版本。

## 功能

- 三种协议入口：`/v1/chat/completions`、`/v1/responses`、`/v1/messages`（Anthropic，含 `/v1/messages/count_tokens`），外加 `/v1/models`
- 多账号池：加权随机 / 轮询 / 顺序；429/14003 模型级软冷却、402 积分耗尽硬冷却到次日 04:00、5xx 软冷却、401 自动 refresh 重试
- 会话粘性：内存 map，TTL 30 分钟滑动；key 优先客户端 `conversation_id` / `X-Conversation-ID`，否则 `sha256(首条 system + 首条 user)`
- 每日任务 `/qd?key=…`：签到 + 刷积分 + token 保活（需自己配外部定时器触发）
- 工具调用兼容层（schema 归一化、tool_call/tool 配对修复、11153 抢救）
- DeepSeek 思考默认（注入 `thinking.type=enabled` + 缺档补 `high`）
- 出站脱敏（剥离上游内容审核黑名单指纹，避免「非官方客户端」400 11-128）
- `<think:SUF>` 内联思考标签拆分（Anthropic 路径）
- uTLS 指纹复刻（官方 Node/OpenSSL ClientHello）
- **入站 `Content-Encoding: zstd` 请求体解压**（解压后上限默认 64 MiB，可调；防解压炸弹）
- **出站请求体 ≥ 1024 字节时 gzip 压缩**再发上游（对齐官方客户端形态）

## 目录结构

```
wb2api-eo/
├── src/                    Go 源码（package main，多文件）
├── scripts/merge_single.py 把 src/ 合并成 cloud-functions/[[default]].go
├── cloud-functions/[[default]].go   合并后的单文件（部署产物，由脚本生成）
├── public/index.html       占位页（edgeone.json 的 outputDirectory 指向它）
├── edgeone.json            部署配置（区域 / maxDuration / outputDirectory）
├── go.mod  go.sum
└── README.md
```

> EO 的 Go 云函数只支持单文件，且 CLI 会把顶层标识符加 `default_` 前缀，所以源码放 `src/`、部署前用 `merge_single.py` 合成一个文件；`cloud-functions/[[default]].go` 是生成物，**不要手改**。

## 环境变量

| 变量 | 必填 | 说明 |
|---|---|---|
| `app_key` | 是 | 入站鉴权 key（客户端 `Authorization: Bearer <app_key>`；也用于 `/qd?key=…`） |
| `wb2_URL` | 二选一 | EO PostgreSQL Data API 地址（`https://<db>.ap-singapore.pg.edgeone.site/rest/v1`） |
| `wb2_SECRET_KEY` | 二选一 | EO PostgreSQL Data API 的 secret key（与 `wb2_URL` 配套，优先使用） |
| `WB2_PG_DSN` | 二选一 | 任意可直连的 PostgreSQL DSN（`postgres://user:pass@host:port/db?sslmode=require`），没有 Data API 时用 |
| `WB2_PUBLIC_URL` | 否 | 对外访问地址（生成登录 `poll_url` 用；默认自动取 `eo-pages-host`） |
| `WB2_STRATEGY` | 否 | 选号策略：`weighted`（默认）/ `round_robin` / `sequential` |
| `WB2_MAX_ATTEMPTS` | 否 | 单次请求最多换几个账号，默认 3 |
| `WB2_DEFAULT_EFFORT` | 否 | deepseek 缺档补的思考档，默认 `high` |
| `WB2_MAX_BODY_MB` | 否 | 入站请求体（压缩体）上限 MB，默认 `6MB - 64KB`（EO 平台请求体上限 6 MiB） |
| `WB2_MAX_DECOMPRESSED_MB` | 否 | zstd 解压后上限 MB，默认 64 |
| `WB2_TLS_FINGERPRINT` | 否 | `node`（默认，uTLS 复刻）/ `go`（回退原生 TLS） |
| `WB2_UPSTREAM_BASE` | 否 | 上游 base 覆盖（仅调试） |
| `WB2_LISTEN` | 否 | 本地调试监听地址，默认 `:9000` |

## 接口

| 路径 | 鉴权 | 说明 |
|---|---|---|
| `POST /v1/chat/completions` | Bearer `app_key` | OpenAI 兼容，支持 stream / 非 stream |
| `POST /v1/responses` | Bearer `app_key` | OpenAI Responses API ↔ chat 转换 |
| `POST /v1/messages` | `x-api-key` 或 Bearer `app_key` | Anthropic Messages 协议 |
| `POST /v1/messages/count_tokens` | 同上 | 本地估算 input_tokens |
| `GET /v1/models` | Bearer `app_key` | 模型列表（带 `cn:` / `global:` 前缀） |
| `GET /login/start` | 无 | 返回 `auth_url` + `ticket` + `poll_url` |
| `GET /login/poll?ticket=…` | 无 | 换取 token 并入库（新增/更新一个账号） |
| `GET /qd?key=…`（也支持 `/qt`、`/signin`） | `?key=` 或 Bearer | 每日任务：签到 + 刷积分 + token 保活 |
| `GET /accounts` | Bearer `app_key` | 账号池状态（积分 / 冷却 / 状态 / 上次使用 / 上次签到） |
| `GET /credit` | Bearer `app_key` | 刷新所有账号积分 |
| `GET /cz` | Bearer `app_key` | 重新从 PG 加载账号 |
| `GET /healthz` | 无 | 账号总数 / 健康数 |
| `GET /ip` | 无 | 出口 IP 诊断 |

### 添加账号

1. `GET /login/start` → 得到 `auth_url` 和 `poll_url`
2. 浏览器打开 `auth_url` 登录
3. 打开 `poll_url` → 返回 `{"ok":true,"uid":...}` 即入库
4. 多账号重复 1–3（每次新增一行，不覆盖）

## 部署到 EdgeOne Makers（海外区）

前提：Go 1.24+、Node.js、`@edgeone/makers` CLI（`makers` 命令）、Makers API Token。

```bash
export PATH=<go bin>:$PATH
export GOPROXY=https://goproxy.cn,direct
export MAKERS_API_TOKEN='<你的 Makers API Token>'

go build -tags dev -o /tmp/wb2api ./src/   # 本地编译检查
go test ./src/                              # 单测
python3 scripts/merge_single.py             # 合并 src/ → cloud-functions/[[default]].go
makers deploy                               # 构建 + 上传
```

- 首次部署前先 `makers link`（或 `makers project create`）绑定项目
- `edgeone.json` 里 `outputDirectory: ./public` 必须保留，否则整个项目目录会被当静态资源公开
- `cloudFunctions.maxDuration` 设为 120（平台上限，秒）——默认 30 秒，长回复的流式响应会被平台截断
- 部署后验证：`curl https://<你的域名>/healthz`

### 本地调试

```bash
WB2_PG_DSN='postgres://…' app_key=your-key WB2_LISTEN=:9100 go run -tags dev ./src
```

## 数据库表

首次连接自动建表（`src/store_pg.go` 的 `pgSchemaStatements`）：

- `wb2_auth`：账号凭证 + 状态 + 冷却 + 积分 + 签到 + 保活
- `wb2_setting`：可放 `app_key`（环境变量 `app_key` 优先）
- `wb2_checkin_log`：签到记录

## 已知限制（相对源项目）

- 只有 `/v1/chat/completions`、`/v1/responses`、`/v1/messages` 三条对话协议；没有 embeddings / images / videos / 3D / MCP / TTS / ASR / `/v1/search`
- 没有 Web 控制台，配置全走环境变量
- 签到 / 保活只有 `/qd` 入口，需要外部定时器触发（源项目内置排程）
- 没有多轮回填 `reasoning_content`、历史裁剪（keepRounds）、零输出守卫、11140 风控连坐、6004 模型降级、6020 排队等待
- 模型列表是固定清单，不是上游实时目录
- 入站 zstd 解压是本仓库额外加的（源项目没有）；入站 gzip 不支持

## 授权说明

本项目为非官方网关，仅限本人授权账号、自用场景。使用非官方客户端可能带来账号风控风险，自行承担。

> AI生成
