# ftapp

`ghcr.io/szft2026/app` 镜像仓库：把上游 `ghcr.io/misakano7545/workbuddy2api-panel:latest` 复制过来，名字改成 `app`。

- 镜像地址：`ghcr.io/szft2026/app:latest`（public，amd64）
- 更新方式：`.github/workflows/copy-image.yml` 每天 UTC 03:00（北京时间 11:00）自动检查上游是否有更新，有变化就重新推送；也可以在 Actions 里点 **Run workflow** 手动触发

---

## Docker 部署

### 1. 准备

需要一台装了 Docker（带 compose 插件）的 Linux 机器：

```bash
# 安装 docker（Debian/Ubuntu 示例）
curl -fsSL https://get.docker.com | sh
systemctl enable --now docker
```

### 2. docker-compose.yml

新建目录并写入 `docker-compose.yml`：

```bash
mkdir -p ~/app && cd ~/app
cat > docker-compose.yml <<'YAML'
services:
  app:
    image: ghcr.io/szft2026/app:latest
    restart: unless-stopped
    user: "0:0"
    environment:
      - TZ=Asia/Shanghai
      - WB2A_API_KEY=换成你自己的强随机密钥
      - WB2A_AUTH_DIR=/app/data/auths
      - WB2A_STATE_FILE=/app/data/state.json
      - WB2A_LISTEN=0.0.0.0:8787
    ports:
      - "8787:8787"
    volumes:
      - data:/app/data

volumes:
  data:
YAML
```

> - `WB2A_API_KEY` 是登录/调用用的密钥，**自己生成一个强随机串**（例如 `openssl rand -base64 24`），不要用 `admin123`
> - 端口 `8787` 可改，改的话 `WB2A_LISTEN` 和 `ports` 两处要一起改
> - 数据（登录态、state）保存在 `data` 卷里，删容器不会丢

### 3. 启动

```bash
docker compose up -d
docker compose logs -f --tail=50   # 看日志
```

访问：`http://<服务器IP>:8787`

### 4. 更新镜像

```bash
docker compose pull
docker compose up -d
```

### 5. 常用命令

```bash
docker compose ps          # 状态
docker compose restart     # 重启
docker compose down        # 停止并删除容器（data 卷保留）
docker compose down -v     # 连数据卷一起删（会清空数据）
```

### 6. 不用 compose 的写法

```bash
docker run -d --name app --restart unless-stopped   --user 0:0   -e TZ=Asia/Shanghai   -e WB2A_API_KEY=换成你自己的强随机密钥   -e WB2A_AUTH_DIR=/app/data/auths   -e WB2A_STATE_FILE=/app/data/state.json   -e WB2A_LISTEN=0.0.0.0:8787   -p 8787:8787   -v app_data:/app/data   ghcr.io/szft2026/app:latest
```

### 7. 可选：反代 + HTTPS

用 Caddy（自动 HTTPS）最简单：

```
your.domain.com {
    reverse_proxy 127.0.0.1:8787
}
```

或 Nginx：

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

> 如果机器有防火墙/安全组，记得放行 8787（或反代用的 80/443）。
