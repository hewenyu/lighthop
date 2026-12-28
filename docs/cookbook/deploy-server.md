# 部署 `lighthop-server` 控制服务端

本文档说明如何通过官方 Docker 镜像（`hewenyulucky/lighthop`，支持 `linux/amd64` 与 `linux/arm64`）或直接二进制自托管部署控制服务端 `lighthop-server`（入口 `cmd/lighthop-server`，模块契约见 [internal/server/README.md](../../internal/server/README.md)）。

## 职责与网络边界

`lighthop-server` 仅承载账号鉴权、设备注册、在线状态、信令交换、中继目录分发与短期票据签发，**不转发音视频、输入或剪贴板数据流**。数据库、密码哈希与会话即时吊销逻辑仅存在于本服务中，与独立中继节点 `lighthop-relay` 完全隔离；即使使用同一容器镜像，每个容器也只通过首参 `server` 或 `relay` 启动单一服务。

## Docker Compose 部署（推荐）

仓库 [deploy/compose.yml](../../deploy/compose.yml) 与 [deploy/server.json.example](../../deploy/server.json.example) 默认采用 SQLite 单机持久化，内置非 root（`65532:65532`）、只读根文件系统、`cap_drop: [ALL]`、TLS 证书挂载、`GET /healthz` 健康检查、`unless-stopped` 自动重启与日志轮转压缩（`json-file`、`10m`、`3` 份、`compress=true`）。

### 1. 单独部署 Server 或跨机分布式部署

```sh
cd deploy
cp server.json.example server.json
# 按需编辑 server.json（分布式部署时将 relays[].udp_addr 与 wss_url 指向独立中继主机域名）
docker compose run --rm server server --validate-config --config /etc/lighthop/server.json
docker compose up -d server
docker compose ps
```

### 2. Server 与 Relay 同机部署

```sh
cd deploy
cp server.json.example server.json
cp relay.json.example relay.json
docker compose up -d
```

此时两个服务在各自独立容器中分别监听 `8443/tcp`（Server）与 `9443/tcp`、`9444/udp`（Relay），互不共享进程或数据卷，可独立启停与升级。单独部署 Relay 见 [deploy-relay.md](deploy-relay.md)。

### 3. 启用 PostgreSQL（可选）

默认 SQLite 满足个人与小型团队使用；需要 PostgreSQL 时启动内置 `postgres` profile（或改填外部托管数据库 DSN）：

```sh
export POSTGRES_PASSWORD="<强密码>"
docker compose --profile postgres up -d postgres
```

将 `server.json` 中的 `database` 替换为：

```json
{
  "driver": "postgres",
  "dsn": "postgres://lighthop:<强密码>@postgres:5432/lighthop?sslmode=disable"
}
```

随后重启 Server：`docker compose up -d server`。

## 直接使用 `docker run`

```sh
docker run --rm -v "$PWD/server.json:/etc/lighthop/server.json:ro" \
  hewenyulucky/lighthop:latest server --validate-config --config /etc/lighthop/server.json

docker run -d --name lighthop-server --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -p 8443:8443/tcp \
  -v "$PWD/server.json:/etc/lighthop/server.json:ro" \
  -v "$PWD/tls:/etc/lighthop/tls:ro" \
  -v lighthop-server-data:/var/lib/lighthop \
  --tmpfs /tmp:uid=65532,gid=65532,mode=1777 \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 --log-opt compress=true \
  hewenyulucky/lighthop:latest server serve --config /etc/lighthop/server.json
```

所有原生 CLI 参数均可透传（`--version`、`--validate-config`、`user` 等）：

```sh
docker run --rm hewenyulucky/lighthop:latest server --version
printf '%s\n' "$PASSWORD" | docker compose exec -T server \
  /usr/local/bin/lighthop-entrypoint server user create --config /etc/lighthop/server.json --password-stdin alice
docker compose exec server \
  /usr/local/bin/lighthop-entrypoint server user list --config /etc/lighthop/server.json
```

## 直接二进制部署

从 GitHub Release 下载与镜像同版本的 `lighthop-server-<os>-<arch>`，或从源码纯 Go 零 CGO 编译：

```sh
CGO_ENABLED=0 go build -o build/bin/lighthop-server ./cmd/lighthop-server
./build/bin/lighthop-server --version
./build/bin/lighthop-server --validate-config --config /etc/lighthop/server.json
./build/bin/lighthop-server serve --config /etc/lighthop/server.json
```

管理账号时将用户名放在所有选项之后，非交互环境使用 `--password-stdin` 避免密码进入命令行参数：

```sh
printf '%s\n' "$PASSWORD" | ./build/bin/lighthop-server user create --config /etc/lighthop/server.json --password-stdin alice
./build/bin/lighthop-server user list --config /etc/lighthop/server.json
./build/bin/lighthop-server user disable --config /etc/lighthop/server.json alice
./build/bin/lighthop-server user enable --config /etc/lighthop/server.json alice
printf '%s\n' "$NEW_PASSWORD" | ./build/bin/lighthop-server user passwd --config /etc/lighthop/server.json --password-stdin alice
```

## 配置文件、TLS 与票据密钥

使用 `--validate-config` 校验 JSON 配置（未知字段会被严格拒绝）。基础 SQLite 配置见 [deploy/server.json.example](../../deploy/server.json.example)。

- **直接终止 TLS**：将 `fullchain.pem` 与 `privkey.pem` 放入 `deploy/tls/`（确保 UID `65532` 可读）或设置 `LIGHTHOP_TLS_DIR`，在 `server.json` 成对配置 `tls_cert_file: "/etc/lighthop/tls/fullchain.pem"` 与 `tls_key_file: "/etc/lighthop/tls/privkey.pem"`（运行中按文件 `mtime` 热重载证书），镜像内建健康检查会自动切换为 `https://127.0.0.1:<port>/healthz`。
- **反向代理终止 TLS 与 fail-closed 校验**：设置 `LIGHTHOP_SERVER_BIND=127.0.0.1`（或二进制 `listen_addr: "127.0.0.1:8443"`），`public_url` 填外部 `https://` 地址，并在 `auth.trusted_proxies` 中显式列出代理 CIDR。非回环 `listen_addr` 配合 `https://` `public_url` 时必须配置 TLS 证书、`auth.trusted_proxies` 或显式 `allow_insecure_http: true`。未命中来源拒绝采信 `X-Forwarded-For` / `X-Real-IP`。
- **私有中继票据种子**：配置了任意启用的 `private` 中继时必须填写 `ticket_signing_seed_hex`（`openssl rand -hex 32`）。执行 `lighthop-server ticket-pubkey --config /etc/lighthop/server.json` 导出对应 Ed25519 公钥并填入 `lighthop-relay` 的 `ticket_verify_pubkey_hex`。轮换种子或重启 `lighthop-server` 不会中断已建立的端到端加密会话。
- **即时吊销**：`user disable` 与 `user passwd` 在事务内递增 `auth_version` 并吊销全部活跃会话，`auth_sessions JOIN users` 对旧令牌立即返回 `401`；旧配置中的 `admin` 字段仅作兼容解析并忽略（无 `/run/lighthop` 运行时目录）。

## 升级、备份与回滚

1. **备份数据**：升级前先停服或做一致性导出。
   - SQLite（Docker 卷）：`docker compose stop server && docker run --rm -v deploy_lighthop-server-data:/data:ro -v "$PWD/backups:/backup" alpine tar czf "/backup/server-$(date +%F-%H%M%S).tar.gz" -C /data .`
   - PostgreSQL：`docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-lighthop}" "${POSTGRES_DB:-lighthop}" > "backups/lighthop-$(date +%F-%H%M%S).sql"`
2. **版本升级**：生产环境建议固定版本标签（例如 `LIGHTHOP_TAG=v0.1.3`），拉取并平滑重建：
   ```sh
   LIGHTHOP_TAG=v0.1.3 docker compose pull server
   LIGHTHOP_TAG=v0.1.3 docker compose up -d server
   docker compose ps server
   ```
3. **版本回滚**：将 `LIGHTHOP_TAG` 切回上一稳定版本（如 `v0.1.2`）并执行 `docker compose up -d server`；若跨大版本涉及数据库迁移，先从步骤 1 的备份恢复 SQLite 卷或 PostgreSQL 转储后再启动旧版镜像。
