# 部署 `lighthop-relay` 独立盲转发中继

本文档说明如何通过官方 Docker 镜像（`hewenyulucky/lighthop`，支持 `linux/amd64` 与 `linux/arm64`）或直接二进制独立部署盲转发中继节点 `lighthop-relay`（入口 `cmd/lighthop-relay`，模块契约见 [internal/relay/README.md](../../internal/relay/README.md)）。

## 安全与隔离边界

`lighthop-relay` 仅在 P2P 打洞失败时盲转发端到端加密密文：

- 不连接数据库、不依赖 `internal/server`、`database/sql` 或密码哈希库，完全无状态。
- 不持有会话密钥，无法解密画面、音频、输入或剪贴板内容。
- 仅解析 [protocol/README.md](../../protocol/README.md) 定义的 32 字节固定外层头部与同端口 STUN Binding 请求。

## 端口规划

| 端口 | 协议 | 用途 |
|---|---|---|
| `listen_addr`（默认 `0.0.0.0:9443`） | TCP (`HTTPS`/`WSS`) | `GET /healthz` 与 `GET /relay/v1/ws` 流式兜底 |
| `udp_listen_addr`（默认 `0.0.0.0:9444`） | UDP | 内置 RFC 5389 STUN 探测与低延迟盲转发 |

`udp_listen_addr` 留空时默认复用 `listen_addr` 的端口号。防火墙与云安全组需同时放行对应 TCP 与 UDP 端口。

## Docker Compose 部署（推荐）

仓库 [deploy/compose.yml](../../deploy/compose.yml) 与 [deploy/relay.json.example](../../deploy/relay.json.example) 默认以非 root（`65532:65532`）、只读根文件系统、`cap_drop: [ALL]`、`LIGHTHOP_RELAY_BIND=0.0.0.0`、TLS 证书挂载、`GET /healthz` 健康检查、`unless-stopped` 自动重启及日志轮转压缩（`json-file`、`10m`、`3` 份、`compress=true`）运行中继容器。

### 1. 单独部署 Relay 或分布式中继节点

```sh
cd deploy
cp relay.json.example relay.json
# 按需编辑 relay.json（配置 public_url、TLS 证书路径及 public_mode / private_mode）
docker compose run --rm relay relay --validate-config --config /etc/lighthop/relay.json
docker compose up -d relay
docker compose ps relay
```

### 2. Server 与 Relay 同机部署

与控制服务端同机运行时，直接在同一主机执行 `docker compose up -d`（详见 [deploy-server.md](deploy-server.md)），Server 与 Relay 依然运行在两个独立容器中，各自使用独立配置与独立升级周期。

## 直接使用 `docker run`

```sh
docker run --rm -v "$PWD/relay.json:/etc/lighthop/relay.json:ro" \
  hewenyulucky/lighthop:latest relay --validate-config --config /etc/lighthop/relay.json

docker run -d --name lighthop-relay --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -p 9443:9443/tcp -p 9444:9444/udp \
  -v "$PWD/relay.json:/etc/lighthop/relay.json:ro" \
  -v "$PWD/tls:/etc/lighthop/tls:ro" \
  --tmpfs /tmp:uid=65532,gid=65532,mode=1777 \
  --log-driver json-file --log-opt max-size=10m --log-opt max-file=3 --log-opt compress=true \
  hewenyulucky/lighthop:latest relay serve --config /etc/lighthop/relay.json
```

## 直接二进制部署

从 GitHub Release 下载与镜像同版本的 `lighthop-relay-<os>-<arch>`，或从源码纯 Go 零 CGO 编译：

```sh
CGO_ENABLED=0 go build -o build/bin/lighthop-relay ./cmd/lighthop-relay
./build/bin/lighthop-relay --version
./build/bin/lighthop-relay --validate-config --config /etc/lighthop/relay.json
./build/bin/lighthop-relay serve --config /etc/lighthop/relay.json
```

## 配置文件示例与模式说明

### 公共中继（零放大 `BIND_COOKIE`）

完整示例见 [deploy/relay.json.example](../../deploy/relay.json.example)。启用直接 TLS 时将证书放入 `deploy/tls/`（UID `65532` 可读）并补充 `tls_cert_file: "/etc/lighthop/tls/fullchain.pem"` 与 `tls_key_file: "/etc/lighthop/tls/privkey.pem"`（运行中按文件 `mtime` 热重载证书），内建健康检查会自动以 HTTPS 探测 `127.0.0.1:<port>/healthz`；非回环 `https` 公网配置须满足 fail-closed 校验。公共模式拒绝小于 `128` 字节的 UDP `BindInit`（静默丢弃不回包），以 `86` 字节 HMAC `BindCookie` 验证源地址可达性后再分配双槽位（放大系数 `< 1`）。

### 私有中继（离线 `Ed25519` 验票）

```json
{
  "listen_addr": "0.0.0.0:9443",
  "udp_listen_addr": "0.0.0.0:9444",
  "tls_cert_file": "/etc/lighthop/tls/fullchain.pem",
  "tls_key_file": "/etc/lighthop/tls/privkey.pem",
  "relay_id": "relay-cn-1",
  "public_mode": false,
  "private_mode": true,
  "ticket_verify_pubkey_hex": "<来自 lighthop-server 的 64 位 Ed25519 公钥>",
  "session_max_bps": 20000000,
  "max_sessions": 1024
}
```

私有模式仅需配置签发方公钥 `ticket_verify_pubkey_hex` 与一致的 `relay_id`，离线验证 `lht1` 票据签名、有效期、受众、`session_id` 与角色，无需回连 `lighthop-server`。同一节点可同时开启 `public_mode` 与 `private_mode`。

## 限速、监控指标与接入目录

- `session_max_bps` 与 `global_max_bps` 采用非阻塞令牌桶 `AllowN`，超限直接丢弃帧而不排队引入延迟；`WSS` 兜底每连接使用有界队列（满队丢旧帧，`1500ms` 写超时）；`HALF_OPEN` 默认 `15s`、`IDLE` 默认 `60s` 自动回收会话槽位。
- `GET /healthz` 返回 JSON 统计：`active_sessions`、`forwarded_frames`、`forwarded_business_bytes`（P2P 直连正常时保持 `0`）、`dropped_*` 丢弃计数与 `stun_responses`。
- 在 `lighthop-server` 配置文件的 `relays` 数组中登记相同 `id`、`udp_addr`、`wss_url`、`mode`（`public` 或 `private`）与 `enabled: true`，客户端即可自动获取并按策略选用。

## 升级、备份与回滚

`lighthop-relay` 不持久化业务数据，仅需备份 `relay.json` 与 TLS 证书文件：

```sh
# 升级至指定版本
LIGHTHOP_TAG=v0.1.3 docker compose pull relay
LIGHTHOP_TAG=v0.1.3 docker compose up -d relay

# 回滚至上一稳定版本
LIGHTHOP_TAG=v0.1.2 docker compose up -d relay
```
