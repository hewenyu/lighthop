# 部署 `lighthop-relay` 独立盲转发中继

本文档说明如何独立部署 Go 盲转发中继节点 `lighthop-relay`（入口 `cmd/lighthop-relay`，模块契约见 [internal/relay/README.md](../../internal/relay/README.md)）。

## 安全与隔离边界

`lighthop-relay` 仅在 P2P 打洞失败时盲转发端到端加密密文：

- 不连接数据库、不依赖 `internal/server`、`database/sql` 或密码哈希库。
- 不持有会话密钥，无法解密画面、音频、输入或剪贴板内容。
- 仅解析 [protocol/README.md](../../protocol/README.md) 定义的 32 字节固定外层头部与同端口 STUN Binding 请求。

## 构建二进制

```sh
CGO_ENABLED=0 go build -o build/bin/lighthop-relay ./cmd/lighthop-relay
./build/bin/lighthop-relay --version
```

## 端口规划

| 端口 | 协议 | 用途 |
|---|---|---|
| `listen_addr`（示例 `0.0.0.0:9443`） | TCP (`HTTPS`/`WSS`) | `GET /healthz` 与 `GET /relay/v1/ws` 流式兜底 |
| `udp_listen_addr`（示例 `0.0.0.0:9444`） | UDP | 内置 RFC 5389 STUN 探测与低延迟盲转发 |

`udp_listen_addr` 留空时默认复用 `listen_addr` 的端口号。防火墙需同时放行对应 TCP 与 UDP 端口。

## 配置文件示例

### 公共中继（零放大 `BIND_COOKIE`）

```json
{
  "listen_addr": "0.0.0.0:9443",
  "udp_listen_addr": "0.0.0.0:9444",
  "public_url": "https://relay.example.com:9443",
  "tls_cert_file": "/etc/lighthop/fullchain.pem",
  "tls_key_file": "/etc/lighthop/privkey.pem",
  "relay_id": "public-1",
  "public_mode": true,
  "private_mode": false,
  "session_max_bps": 12000000,
  "global_max_bps": 200000000,
  "max_sessions": 4096,
  "max_sessions_per_owner": 64,
  "half_open_timeout_ms": 15000,
  "idle_timeout_ms": 60000
}
```

公共模式拒绝小于 `128` 字节的 UDP `BindInit`（静默丢弃不回包），以 `86` 字节 HMAC `BindCookie` 验证源地址可达性后再分配双槽位（放大系数 `< 1`）。

### 私有中继（离线 `Ed25519` 验票）

```json
{
  "listen_addr": "0.0.0.0:9443",
  "udp_listen_addr": "0.0.0.0:9444",
  "tls_cert_file": "/etc/lighthop/fullchain.pem",
  "tls_key_file": "/etc/lighthop/privkey.pem",
  "relay_id": "relay-cn-1",
  "public_mode": false,
  "private_mode": true,
  "ticket_verify_pubkey_hex": "<来自 lighthop-server 的 64 位 Ed25519 公钥>",
  "session_max_bps": 20000000,
  "max_sessions": 1024
}
```

私有模式仅需配置签发方公钥 `ticket_verify_pubkey_hex` 与一致的 `relay_id`，离线验证 `lht1` 票据签名、有效期、受众、`session_id` 与角色，无需回连 `lighthop-server`。同一节点可同时开启 `public_mode` 与 `private_mode`。

## 限速与槽位保护

- `session_max_bps` 与 `global_max_bps` 采用非阻塞令牌桶 `AllowN`，超限直接丢弃帧而不排队引入延迟。
- `WSS` 兜底每连接使用有界队列（满队丢旧帧，`1500ms` 写超时），防止慢读者反压发送端。
- `HALF_OPEN` 默认 `15s`、`IDLE` 默认 `60s` 自动回收会话槽位。

## 启动与监控指标

```sh
./build/bin/lighthop-relay --validate-config --config /etc/lighthop/relay.json
./build/bin/lighthop-relay serve --config /etc/lighthop/relay.json
```

`GET /healthz` 返回 JSON 统计：

- `active_sessions`：当前活跃双槽位会话数
- `forwarded_frames` / `forwarded_business_bytes`：已转发帧与字节总数（P2P 直连正常时应保持 `0`）
- `dropped_rate_limit_frames` / `dropped_bad_cookie_frames` / `dropped_bad_ticket_frames` / `dropped_unauth_frames`：丢弃原因计数
- `stun_responses`：已响应 STUN Binding 探测数

## 接入控制服务端目录

在 `lighthop-server` 配置文件的 `relays` 数组中登记相同 `id`、`udp_addr`、`wss_url`、`mode`（`public` 或 `private`）与 `enabled: true`，客户端即可自动获取并按策略选用。
