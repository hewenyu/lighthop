# `internal/relay` 独立盲转发中继节点契约

本包实现 `lighthop-relay` 独立中继服务端（入口 [cmd/lighthop-relay/main.go](../../cmd/lighthop-relay/main.go)），与 `internal/server`、`database/sql`、SQL 驱动及密码哈希栈保持完全隔离（由 `scripts/governance/verify-boundaries.mjs` 强制校验）。

## 协议与模式边界

- **盲路由与内置 STUN**：仅解析 `internal/wire` 32 字节外层头并盲转发密文载荷，零账号库、零会话解密密钥；同端口响应 RFC 5389 STUN Binding（仅回 `XOR-MAPPED-ADDRESS`，带分片有界单 IP 限频）。
- **公共模式零放大 `BIND_COOKIE`**：UDP 首次绑定 `BindInit` 整帧必须 `>= 128` 字节，否则静默丢弃；响应 `BindCookie` 为 `86` 字节（放大系数 `< 1`），无状态 HMAC 校验源地址可达后才建会话槽位。
- **私有模式离线 `Ed25519` 验票**：仅配置签发方 `ticket_verify_pubkey_hex` 与 `relay_id`，经 `internal/ticket` 离线校验票据签名、有效期、受众 `relay_id`、`session_id` 与角色，零 RPC 回调控制面。

## 槽位、限速与 WSS 兜底

- **双槽位状态机与签名钉扎**：每个 `session_id` 严格限制 `controller` / `host` 两个槽位，拒绝全零 `slot_secret`；`BindProof` 支持追加 `96B` Ed25519 槽位证明（`166B` 公共 / `72+tLen+96` 私有，签发内容 `lh-bind-proof-v1\0 || session_tag || base70`，且 `slot_secret = SHA256("lh-slot-pk-v1\0" || pk)[0:16]`）；公钥钉扎后拒绝旧 `70B` 重绑。`HALF_OPEN` 默认 `15s`、`ESTABLISHED` 空闲默认 `60s` 自动回收，私有重绑宽限 `10m`，并限制全局与单属主并发会话数。
- **非阻塞 `AllowN` 限速与 IP 限流**：单会话与全局令牌桶采用超限即丢策略（`ceil(bps/8)` 字节下限，无休眠排队）；IP 限流采用 O(1) LRU（活跃保护窗口 `10s`）。
- **TLS `WSS` 流式兜底**：`GET /relay/v1/ws` 承载 `<= 1200` 字节二进制 Wire v1 帧，限制并发 WSS 连接与 `5s` 初始 `BindProof` 超时（重复 `BindInit` 不顺延），遇畸形帧立即断开；每连接独立有界发包队列（O(1) 摘除、满队丢旧帧、按写重置丢包计数，写超时 `1500ms`）；启用 TLS 时按 `mtime` 热重载证书，配置 `Validate()` 对非回环 `https` 强制 fail-closed。`GET /healthz` 暴露转发计数指标。

## CLI

支持 `--version`、`--validate-config`、`--config <path>` 与 `serve [--config <path>]`。
