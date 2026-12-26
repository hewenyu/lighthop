# `internal/relay` 独立盲转发中继节点契约

本包实现 `lighthop-relay` 独立中继服务端（入口 [cmd/lighthop-relay/main.go](../../cmd/lighthop-relay/main.go)），与 `internal/server`、`database/sql`、SQL 驱动及密码哈希栈保持完全隔离（由 `scripts/governance/verify-boundaries.mjs` 强制校验）。

## 协议与模式边界

- **盲路由与内置 STUN**：仅解析 `internal/wire` 32 字节外层头并盲转发密文载荷，零账号库、零会话解密密钥；同端口响应 RFC 5389 STUN Binding（仅回 `XOR-MAPPED-ADDRESS`，带分片有界单 IP 限频）。
- **公共模式零放大 `BIND_COOKIE`**：UDP 首次绑定 `BindInit` 整帧必须 `>= 128` 字节，否则静默丢弃；响应 `BindCookie` 为 `86` 字节（放大系数 `< 1`），无状态 HMAC 校验源地址可达后才建会话槽位。
- **私有模式离线 `Ed25519` 验票**：仅配置签发方 `ticket_verify_pubkey_hex` 与 `relay_id`，经 `internal/ticket` 离线校验票据签名、有效期、受众 `relay_id`、`session_id` 与角色，零 RPC 回调控制面。

## 槽位、限速与 WSS 兜底

- **双槽位状态机与超时回收**：每个 `session_id` 严格限制 `controller` / `host` 两个槽位并以 16 字节 `slot_secret` 常量时间核对防源地址劫持；`HALF_OPEN` 默认 `15s`、`ESTABLISHED` 空闲默认 `60s` 自动回收，并限制全局与单属主并发会话数。
- **非阻塞 `AllowN` 限速**：单会话与全局令牌桶统一采用超限即丢策略（无休眠排队）。
- **TLS `WSS` 流式兜底**：`GET /relay/v1/ws` 承载 `<= 1200` 字节二进制 Wire v1 帧；每连接独立有界发包队列（满队丢旧帧，写超时 `1500ms` 或持续阻塞立即断连慢读者，不反压发送端）。`GET /healthz` 暴露转发计数指标。

## CLI

支持 `--version`、`--validate-config`、`--config <path>` 与 `serve [--config <path>]`。
