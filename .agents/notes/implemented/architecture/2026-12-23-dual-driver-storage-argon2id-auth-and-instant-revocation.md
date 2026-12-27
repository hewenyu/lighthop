# Agent Note: Dual-driver SQLite/PostgreSQL storage, Argon2id auth, and local instant revocation over CGO SQLite and stateless JWT

Status: implemented

## Problem

控制服务端需兼顾单机零运维（嵌入式库、无 CGO）与团队 PostgreSQL 部署，同时抵御彩虹表、枚举、Argon2id 并发 OOM、刷新令牌重放、`X-Forwarded-For` 限流绕过及禁号/改密后旧令牌滞留窗口。

## Decision

`internal/server` 采用纯 Go 双驱动存储、有状态透明令牌与本地 Admin 即时吊销（契约见 [internal/server/README.md](../../../../internal/server/README.md)）：

- **双驱动持久化（`internal/server/store`）**：锁定 `modernc.org/sqlite@v1.43.0`（配 `modernc.org/libc@v1.66.10`，避开 `v1.44+` 的 `MPL-2.0` 依赖）与 `pgx/v5`，维持 `CGO_ENABLED=0`；共享 `$1, $2` SQL 与校验和追加迁移，主键 UUIDv7、时间 UTC 毫秒。SQLite 单连接池 + WAL + `_txlock=immediate` 并硬校验 PRAGMA。
- **Argon2id 鉴权（`internal/server/auth`）**：默认 `m=65536, t=3, p=1`，经有界信号量（`2s` 等待上限、满载返 `503`）防 OOM；未知/禁用用户走 Dummy 哈希；前置 LRU 限流器默认仅信 `RemoteAddr`（IPv6 `/64`）。
- **透明令牌与即时吊销**：Access/Refresh 为 32B 随机令牌，库内仅存 SHA-256；`/refresh` 命中旧令牌先吊销整族 `family_id` 并通过进程内 `RevocationObserver` 发布 `family.revoked`，再返 `401`；`user disable`/`passwd` 递增 `auth_version` 并批量吊销，鉴权实时 `JOIN users`（核对 `auth_version` 与 `disabled_at_ms`）即刻返 `401`（原本地 Admin 端点已移除，见 [2026-12-27-unified-session-dataflow-and-control-state-hardening.md](../simplification/2026-12-27-unified-session-dataflow-and-control-state-hardening.md)）。
- **零跳过双库测试**：`internal/server/pgtest` 自动拉起临时 PostgreSQL 并按随机 `SCHEMA` 隔离，缺失即失败；`verify-boundaries.mjs` 禁止 `Relay` 依赖 `database/sql` / SQL 驱动 / `argon2`。

## Alternatives considered

- **CGO `mattn/go-sqlite3`。** Rejected: 破坏 `CGO_ENABLED=0` 三平台单二进制交叉编译。
- **`modernc.org/sqlite@v1.44+`。** Rejected: 间接引入 `MPL-2.0` 的 `golang-lru/v2`，违反许可证门禁。
- **无状态 JWT Access Token。** Rejected: 无法在禁号/改密后零延迟全局吊销。
- **命令行 `--password` 或信号量（`SIGHUP`）吊销。** Rejected: CLI 泄密于 `ps`；信号在 Windows 不可移植且无载荷。
- **缺失 PostgreSQL 时 `t.Skip`。** Rejected: 静默掩盖双库 SQL 与锁语义分歧。

## Consequences

- `CGO_ENABLED=0` 三平台构建及真实双库 `-race` 测试全过且零跳过；升级 SQLite 须先审许可证并更新 [dependency-licenses.json](../../../../scripts/governance/dependency-licenses.json)。
- 多副本高并发部署使用 PostgreSQL 驱动。
