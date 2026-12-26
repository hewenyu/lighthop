# `internal/server` 控制服务端契约

本包实现 `lighthop-server` 控制面服务端（入口 [cmd/lighthop-server/main.go](../../cmd/lighthop-server/main.go)），覆盖双数据库持久化、本地账号密码鉴权 HTTP API、账号管理 CLI 以及跨平台本地即时吊销通道。架构选型理由见 [双驱动存储、Argon2id 鉴权与即时吊销决策笔记](../../.agents/notes/implemented/architecture/2026-12-23-dual-driver-storage-argon2id-auth-and-instant-revocation.md)。

## 子包边界

- `internal/server/store`：SQLite（`modernc.org/sqlite`，纯 Go 零 CGO）与 PostgreSQL（`github.com/jackc/pgx/v5/stdlib`）双驱动连接池、追加式 SQL 迁移引擎（`migrations/*.sql`）与基于驱动错误码的精确错误映射（`ErrNotFound`、`ErrConflict`、`ErrForeignKey`、`ErrConstraint`、`ErrBusy`、`ErrTokenReplayed`）。
- `internal/server/auth`：Argon2id 密码哈希（默认 `m=65536, t=3, p=1`）、有界并发信号量、防枚举常量路径 Dummy 哈希、有界分片 LRU 登录限流器、透明令牌签发/轮换/重放检测与 `RevocationHub` 订阅扩展点。
- `internal/server/presence`：WebSocket 在线状态机、递增 `conn_id` CAS 清理、同账号信令路由、单被控端忙态（`ERR_HOST_BUSY`）与吊销实时踢线（`session.terminated`）。
- `internal/server/pgtest`：测试用真实 PostgreSQL 集群自举器与每用例独立随机 `SCHEMA` 隔离工具（优先读取 `LIGHTHOP_TEST_PG_DSN`，未设置时通过本机 `initdb`/`pg_ctl` 拉起临时集群，禁止静默跳过）。

## 存储与迁移契约

- **SQLite**：配置只接受本地文件路径（拒绝 `:memory:` 与原始 `file:` URI）；内部按转义 `file:` URI 开启 `busy_timeout(5000)`、`foreign_keys(ON)`、`journal_mode(WAL)`、`synchronous(NORMAL)` 与 `_txlock=immediate`，固定单连接池（`MaxOpenConns=1`），启动时硬读回校验 `foreign_keys == 1`、`busy_timeout >= 5000`、`journal_mode == wal`。
- **PostgreSQL**：连接池 `MaxOpenConns=10`、`MaxIdleConns=5`，迁移事务使用按当前 schema 隔离的 `pg_advisory_xact_lock`。
- **追加式迁移**：`schema_migrations` 记录版本号与 SHA-256 校验和，拒绝已应用迁移被原地篡改或数据库版本高于当前二进制。所有主键采用 36 字符小写 UUIDv7，时间戳统一为 UTC 毫秒 `BIGINT`，会话表仅持久化 64 字符小写 SHA-256 令牌哈希，严禁落明文密码或令牌。

## 鉴权与安全边界

- **注册开关与用户名规则**：`auth.allow_registration` 默认 `false`（关闭时 `/api/v1/auth/register` 直接返回 `403`）；用户名经去首尾空白、校验 `3..32` 字节 ASCII `[A-Za-z0-9._-]`（首尾为字母或数字）后转小写落库；明文密码限制 `8..128` 字节、不裁剪首尾空格、拒绝 `\x00`。
- **限流与抗过载**：默认仅信任 `RemoteAddr`（IPv6 归一至 `/64`），绝不信任 `X-Forwarded-For` / `X-Real-IP`，仅在命中显式 `auth.trusted_proxies` CIDR 时从右向左剥离可信代理；按 `ip` 与 `(ip, username)` 计入并发在途尝试与 60s 内失败次数，达 5 次返回 `429` + `Retry-After`；Argon2id 槽位满载等待超过 `2s` 返回 `503` + `Retry-After: 1`。
- **会话与重放检测**：Access Token（默认 `15m`）与 Refresh Token（家族固定 `30d`）均为独立 32 字节随机透明令牌；`/api/v1/auth/me` 与 `/api/v1/auth/logout` 仅接受唯一一行 `Authorization: Bearer <token>`（拒绝查询参数令牌与重复请求头）；刷新时若命中已轮换的旧 Refresh Token，先提交事务吊销整个 `family_id` 并发布 `family.revoked`，再返回 `401`。

## CLI 与即时吊销扩展点

- **CLI 入口**：支持 `--version`、`--validate-config`、`--config <path>`、`serve` 与 `user <create|list|passwd|disable|enable>`；严禁命令行密码参数（未知参数错误仅输出参数名，不回显值），非 TTY 必须显式传入 `--password-stdin`。
- **即时吊销与扩展接口**：`Server` 实例通过 `SubscribeRevocations(auth.RevocationObserver)` 暴露无全局单例的吊销订阅点（承载 `user.revoked` 与 `family.revoked`）。`user disable` 与 `user passwd` 在事务内递增 `auth_version` 并吊销该用户全部未吊销会话，提交后访问令牌鉴权（如 `/api/v1/auth/me`）通过 `auth_sessions JOIN users` 核对未禁用与 `auth_version` 一致，刷新（`/api/v1/auth/refresh`）与登出（`/api/v1/auth/logout`）写事务在锁定 `users` 与会话家族后校验 `disabled_at_ms IS NULL` 及 `user_auth_version == users.auth_version`，均立即返 `401`；同时向本地 Admin 端点（POSIX 为 `0700` 属主校验目录内的 `0600` Unix Socket；Windows 为受保护 DACL 凭证文件保护的 `127.0.0.1` Bearer HTTP 端点）发送通知，由运行中 `Server` 查库核实后触发 `RevocationObserver`。`user enable` 仅恢复登录并递增 `auth_version`，不复活历史已吊销令牌。

## 设备注册、在线状态、信令与签票

- **迁移与持钥注册**：追加式迁移 `0002_devices.sql` 维护设备表与身份公钥唯一约束；`POST /api/v1/devices/register` 校验 `Ed25519` PoP 签名与 `±5min` 时间戳，禁止覆盖既有 `device_id` 公钥，并强制拒绝 `ios`/`android` 声明 `can_host=true`。
- **同账号边界与 CAS 在线状态机**：`GET /api/v1/devices`、`DELETE /api/v1/devices/{id}`、`GET /api/v1/relays`、`POST /api/v1/relays/tickets` 与 `GET /api/v1/ws` 均要求有效 Bearer Token 并校验 `caller.user_id == target.user_id` 且禁止自连；`internal/server/presence` 以单调递增 `conn_id` 执行 Compare-And-Delete，防止网络闪断重连时旧连接延迟关闭触发假离线，并维护单被控端忙态（`ERR_HOST_BUSY`）与吊销实时踢线（`session.terminated`）。
- **无状态中继签票**：`internal/ticket` 使用 Server 配置的 `ticket_signing_seed_hex`（或启动随机种子）签发 `lht1.<payload>.<sig>` `Ed25519` 短期票据，绑定 `relay_id`、`session_id`、`role`、`user_hash`、`exp_ms` 与 `max_bps`。
