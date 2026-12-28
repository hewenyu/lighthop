# `internal/server` 控制服务端契约

本包实现 `lighthop-server` 控制面服务端（入口 [cmd/lighthop-server/main.go](../../cmd/lighthop-server/main.go)），覆盖双数据库持久化、本地账号密码鉴权 HTTP API 与账号管理 CLI。架构选型理由见 [双驱动存储、Argon2id 鉴权与即时吊销决策笔记](../../.agents/notes/implemented/architecture/2026-12-23-dual-driver-storage-argon2id-auth-and-instant-revocation.md)。

## 子包边界

- `internal/server/store`：SQLite（`modernc.org/sqlite`，纯 Go 零 CGO）与 PostgreSQL（`github.com/jackc/pgx/v5/stdlib`）双驱动连接池、追加式 SQL 迁移引擎（`migrations/*.sql`）与基于驱动错误码的精确错误映射（`ErrNotFound`、`ErrConflict`、`ErrForeignKey`、`ErrConstraint`、`ErrBusy`、`ErrTokenReplayed`）。
- `internal/server/auth`：Argon2id 密码哈希（默认 `m=65536, t=3, p=1`）、有界并发信号量、防枚举常量路径 Dummy 哈希、有界分片 LRU 登录限流器、透明令牌签发/轮换/重放检测与 `RevocationHub` 订阅扩展点。
- `internal/server/presence`：WebSocket 在线状态机、递增 `conn_id` CAS 清理、同账号信令路由、单被控端忙态（`ERR_HOST_BUSY`）与吊销实时踢线（`session.terminated`）。
- `internal/server/pgtest`：测试用真实 PostgreSQL 集群自举器与每用例独立随机 `SCHEMA` 隔离工具（优先读取 `LIGHTHOP_TEST_PG_DSN`，未设置时通过本机 `initdb`/`pg_ctl` 拉起临时集群，禁止静默跳过）。

## 存储与迁移契约

- **SQLite**：配置只接受本地文件路径（拒绝 `:memory:` 与原始 `file:` URI），建库前落盘收紧文件权限（POSIX `0600`、Windows 受保护单用户 DACL）；内部按转义 `file:` URI 开启 `busy_timeout(5000)`、`foreign_keys(ON)`、`journal_mode(WAL)`、`synchronous(NORMAL)` 与 `_txlock=immediate`；读写分离为单写连接池（`MaxOpenConns=1`）与只读 `readerDB`（`?mode=ro`，`MaxOpenConns=8`、`MaxIdleConns=4`），启动时硬读回校验 `foreign_keys == 1`、`busy_timeout >= 5000`、`journal_mode == wal`。
- **PostgreSQL**：连接池 `MaxOpenConns=10`、`MaxIdleConns=5`，迁移事务使用按当前 schema 隔离的 `pg_advisory_xact_lock`。
- **追加式迁移**：`schema_migrations` 记录版本号与 SHA-256 校验和，拒绝已应用迁移被原地篡改或数据库版本高于当前二进制。所有主键采用 36 字符小写 UUIDv7，时间戳统一为 UTC 毫秒 `BIGINT`，会话表仅持久化 64 字符小写 SHA-256 令牌哈希，严禁落明文密码或令牌。

## 鉴权与安全边界

- **TLS 与配置 fail-closed**：`Config.Validate()` 对非回环 `listen_addr` 且 `public_url` 为 `https://` 时，强制要求成对配置 `tls_cert_file`/`tls_key_file`、`auth.trusted_proxies` 或显式 `allow_insecure_http=true`；启用 TLS 时按文件 `mtime` 动态热重载证书。
- **注册开关与用户名规则**：`auth.allow_registration` 默认 `false`（关闭时 `/api/v1/auth/register` 直接返回 `403`）；用户名经去首尾空白、校验 `3..32` 字节 ASCII `[A-Za-z0-9._-]`（首尾为字母或数字）后转小写落库；明文密码限制 `8..128` 字节、不裁剪首尾空格、拒绝 `\x00`。
- **限流与抗过载**：默认仅信任 `RemoteAddr`（IPv6 归一至 `/64`），仅在命中显式 `auth.trusted_proxies` CIDR 时从右向左严格解析 `X-Forwarded-For`（拒绝带端口、zone 或非法跳点即中止剥离）；按单 IP（`inFlight=1`）与 `(ip, username)` 及每账号/注册/刷新维度计入尝试与 60s 内失败次数（已知会话家族的失效令牌不计入未知令牌枚举失败，仍受单 IP 刷新总频次与家族轮换上限约束），保护活跃失败窗口免被淘汰，达阈值返回 `429` + `Retry-After`；Argon2id 槽位满载等待超过 `2s` 返回 `503` + `Retry-After: 1`。
- **会话与重放检测**：Access Token（默认 `15m`）与 Refresh Token（家族固定 `30d`）均为独立 32 字节随机透明令牌；`/api/v1/auth/me` 与 `/api/v1/auth/logout` 仅接受唯一一行 `Authorization: Bearer <token>`（拒绝查询参数令牌与重复请求头）；刷新时保留最多 `16` 个已轮换祖先令牌（`maxRetainedRotatedAncestors`），命中旧 Refresh Token 时先提交事务吊销整个 `family_id` 并发布 `family.revoked`，再返回 `401`。

## CLI 与即时吊销扩展点

- **CLI 入口**：支持 `--version`、`--validate-config`、`--config <path>`、`serve`、`ticket-pubkey`（输出 Ed25519 验票公钥）与 `user <create|list|passwd|disable|enable>`；`user list` 以只读方式打开 SQLite（缺失时不创建空库）；严禁命令行密码参数（未知参数错误仅输出参数名，不回显值），非 TTY 必须显式传入 `--password-stdin`。
- **即时吊销与扩展接口**：`Server` 实例通过 `SubscribeRevocations(auth.RevocationObserver)` 暴露进程内无全局单例的吊销订阅点（用于刷新重放触发的 `family.revoked`）。`user disable` 与 `user passwd` 在事务内递增 `auth_version` 并吊销该用户全部未吊销会话，提交后访问令牌鉴权（如 `/api/v1/auth/me`）通过 `auth_sessions JOIN users` 核对未禁用与 `auth_version` 一致，刷新（`/api/v1/auth/refresh`）与登出（`/api/v1/auth/logout`）写事务在锁定 `users` 与会话家族后校验 `disabled_at_ms IS NULL` 及 `user_auth_version == users.auth_version`，均立即返 `401`（`AdminConfig` / `admin` 字段仅作旧 `server.json` 解析兼容并忽略，无 `/run/lighthop` 运行时目录）。`user enable` 仅恢复登录并递增 `auth_version`，不复活历史已吊销令牌。

## 设备注册、在线状态、信令与签票

- **迁移与持钥注册**：追加式迁移 `0002_devices.sql` 维护设备表与身份公钥唯一约束；`POST /api/v1/devices/register` 校验 `Ed25519` PoP 签名与 `±5min` 时间戳，禁止覆盖既有 `device_id` 或复用已吊销设备公钥，并强制拒绝 `ios`/`android` 声明 `can_host=true`。
- **同账号边界与 CAS 在线状态机**：`GET /api/v1/devices`、`DELETE /api/v1/devices/{id}`、`GET /api/v1/relays`、`POST /api/v1/relays/tickets` 与 `GET /api/v1/ws` 均要求有效 Bearer Token 并校验 `caller.user_id == target.user_id` 且禁止自连；`internal/server/presence` 以单调递增 `conn_id` 执行 Compare-And-Delete，维护对称对端绑定、单后台 `sweepLoop`、单被控端忙态（`ERR_HOST_BUSY`）、`canHost` 状态刷新与吊销实时踢线（`session.terminated`）。
- **无状态中继签票**：`internal/ticket` 使用 Server 配置的 `ticket_signing_seed_hex`（当存在启用的 `private` 中继时必填）签发 `lht1.<payload>.<sig>` `Ed25519` 短期票据，绑定 `relay_id`、`session_id`、`role`、`user_hash`、`exp_ms` 与 `max_bps`。
