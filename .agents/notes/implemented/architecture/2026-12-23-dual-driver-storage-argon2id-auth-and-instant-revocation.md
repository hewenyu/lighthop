# Agent Note: Dual-driver SQLite/PostgreSQL storage, Argon2id auth, and local instant revocation over CGO SQLite and stateless JWT

Status: implemented

## Problem

Lighthop 自托管控制服务端需要同时满足个人单机零运维部署与团队生产部署：个人用户期望开箱即用的单文件嵌入式数据库且无跨平台 CGO 编译门槛，团队部署需要接入现有 PostgreSQL；同时本地账号鉴权必须抵御离线彩虹表、用户名枚举、并发 Argon2id 内存耗尽、刷新令牌盗用重放、`X-Forwarded-For` 限流绕过，以及管理员在运行期禁用账号或改密后既有令牌继续存活的窗口。

## Decision

`internal/server` 实现纯 Go 双驱动存储、有状态透明令牌鉴权与跨平台本地 Admin 吊销通道（契约见 [internal/server/README.md](../../../../internal/server/README.md)）：

- **双驱动纯 Go 持久化（`internal/server/store`）**：锁定 `modernc.org/sqlite@v1.43.0`（配 `modernc.org/libc@v1.66.10`，避开 `v1.44.0+` 间接引入的 `MPL-2.0` 依赖）与 `github.com/jackc/pgx/v5`，保持 `CGO_ENABLED=0` 三平台零 CGO 交叉编译；双库共享同一套 `$1, $2` SQL 与追加式校验和迁移（`0001_auth.sql`、`0002_devices.sql`），主键用 UUIDv7 文本、时间用 UTC 毫秒 `BIGINT`；SQLite 固定单连接池 + `_txlock=immediate` + WAL，并在启动时硬读回校验 `foreign_keys`/`busy_timeout`/`journal_mode`；驱动错误通过 `*sqlite.Error` 扩展码与 `*pgconn.PgError` SQLSTATE 精确映射。
- **Argon2id 抗过载与抗枚举鉴权（`internal/server/auth`）**：默认 `m=65536, t=3, p=1` PHC 哈希，置于有界并发信号量（`clamp(NumCPU, 2, 4)`、`2s` 等待上限、满载返 `503`）之下；未知用户与禁用账号统一走常量路径 Dummy Argon2id；前置分片有界 LRU 限流器（默认 `8192` 条目、按 `ip` 与 `(ip, username)` 双维度 60s 限 5 次），默认仅采信 `RemoteAddr`（IPv6 归一 `/64`）。
- **有状态透明令牌与即时吊销（`internal/server`）**：Access/Refresh 均为 32 字节随机透明令牌，数据库仅存 SHA-256 哈希；`/refresh` 事务内原子轮换，命中旧令牌先提交吊销整条 `family_id` 再返 `401`；`user disable`/`passwd` 事务内递增 `users.auth_version` 并批量吊销会话，HTTP 鉴权实时 `JOIN users` 核对实现事务提交即刻 `401`；通过本地 Admin 端点（POSIX 为 `0700` 目录内 `0600` Unix Socket；Windows 为受保护 DACL 凭证保护的 `127.0.0.1` Bearer 端点）触发无全局单例的 `RevocationObserver` 回调通知在线状态 Hub 踢线。
- **零跳过双库测试与边界隔离**：`internal/server/pgtest` 自动拉起临时 PostgreSQL 并按随机 `SCHEMA` 隔离，缺失时直接失败禁止 `t.Skip`；`verify-boundaries.mjs` 断言 `Relay` 绝不传递依赖 `database/sql`、SQL 驱动或 `argon2`。

## Alternatives considered

- **使用 CGO 绑定 `mattn/go-sqlite3`。** Rejected: 在三平台交叉编译与 CI 中引入 C 工具链和动态库耦合，违背 Go 控制面纯 Go 单二进制交付目标。
- **升级至 `modernc.org/sqlite@latest`（`v1.44+`）。** Rejected: 其传递依赖引入了 `MPL-2.0` 的 `hashicorp/golang-lru/v2`，违反仓库禁止 copyleft/MPL 许可证门禁。
- **签发无状态 JWT Access Token。** Rejected: JWT 在过期窗口内无法做到 `user disable`/`passwd` 后零延迟全局吊销，需要额外维护分布式黑名单。
- **在命令行接受 `--password` 参数，或仅靠进程间信号（`SIGHUP`）通知吊销。** Rejected: 命令行参数会暴露在 `ps`/审计日志中；Unix 信号在 Windows 不可移植且无法携带精确 `user_id` 载荷。
- **未安装 PostgreSQL 时用 `t.Skip` 跳过测试。** Rejected: 静默跳过会掩盖双库 SQL、事务锁与错误码分歧。

## Consequences

- `CGO_ENABLED=0` 在 Linux、macOS 与 Windows 均编译通过，真实 SQLite 与真实 PostgreSQL 集成测试与 `-race` 检查全部通过且零 `SKIP`。
- 升级 SQLite 驱动时需先核查传递依赖许可证，再更新 [dependency-licenses.json](../../../../scripts/governance/dependency-licenses.json)。
- SQLite 单写连接池适合个人与中小团队控制面；多实例高并发部署使用 PostgreSQL 驱动，跨副本限流由反向代理或共享存储承担。
