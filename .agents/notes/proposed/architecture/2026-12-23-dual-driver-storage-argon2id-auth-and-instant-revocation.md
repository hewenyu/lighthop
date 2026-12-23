# Agent Note: Dual-driver SQLite/PostgreSQL storage, Argon2id auth, and local instant revocation over CGO SQLite and stateless JWT

Status: proposed

## Problem

Lighthop 自托管控制服务端需要同时满足个人单机零运维部署与团队生产部署：个人用户期望开箱即用的单文件嵌入式数据库且无跨平台 CGO 编译门槛，团队部署需要接入现有 PostgreSQL；同时本地账号鉴权必须抵御离线彩虹表、用户名枚举、并发 Argon2id 内存耗尽、刷新令牌盗用重放、`X-Forwarded-For` 限流绕过，以及管理员在运行期禁用账号或改密后既有令牌继续存活的窗口。

## Proposal

在 `internal/server` 引入纯 Go 双驱动存储、有状态透明令牌鉴权与跨平台本地 Admin 吊销通道（契约见 [internal/server/README.md](../../../../internal/server/README.md)）：

- **双驱动纯 Go 持久化（`internal/server/store`）**：锁定 `modernc.org/sqlite@v1.43.0`（配 `modernc.org/libc@v1.66.10`，避开 `v1.44.0+` 间接引入的 `MPL-2.0` 依赖）与 `github.com/jackc/pgx/v5`，保持 `CGO_ENABLED=0` 三平台零 CGO 交叉编译；双库共享同一套 `$1, $2` SQL 与追加式校验和迁移（`0001_auth.sql`），主键用 UUIDv7 文本、时间用 UTC 毫秒 `BIGINT`；SQLite 固定单连接池 + `_txlock=immediate` + WAL，并在启动时硬读回校验 `foreign_keys`/`busy_timeout`/`journal_mode`；驱动错误通过 `*sqlite.Error` 扩展码与 `*pgconn.PgError` SQLSTATE 精确映射，禁用英文报错文本匹配。
- **Argon2id 抗过载与抗枚举鉴权（`internal/server/auth`）**：默认 `m=65536, t=3, p=1` PHC 哈希，置于有界并发信号量（`clamp(NumCPU, 2, 4)`、`2s` 等待上限、满载返 `503`）之下；未知用户与禁用账号统一走同信号量的常量路径 Dummy Argon2id；前置分片有界 LRU 限流器（默认 `8192` 条目、按 `ip` 与 `(ip, username)` 双维度 60s 限 5 次），默认仅采信 `RemoteAddr`（IPv6 归一 `/64`），拒绝伪造 `X-Forwarded-For`。
- **有状态透明令牌与即时吊销（`internal/server`）**：Access/Refresh 均为 32 字节随机透明令牌，数据库仅存 SHA-256 哈希；`/refresh` 事务内原子轮换，命中已轮换旧令牌时先提交吊销整条 `family_id` 再返 `401`；`user disable`/`passwd` 事务内递增 `users.auth_version` 并批量吊销会话，HTTP 鉴权实时 `JOIN users` 核对实现事务提交即刻 `401`；并通过本地 Admin 端点（POSIX 为 `0700` 属主校验目录内 `0600` Unix Socket；Windows 为 `PROTECTED_DACL` 属主凭证文件保护的 `127.0.0.1` Bearer 端点）通知运行中 `Server` 触发无全局单例的 `RevocationObserver` 回调（供后续在线状态 Hub 实时踢线）。
- **零跳过双库测试与边界隔离**：`internal/server/pgtest` 在未设 `LIGHTHOP_TEST_PG_DSN` 时自动查找本机 `initdb`/`pg_ctl` 拉起临时 PostgreSQL 并按随机 `SCHEMA` 隔离，缺失直接失败禁止 `t.Skip`；`verify-boundaries.mjs` 追加断言 `Relay` 绝不传递依赖 `database/sql`、SQL 驱动或 `argon2`。

## Alternatives considered

- **使用 CGO 绑定 `mattn/go-sqlite3`。** Rejected: 在 Windows/macOS/Linux 三平台交叉编译与 CI 中引入 C 工具链和动态库耦合，违背 Go 控制面纯 Go 单二进制交付目标。
- **升级至 `modernc.org/sqlite@latest`（`v1.44+`）。** Rejected: 其传递依赖 `modernc.org/libc` 新版本引入了 `MPL-2.0` 的 `hashicorp/golang-lru/v2`，违反仓库禁止 copyleft/MPL 许可证门禁。
- **签发无状态 JWT Access Token。** Rejected: JWT 在过期窗口内无法做到 `user disable`/`passwd` 后零延迟全局吊销，需要额外引入分布式黑名单，增加状态分裂复杂度；控制面本就强依赖数据库，透明令牌 + 实时 `JOIN users` 校验更简单且零窗口。
- **在命令行接受 `--password` 参数，或仅靠进程间信号（`SIGHUP`）通知吊销。** Rejected: 命令行参数会暴露在 `ps`/审计日志中；Unix 信号在 Windows 不可移植且无法携带精确 `user_id` 载荷。
- **未安装 PostgreSQL 时用 `t.Skip` 跳过测试。** Rejected: 静默跳过会掩盖双库 SQL、事务锁与错误码分歧，令 CI 退化为单库覆盖。

## Acceptance criteria

- `CGO_ENABLED=0` 在 macOS、Linux 与 Windows 目标均编译通过，且 `verify-boundaries.mjs` 全量通过（含全量 Go 传递依赖台账与 `Relay` 隔离）。
- 存储、并发注册/刷新重放、限流、Argon2id 信号量与 `user` CLI 即时吊销测试在真实 SQLite 与真实 PostgreSQL 均 100% 实跑通过且零 `SKIP`。
- 反向验证通过：向 `internal/relay` 引入 `database/sql` 或漏登 Go 依赖触发门禁退出码 `1`；非法 `--password <secret>` 参数退出码 `2` 且日志与输出零泄露明文秘密。

## Risks

- 锁定 `modernc.org/sqlite@v1.43.0` 与 `modernc.org/libc@v1.66.10` 后，未来升级 SQLite 驱动时需先核查新版本传递依赖是否已移除 `MPL-2.0` 模块，再更新 [dependency-licenses.json](../../../../scripts/governance/dependency-licenses.json)。
- SQLite 单写连接池满足个人与中小团队控制面吞吐，但高并发多实例部署需切换至 PostgreSQL 驱动。
- 内存限流器在服务端重启后重置，多副本部署若需跨实例共享计数需在后续引入共享存储或反代限流。
