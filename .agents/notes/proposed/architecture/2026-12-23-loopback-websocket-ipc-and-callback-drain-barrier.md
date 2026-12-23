# Agent Note: Loopback authenticated WebSocket IPC and generational callback drain barrier over raw TCP and in-slot locks

Status: proposed

## Problem

桌面端纯 TSX NSH 控制面需要与独立运行的 C++20 核心交换会话生命周期指令并接收实时事件推送，同时核心的纯 C ABI v1 必须向 C/C++ 与桌面窗口宿主提供零 UAF、零死锁的并发回调语义。若本机通信采用未经严格鉴权或缺少帧边界的回环通道，同机网页（CSWSH / DNS Rebinding）或同机其他用户进程可能越权操控会话；若回调与句柄销毁在持有表锁或槽位内嵌互斥锁的情况下运行，容器扩容或回调线程重入销毁会引发悬垂引用或自死锁 / AB-BA 死锁。

## Proposal

采用回环 `127.0.0.1` Header-Bearer WebSocket IPC 与堆分配 `SessionControl` 回调排空栅栏（对应 [core/README.md](../../../../core/README.md) 与 [app/README.md](../../../../app/README.md)）：

- **本机鉴权 WebSocket IPC**：C++ 核心仅绑定 `AF_INET` `127.0.0.1:0`（Windows 强制 `SO_EXCLUSIVEADDRUSE`，不开启 `SO_REUSEADDR`），通过 `libsodium` 生成 32 字节随机熵的 64 字符十六进制 Bearer Token，以原子方式写入仅当前用户可读的端点文件（POSIX `O_CREAT | O_EXCL | O_NOFOLLOW` `0600` + `rename`；Windows 受保护 DACL）。握手要求精确 `GET /ipc HTTP/1.1`、精确 `Host: 127.0.0.1:<port>` 与单行 `Authorization: Bearer <token>`（`sodium_memcmp` 常量时间比对），无条件拒绝携带 `Origin` 或 `Sec-Fetch-*` 的浏览器请求；连接复用单线程 `poll`/`WSAPoll` 循环、设 2 秒握手超时、强制客户端掩码与 `64 KiB` 消息上限。所有 64 位代际句柄与序号均以十进制字符串传输，避免 JS 53 位精度截断。
- **纯 TSX NSH 客户端**：`app/nsh.json` 仅开放 `ws://127.0.0.1/ipc` 与 `LH_ENDPOINT` 最小权限；`SessionBridge` 在建连前校验目标地址严格匹配 `ws://127.0.0.1:<port>/ipc`，拒绝向任何其他主机发送 Token。
- **零 UAF 回调排空栅栏与重入检测**：`HandleTable` 槽位仅存放堆分配 `std::shared_ptr<SessionControl>`，确保扩容不移动锁与状态。所有用户回调（事件回调及窗口 `on_open`/`on_close`）均在释放表锁与会话锁后执行，并维护 `thread_local` 引擎回调栈帧；凡在同引擎回调线程内重入 `lh_session_destroy`、`lh_session_set_event_callback`、`lh_ipc_stop` 或 `lh_engine_destroy`，立即返回 `LH_ERR_WOULD_DEADLOCK`。销毁或解绑回调先递增 `callback_epoch` 并等待旧代在途计数归零，销毁在完全排空后才推进句柄代际并释放槽位。
- **三端静态集成 `libsodium` 与 `libopus`**：通过 `core/cmake/dependencies.cmake` 固定 URL 与 SHA-256 校验并在 [dependency-licenses.json](../../../../scripts/governance/dependency-licenses.json) 登记，第三方头文件标记 `SYSTEM`，Windows MSVC 使用 `/MD`/`/MDd` 一致 CRT 编译 `libsodium` 源码。

## Alternatives considered

- **裸 TCP `net` 通道自定义长度前缀协议。** Rejected: NSH `capabilities.network.http` 可精确限制 `host: 127.0.0.1`、`schemes: ["ws"]` 与 `paths: ["/ipc"]`，而裸 TCP 权限粒度较宽且需在 TSX 侧重复实现分帧、心跳与关闭握手，无法复用 RFC 6455 标准控制帧。
- **通过 URL Query（`/ipc?token=...`）传递鉴权令牌。** Rejected: 查询串易在错误栈、调试日志或代理记录中泄露；通过 `Authorization: Bearer` 头并显式拒绝 `/ipc?...` 可降低令牌外泄面。
- **无鉴权本地回环端口或允许 `Origin` 白名单。** Rejected: 同机浏览器页面可通过 CSWSH 或 DNS Rebinding 访问无鉴权回环 WebSocket；桌面控制面运行在原生 NSH 宿主中无需浏览器来源，直接拒绝任何 `Origin` 与 `Sec-Fetch-*` 头更简单稳妥。
- **在 `HandleTable` 的 `std::vector<Slot>` 中直接内嵌互斥锁或持锁调用用户回调。** Rejected: `vector` 扩容会移动槽位地址导致等待中的条件变量与互斥锁悬垂；持锁调用用户回调会触发重入死锁或跨会话 AB-BA 死锁。

## Acceptance criteria

- C++ 静态集成 `libsodium-1.0.23` 与 `opus-1.6.1`，通过 `verify-boundaries.mjs` 许可证台账校验，并在 Release 与 ASan/UBSan 构建下通过全部 CTest。
- `session_lifecycle_test` 覆盖窗口钩子回滚、过期代际丢弃、在途回调排空后立即释放 `user_data`（ASan 零 UAF）、重入返回 `LH_ERR_WOULD_DEADLOCK` 及多线程并发双毁压测。
- `ipc_server_test` 覆盖正向 RPC/推送以及缺失/错误/重复 Token、Query Token、`Origin`/`Sec-Fetch-*`、伪造 `Host`、未掩码帧、超 `64 KiB` 帧、Slowloris 与 POSIX `0600`/符号链接防护。
- `scripts/verify-desktop-ipc-e2e.mjs` 在三端 CI 中拉起真实 `lighthop_ipc_daemon`，通过 4 组负向探测及纯 TSX NSH 实时会话全流程验证。

## Risks

- NSH `websocket.connect` 在非桌面平台（Web/移动端）不支持自定义请求头，本 IPC 桥仅用于桌面控制面，移动端后续接入原生核心需经对应平台宿主边界。
- 端点文件依赖操作系统文件权限隔离同机其他用户；同用户下的恶意本地进程仍可读取该文件，后续若需更强隔离需评估进程间匿名管道或 OS 级凭证传递。
- Windows MSVC 构建 `libsodium` 依赖上游 `src/libsodium/*.c` 与 `builds/msvc/version.h` 结构，升级 `libsodium` 版本时需复核文件清单与编译宏。
