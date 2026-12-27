# Agent Note: Loopback authenticated WebSocket IPC and generational callback drain barrier over raw TCP and in-slot locks

Status: implemented

## Problem

桌面端纯 TSX NSH 控制面需要与独立运行的 C++20 核心交换会话生命周期指令并接收实时事件推送，同时核心的纯 C ABI v1 必须向 C/C++ 与桌面窗口宿主提供零 UAF、零死锁的并发回调语义。未鉴权回环通道易受同机网页（CSWSH / DNS Rebinding）越权访问；持表锁或槽位内嵌锁执行回调则会在扩容或重入销毁时触发悬垂引用与死锁。

## Decision

`core/` 与 `app/` 采用回环 `127.0.0.1` Header-Bearer WebSocket IPC 与堆分配 `SessionControl` 回调排空栅栏（对应 [core/README.md](../../../../core/README.md) 与 [app/README.md](../../../../app/README.md)）：

- **本机鉴权 WebSocket IPC**：C++ 核心仅绑定 `AF_INET` `127.0.0.1:0`（Windows 强制 `SO_EXCLUSIVEADDRUSE`），用 `libsodium` 生成 64 字符十六进制 Bearer Token，原子写入仅当前用户可读的端点文件（POSIX `0600` + `O_NOFOLLOW`；Windows 受保护 DACL）。握手校验精确 `GET /ipc HTTP/1.1`、`Host: 127.0.0.1:<port>` 与单行常量时间校验的 `Authorization: Bearer <token>`，无条件拒绝 `Origin` 与 `Sec-Fetch-*`，强制客户端掩码、`64 KiB` 上限与 `2s` 握手超时。64 位代际句柄与序号均以十进制字符串传输。
- **纯 TSX NSH 客户端**：`app/nsh.json` 仅开放 `ws://127.0.0.1/ipc` 与 `LH_ENDPOINT`；`SessionBridge` 建连前校验目标地址严格匹配 `ws://127.0.0.1:<port>/ipc`。
- **零 UAF 回调排空栅栏与重入检测**：`HandleTable` 槽位仅存放堆分配 `std::shared_ptr<SessionControl>`，所有用户回调均在释放表锁与会话锁后执行，并维护 `thread_local` 引擎回调栈帧；同引擎回调线程内重入销毁、解绑或停止接口立即返回 `LH_ERR_WOULD_DEADLOCK`。销毁先递增 `callback_epoch` 并等待旧代在途计数归零后再推进代际并释放槽位。
- **静态集成 `libsodium` 与 `libopus`**：`core/cmake/dependencies.cmake` 固定 URL 与 SHA-256 校验并在 [dependency-licenses.json](../../../../scripts/governance/dependency-licenses.json) 登记。

## Alternatives considered

- **在收发线程同步等待网络，或每个请求独占线程。** 前者会让一次慢登录阻塞其他连接的状态查询，后者会打乱账号与设备状态更新顺序。控制操作交给单个工作线程和有界队列，收发线程按连接编号投递结果，避免套接字复用时把迟到回复交给新连接。

- **裸 TCP `net` 自定义长度前缀协议。** Rejected: NSH `capabilities.network.http` 可精确限制 `ws://127.0.0.1/ipc`，避免在 TSX 侧重复实现分帧与关闭握手。
- **通过 URL Query（`/ipc?token=...`）传鉴权令牌。** Rejected: 查询串易在日志与错误栈泄露。
- **无鉴权本地回环端口或允许 `Origin` 白名单。** Rejected: 暴露同机浏览器 CSWSH / DNS Rebinding 攻击面。
- **在 `std::vector<Slot>` 内直接内嵌互斥锁或持锁回调。** Rejected: 扩容移动锁地址导致悬垂，持锁回调易引发重入与 AB-BA 死锁。

## Consequences

- `session_lifecycle_test`、`ipc_server_test` 与 `scripts/verify-desktop-ipc-e2e.mjs` 在 ASan/UBSan、TSan 与三端 CI 上覆盖正/负向鉴权、排空后释放、重入死锁检测与双守护进程真实联调。
- 该 WebSocket IPC 桥仅用于桌面控制面；移动端宿主经 JNI / Objective-C++ 进程内启动核心并传入 `LH_ENDPOINT`。
- 升级 `libsodium` 版本时需同步核对源码文件清单与跨平台编译宏。
