# Agent Note: Pure TSX NSH control plane over the C++20 core without business Rust

Status: implemented

## Problem

Lighthop 的跨平台界面需要在 Windows、macOS、iOS 与 Android 上保持一致的控制面体验，同时采集、编解码、音频同步、输入注入、端到端加密、P2P 打洞与中继隧道需要高帧率、低延迟原生能力。若把业务逻辑分散到 Rust 与 C++ 两套原生栈，界面迭代必须同时维护 Cargo 与 CMake 工具链与双套内存/错误边界；若采用 Electron 或全栈 WebView，则运行时体积与延迟不满足远程桌面与游戏串流目标。

## Decision

`app/` 与 `core/` 采用纯 TSX NSH 控制面加 C++20 核心的边界（对应 [core/README.md](../../../../core/README.md) 与 [app/README.md](../../../../app/README.md)）：

- `app/` 是纯 TSX NSH 应用，`app/nsh.json` 只声明 `id`、`name`、`version`、`build` 与最小本机 `capabilities`，不包含 `rust`、`root` 或 `license` 字段；无头交互与 E2E 测试均由 `nsh test` 执行。
- `core/` 以 C++20 实现底层核心与原生渲染边界，内部以线程安全代际句柄表管理对象，对外仅暴露 `core/include/lighthop_core.h` 纯 C ABI v1（`LH_ABI_VERSION = 1`、`struct_size` 向前兼容、失败置空输出指针、异常不跨越 `extern "C"`）。
- `scripts/governance/verify-boundaries.mjs` 机械拦截任意 `*.rs`、`Cargo.toml`、`Cargo.lock` 以及 `nsh.json` 的 `rust`/`root`/`license` 字段。

## Alternatives considered

- **NSH `mixed` 模板（TSX + Rust 扩展 crate）。** Rejected: 在已有 C++20 核心之上引入第二套原生工具链与跨语言桥接层，增大构建与 ABI 维护成本。
- **Rust 根应用（`nsh.json` 的 `"root"`）。** Rejected: 与桌面控制面定位不符，且难以复用 C++ 核心能力。
- **Electron / WebView 全栈界面。** Rejected: 体积大、延迟高、移动端一致性弱。
- **在 C++ 核心内嵌入 TSX/JS 运行时。** Rejected: 耦合 UI 与音视频管线，破坏版本化 C ABI 边界。

## Consequences

- `nsh check`、`nsh test`、`nsh build`、`c_abi_smoke_test`、`engine_abi_test` 与 `verify-boundaries.mjs` 持续守卫该边界。
- 新增 C ABI 能力必须保持 `struct_size` 尾部追加与错误码稳定，避免破坏既有调用方。
- 桌面端经本机鉴权 WebSocket IPC 桥接 `lighthop_ipc_daemon`，移动端通过原生薄宿主嵌入 NSH 视图并进程内拉起 C++ 核心。
