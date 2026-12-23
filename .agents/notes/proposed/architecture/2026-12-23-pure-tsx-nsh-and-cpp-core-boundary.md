# Agent Note: Pure TSX NSH control plane over the C++20 core without business Rust

Status: proposed

## Problem

Lighthop 的跨平台界面需要在 Windows、macOS、iOS 与 Android 上提供一致的控制面体验，同时底层采集、编解码、音频同步、输入注入、端到端加密、P2P 打洞与中继隧道必须保持高帧率、低延迟和原生平台能力。NSH 同时支持纯 TSX、Rust 根应用与 TSX + Rust crate 的 `mixed` 模板；若把业务逻辑分散到 Rust 与 C++ 两套原生栈，界面迭代要同时维护 Cargo 与 CMake 工具链、跨语言桥接和两套内存与错误边界。以 Electron 或 WebView 承载全部界面则引入较大的运行时体积、进程间通信延迟与平台能力差异，不符合远程桌面控制的低延迟目标。

## Proposal

采用纯 TSX NSH 控制面加 C++20 客户端核心的边界（对应 [core/README.md](../../../../core/README.md) 与 [app/README.md](../../../../app/README.md)）：

- `app/` 是纯 TSX NSH 应用，`nsh.json` 只声明 `id`（`io.github.hewenyu.lighthop`）、`name`（`Lighthop`）、`version` 与 `build`，不包含 `rust`、`root` 或 `license` 字段。界面骨架维护 Server 地址、个人设备列表空状态、连接路径与画质模式状态，并通过无头交互测试验证。
- `core/` 以 C++20 实现客户端底层核心与原生渲染边界，内部使用线程安全代际句柄表管理句柄；对外只暴露 `core/include/lighthop_core.h` 的纯 C ABI v1（`LH_ABI_VERSION = 1`、`lh_error_t` 错误码、`lh_engine_config_t` 的 `struct_size` 向前兼容、失败置空输出指针、异常不跨越 `extern "C"` 边界）。
- `scripts/governance/verify-boundaries.mjs` 机械执行零业务 Rust：命中任意 `*.rs`、`Cargo.toml`、`Cargo.lock` 或 `app/nsh.json` 的 `rust`/`root` 字段即失败。

## Alternatives considered

- **NSH `mixed` 模板：TSX 界面加 Rust 扩展 crate。** Rejected: 原生客户端核心已由 C++20 承担，再引入 Rust 业务逻辑会形成 C++ 与 Rust 两套原生工具链、两套错误处理与桥接层，扩大构建时间和 ABI 维护面，并削弱跨平台构建一致性。
- **Rust 根应用（`nsh.json` 的 `"root"`）。** Rejected: 界面逻辑整体迁入 Rust 与 NSH 桌面控制面定位不符，也无法复用 C++ 核心的编解码与端到端加密基础，需要另行封装 C++ 互操作。
- **Electron / WebView 全栈界面。** Rejected: 常驻运行时体积大，进程间通信与 DOM 渲染增加输入延迟和内存开销，且移动端与桌面端的原生能力一致性差，不适合远程桌面与游戏串流控制面。
- **在 C++ 核心中直接嵌入 TSX/JS 运行时承载界面。** Rejected: 会把界面框架与音视频管线耦合在同一进程边界内，破坏 C ABI 版本化契约，并增加崩溃隔离与热更新难度。

## Acceptance criteria

- `app/nsh.json` 不含 `rust`、`root`、`license` 字段，`nsh check`、`nsh test`、`nsh build` 全部零错误零警告通过。
- `core/include/lighthop_core.h` 可由纯 C11 翻译单元直接编译链接，C ABI 版本、错误码、`struct_size` 扩展与失败置空语义由 `engine_abi_test` 覆盖。
- `verify-boundaries.mjs` 对任意 `*.rs`、`Cargo.toml`、`Cargo.lock` 或 `nsh.json` 的 `rust`/`root` 字段返回退出码 1，并在恢复后通过。
- `HandleTable` 在槽位复用时代数递增、旧句柄失效、达到 `UINT32_MAX` 后退役且线程安全。

## Risks

- 纯 TSX 控制面运行在 NSH 的 QuickJS 宿主中，复杂状态管理与列表规模增长需要持续关注无头测试覆盖与渲染性能。
- C ABI v1 的每次新增能力都必须保持 `struct_size` 尾部扩展与错误码稳定；破坏性变更需要新增 ABI 版本。
- C++ 核心与 NSH 控制面的原生能力桥接涉及跨语言数据拷贝与生命周期约定，需在能力接入时保持显式所有权边界。
