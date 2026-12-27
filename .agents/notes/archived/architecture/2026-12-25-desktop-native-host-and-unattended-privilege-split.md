# Agent Note: Desktop native host adapters and unattended privilege split over monolithic elevated host

Status: implemented
Archived: 2026-12-27

## Problem

Windows 与 macOS 被控端需支持开机自启、锁屏远程唤醒与提权交互（如 Windows UAC），同时保持纯 C++20 核心跨平台可测并与移动端主控专用构建（`LIGHTHOP_CONTROLLER_ONLY=ON`）严格隔离。若将抓屏、输入注入或服务级 IPC 直接混入跨平台主逻辑，不仅会污染移动端二进制并引入多余权限，还会让普通用户界面进程持有不必要的系统级权限。

## Decision

在 `core/src/platform/` 下按平台拆分配接器与无人值守权限边界，并通过 CMake 编译开关 `LIGHTHOP_CONTROLLER_ONLY` 实现物理裁剪：

- **统一平台契约（`core/include/lighthop/platform.hpp`、`core/src/platform/platform_common.cpp`）**：抽象抓屏音频采集、视频编解码、会话渲染窗口、输入注入与剪贴板接口，保持核心状态机可在无图形环境的 CI 上运行单元回归。
- **macOS 适配器（`core/src/platform/macos/*.mm`）**：采用 `ScreenCaptureKit`（弱链接以兼容版本差异）、`VideoToolbox` / `Metal` 会话窗口、`CGEvent` 输入注入与 `LaunchDaemon` + `LaunchAgent` 拆分配置。
- **Windows 适配器（`core/src/platform/windows/*.cpp`）**：采用 DXGI 抓屏与 D3D11 staging 读回（不支持时回退 GDI 抓屏）、MediaFoundation H.264 MFT 编解码、WASAPI 回环音频、GDI `StretchDIBits` `ViewerWindow` 会话窗口，以及 Session 0 系统服务与交互会话工作进程拆分，并通过 `SYSTEM`-only 受保护 DACL 命名管道（`D:P(A;;GA;;;SY)`）隔离普通用户进程。
- **主控专用裁剪**：定义 `LIGHTHOP_CONTROLLER_ONLY`（在 `IOS` / `ANDROID` 自动开启，定义 `LH_CONTROLLER_ONLY=1`）；开启后排除全部抓屏、输入注入与无人值守实现源文件与系统库链接。

## Alternatives considered

- **在跨平台单一进程内以高权限运行界面与采集。** Rejected: 违反最小权限原则，在 Windows Session 0 下也无法直接访问交互桌面，且扩大本地攻击面。
- **仅在运行时通过配置禁用被控端功能，仍把抓屏/注入代码编入移动端库。** Rejected: 容易在应用商店审核与安全审计中触发敏感符号/权限告警，且增加二进制体积。

## Consequences

- Linux/macOS/Windows 桌面构建通过 `platform_state_test`、`macos_platform_test`（macOS）与 `windows_platform_test`（Windows，含受限令牌验证受保护 DACL 管道返回 `ERROR_ACCESS_DENIED`）。
- 移动端主控构建在编译期物理隔离被控端实现，并可由符号表门禁自动校验。
- 历史部署记录路径为 `docs/cookbook/desktop-unattended.md`（已于 2026-12-27 移除，详见 [2026-12-27-unified-session-dataflow-and-control-state-hardening.md](../../implemented/simplification/2026-12-27-unified-session-dataflow-and-control-state-hardening.md)）。
