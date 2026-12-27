# 桌面端无人值守配置指南（macOS / Windows）

本文档说明 macOS 与 Windows 被控端实现开机自启、锁屏远程唤醒与提权窗口交互时的系统权限与进程拆分部署方式。对应核心实现位于 `core/src/platform/`，架构取舍见 [桌面原生宿主与无人值守权限拆分笔记](../../.agents/notes/implemented/architecture/2026-12-25-desktop-native-host-and-unattended-privilege-split.md)。

## macOS

### 必要 TCC 权限

被控端需在**系统设置 → 隐私与安全性**中为宿主二进制授权：

1. **屏幕与系统音频录制**（Screen Recording）：供 `ScreenCaptureKit` 捕获画面与系统音频。
2. **辅助功能**（Accessibility）：供 `CGEvent` 注入键盘与鼠标事件（`AXIsProcessTrusted` 校验）。

缺少权限时核心返回显式权限状态与分项布尔值，不会静默伪造画面或吞掉输入；桌面客户端保留远控入口并提供跳转对应系统设置面板及返回自动复检，开启屏幕录制后需重启应用生效。

### LaunchDaemon 与 LaunchAgent 拆分

- **LaunchDaemon**（`/Library/LaunchDaemons/io.github.hewenyu.lighthop.daemon.plist`）：以系统级守护进程在登录前（LoginWindow）保持控制面在线与状态协调。
- **LaunchAgent**（`/Library/LaunchAgents/io.github.hewenyu.lighthop.agent.plist`）：绑定 `LimitLoadToSessionType` 为 `Aqua` 与 `LoginWindow`，在当前桌面会话内执行画面采集、硬件编解码与输入注入。

生成与加载 plist 需遵循最小权限原则，二进制路径与运行目录须位于受控系统路径并禁用任意用户写入。

## Windows

### Session 0 服务与交互会话拆分

Windows 从 Vista 起禁止 Session 0 系统服务直接访问用户桌面或捕获 UAC 安全桌面（`Winlogon`），因此被控端分为两个协作进程：

1. **Session 0 系统服务**：以 `LocalSystem`（`SYSTEM`）常驻运行，监听活动控制台会话与桌面切换（`Default` / `Winlogon` / 锁屏），并在需要时通过 `WTSQueryUserToken` / `CreateProcessAsUser` 在目标桌面拉起交互工作进程。
2. **交互会话工作进程**：运行在当前登录桌面或 `Winlogon` 安全桌面中，执行 DXGI 抓屏（D3D11 staging 读回，不支持时回退 GDI 抓屏）、MediaFoundation H.264 编解码、WASAPI 回环音频采集（无音频端点时退回静音 PCM）、GDI `StretchDIBits` 窗口呈现与 `SendInput` 输入注入。非交互式 Session 0 窗口站下权限探测显式返回不可抓屏与不可注入。

### Protected-DACL 命名管道安全边界

- Session 0 服务与工作进程之间通过受保护 DACL 的本地命名管道（`D:P(A;;GA;;;SY)`，仅允许 `SYSTEM` 完全访问）通信。
- 普通用户进程与未提权令牌连接该管道会被内核拒绝（`ERROR_ACCESS_DENIED`），避免本地提权攻击面。
- 当系统发生锁屏、解锁或弹出 UAC 提权对话框时，采集会话自动随桌面切换重建并上报桌面状态；若工作进程意外退出，服务端执行反卡键（`INPUT_RESET`）防止修饰键滞留。

## 隐私与状态目录

- 设备 Ed25519 私钥、服务端会话令牌与对端 TOFU 公钥钉扎通过平台凭证边界加密保存（macOS Keychain / Windows DPAPI），默认不落明文。
- 可以通过环境变量 `LIGHTHOP_STATE_DIR` 覆盖默认状态目录（用于多实例测试或便携部署）。
- 守护进程日志严禁打印密码、Bearer Token 或中继票据明文。
