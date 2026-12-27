# Agent Note: Native Windows and macOS desktop streaming and Kiln packaging over X11-only streaming and hosted Actions

Status: proposed

## Problem

Lighthop 仅在 Linux X11 上接入了 `DesktopStream` 编解码与独立远控窗口，Windows 编解码仍停留在 `SyntheticAvBackend` 占位，Windows 与 macOS 均缺少原生打包与包生命周期验证。同时 GitHub Actions 托管 `macos-latest` Runner 排队超时且缺少自动合并与发版流水线。

## Proposal

分两批 PR 依次打通 Windows 与 macOS 原生桌面串流、打包验证与自托管 Kiln CI/发布闭环：

1. **统一 `ViewerWindow` 与 `DesktopStream` 边界**：将 `ViewerInput`、`ViewerWindow` 与反查键码表上移至 `core/include/lighthop/platform.hpp`，通过 `LH_HAS_DESKTOP_VIEWER` 与 `LH_HAS_DESKTOP_HOST` 分别控制主控窗口与被控采集发送，`LIGHTHOP_CONTROLLER_ONLY=ON` 保持物理裁剪。
2. **Windows 原生实现与打包（PR 1）**：`win_codec.cpp` 接入系统 MediaFoundation `CMSH264EncoderMFT` / `CMSH264DecoderMFT` 低延迟 Annex-B 编解码（零第三方依赖）；`win_capture.cpp` 补充 1600×900 偶数缩放、GDI 回退与窗口站权限探测；`win_session_window.cpp` 实现 `ViewerWindow`；新增 Win32 GUI 启动器 `win_launcher.cpp` 与 `scripts/build-windows.ps1`、`scripts/verify-windows-package.ps1`。
3. **macOS 原生实现与打包（PR 2）**：`macos_capture.mm` 缩放至 1600×900 偶数分辨率；`macos_codec.mm` 缓存 SPS/PPS 避免关键帧重建解码会话；`macos_session_window.mm` 实现 `ViewerWindow` 并在 `lighthop_ipc_daemon` 主线程泵送 `CFRunLoop`/`NSApplication` 防止 `dispatch_sync` 死锁；新增 Mach-O 启动器与 `scripts/build-macos.sh`、`scripts/verify-macos-package.sh`。
4. **迁移至 Kiln CI、合并队列与自动发版**：以 `.kiln/workflows/{governance,ci,release}.yml`、`.kiln/merge.yml` 与 `.kiln/runtimes.lock` 替代 `.github/workflows/`，在自有 `linux/amd64`、`windows/amd64`（`msvc: x64`）与 `darwin/arm64` Runner 上执行全链路测试、打包与 `v*` tag 自动发布。

## Alternatives considered

- **在 Windows 引入外部 OpenH264 / FFmpeg 动态库。** 落选：增加第三方许可证台账与打包分发体积，系统内置 MediaFoundation H.264 MFT 已原生可用。
- **使用 `.bat` 或 `.ps1` 包装 Windows 桌面包启动器、使用 shell 脚本包装 macOS `.app` 主入口。** 落选：Windows 批处理会闪烁控制台窗口，macOS shell 入口会导致 TCC 权限归属 `/bin/bash` 而非应用包。
- **继续并行保留 `.github/workflows/`。** 落选：GitHub 托管 macOS Runner 获取失败会制造红灯检查，阻断 Kiln 合并队列。

## Acceptance criteria

- Windows `windows_platform_test`、Go 双库测试、`verify-desktop-ipc-e2e.mjs`、`verify-desktop-full-e2e.mjs --require-postgres` 与 `verify-windows-package.ps1` 在 `kiln-windows` 及 Kiln CI 全部通过，PR 1 合并后自动打 `v0.1.0` 并发布 GitHub Release。
- macOS `macos_platform_test`、Go 双库测试、桌面 E2E、iOS 符号隔离与 `verify-macos-package.sh` 在本机及 Kiln CI 全部通过，PR 2 由 Kiln 合并队列自动合入并发布 `v0.1.1`。

## Risks

- 非交互式 Windows Session 0 与未授权 TCC 的 macOS Runner 无法执行真实抓屏或系统输入注入，须保持权限探测如实返回失败，由编译测试覆盖编解码、窗口与加密视频通道。
- Kiln `release.yml` 依赖仓库级 `release` environment，须在触发前完成配置。
