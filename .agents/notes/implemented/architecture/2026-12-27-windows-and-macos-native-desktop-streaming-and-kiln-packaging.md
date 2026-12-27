# Agent Note: Native Windows and macOS desktop streaming and Kiln packaging over X11-only streaming and hosted Actions

Status: implemented

## Problem

Lighthop 最初仅在 Linux X11 上接入了 `DesktopStream` 编解码与独立远控窗口，Windows 编解码停留在 `SyntheticAvBackend` 占位，Windows 与 macOS 均缺少原生打包、启动器与包生命周期验证。同时 GitHub Actions 托管 `macos-latest` Runner 获取超时，缺少端到端的合并队列、自动打 tag 与全平台发布闭环。

## Decision

分两批 PR 落地 Windows 与 macOS 原生桌面串流、独立打包验证与自托管 Kiln CI/发布流水线：

1. **统一 `ViewerWindow` 与 `DesktopStream` 边界**：将 `ViewerInput`、`ViewerWindow` 与 Windows/macOS 反查键码表上移至 `core/include/lighthop/platform.hpp`，通过 `LH_HAS_DESKTOP_VIEWER` 与 `LH_HAS_DESKTOP_HOST` 统一启用 Linux X11、Windows 与 macOS 桌面主控/被控路径，同时在 `LIGHTHOP_CONTROLLER_ONLY=ON` 时保持被控端物理裁剪。
2. **Windows 原生实现与打包**：`win_codec.cpp` 接入系统 MediaFoundation `CMSH264EncoderMFT` / `CMSH264DecoderMFT` 低延迟 Annex-B 编解码（零第三方依赖）；`win_capture.cpp` 补充 1600×900 偶数缩放、GDI 回退与窗口站权限探测；`win_session_window.cpp` 实现 `ViewerWindow`；`keystore.cpp` 在 Session 0 下支持 `CRYPTPROTECT_LOCAL_MACHINE` 搭配受保护用户专属 DACL 回退；新增 Win32 GUI 启动器 `win_launcher.cpp` 与 `scripts/build-windows.ps1`、`scripts/verify-windows-package.ps1`。
3. **macOS 原生实现与正式签名 DMG 打包**：`macos_capture.mm` 将 ScreenCaptureKit 输出按比例限制在 1600×900 偶数分辨率；`macos_codec.mm` 缓存 SPS/PPS/VPS 避免关键帧重建 `VTDecompressionSession`；`macos_session_window.mm` 实现 `ViewerWindow`（Metal 渲染、键鼠/滚轮/Esc 解锁与失焦重置），并在 `ipc_daemon.cpp` 主线程泵送 `NSApplication`/`CFRunLoop` 消除 `dispatch_sync(dispatch_get_main_queue(), ...)` 死锁；`keystore.cpp` 检查默认 Keychain 解锁状态并禁用交互弹窗，避免无头 Runner 挂起；CMake 固定 `14.0` 部署目标并禁绝对 RPATH；新增 Mach-O 启动器 `macos_launcher.cpp` 与 `scripts/build-macos.sh`、`scripts/verify-macos-package.sh`，PR 阶段执行无证书 Hardened Runtime DMG 校验，`v*` tag 阶段经 Kiln `macos-release` 临时 `$KILN_KEYCHAIN` 对 `.app` 与带 `/Applications` 快捷方式的 `.dmg` 依次完成 Developer ID 签名、Apple 公证与 `stapler` 装订。
4. **全平台迁移至 Kiln CI、合并队列与自动发布**：以 `.kiln/workflows/{governance,ci,release}.yml`、`.kiln/merge.yml` 与 `.kiln/runtimes.lock` 替代 `.github/workflows/`，在自有 `linux/amd64`、`windows/amd64`（`msvc: x64`）与 `darwin/arm64` Runner 上执行测试、打包、自动合并与 `v*` tag 发版。Android 正式签名独立为 `android-apk` 任务（`cache: false`、`android-release` 环境）：从 Git tag 推导 `versionName` 与单调 `versionCode`（`MAJOR*10000000 + MINOR*100000 + PATCH*100 + STAGE`），无密钥构建并做符号隔离后，仅经步骤 `env:` 注入 PKCS12 凭据与 `ANDROID_CERT_SHA256`，启用 v2/v3 签名、立即清除临时密钥并核对证书指纹与包名 `dev.lighthop.mobile`，失败阻断发布且禁回退 Debug。

## Alternatives considered

- **在 Windows 引入外部 OpenH264 / FFmpeg 动态库。** 落选：增加第三方许可证台账与打包体积，系统内置 MediaFoundation H.264 MFT 已原生可用。
- **使用 `.bat`/`.ps1` 包装 Windows 启动器、使用 shell 脚本作为 macOS `.app` 主入口。** 落选：Windows 批处理会闪烁控制台窗口，macOS shell 入口会使 TCC 权限归属 `/bin/bash` 而非应用包。
- **在无头 Runner 中强制解锁或绕过系统权限检查。** 落选：违背权限探测如实上报原则；改由非交互式密钥回退与编译测试覆盖编解码、窗口与加密视频通道。

## Consequences

- 三端共享桌面主控/被控授权（`hostSupported`、`canShareDesktop`、`permissions.status`/`open_settings`、`devices.set_host_enabled`、`desktop: true`）与 `--until-stdin-closes` 契约；Windows 包顶层仅露 `Lighthop.exe`，内部程序收拢至 `runtime/`，误开界面明确指引至主启动器。
- `release.yml` 与 `merge.yml` 覆盖 `server-relay`（4 平台）、`Lighthop-linux-amd64.tar.gz`、`lighthop-android-arm64.apk`、`Lighthop-windows-amd64.zip` 与经公证的 `Lighthop-macos-arm64.dmg`，PR 隔离签名凭据，合入 `main` 自动打标后统一发布。
- macOS `.app` 与 `.dmg` 均携带装订后的 Apple 公证票据、Hardened Runtime 与 `14.0` 最低版本一致性校验，脱离开发环境可直接通过 Gatekeeper。
