# Agent Note: Controller-only iOS and Android thin embed hosts over single full core with runtime flag

Status: implemented

## Problem

Lighthop 在 iOS 与 Android 上仅作为主控端使用，需要与桌面端共享纯 TSX 控制面与 C++20 网络/加密/触控逻辑，同时必须杜绝抓屏、输入注入、无人值守权限与 ReplayKit 广播扩展进入移动端源码或二进制产物，以降低攻击面并满足应用商店审核约束。此外，移动交叉编译环境不应依赖 Autotools 宿主机探测脚本或捆绑重型第三方 TLS 库，Android 15+ 还要求原生动态库支持 16 KB 内存页对齐。

## Decision

采用薄原生宿主嵌入官方 NSH `v0.6.1` 归档（`nsh-embed-android.zip` / `nsh-embed-ios.zip`，下载后强制校验 SHA-256）加 `-DLIGHTHOP_CONTROLLER_ONLY=ON` 静态 `lighthop_core` 的方案（见 [mobile/README.md](../../../../mobile/README.md)）：

- **编译期物理裁剪**：`core/cmake/dependencies.cmake` 在 `IOS` / `ANDROID` / 交叉编译时直接编译 `libsodium` C 源码并禁用 `opus` 宿主机指令集探测；`core/CMakeLists.txt` 在移动端自动开启 `LIGHTHOP_CONTROLLER_ONLY`（定义 `LH_CONTROLLER_ONLY=1`）并排除全部被控端源码与守护进程目标。
- **双端薄宿主与零拷贝视频视图**：Android（`mobile/android/`）与 iOS（`mobile/ios/`）分别嵌入 `NshView` 与 `NativeShell.NshAppView`，在 `lh_engine_create` 前设置 `LIGHTHOP_STATE_DIR`，通过 `host.params` 注入 `LH_ENDPOINT` 与 `controllerOnly: true`，注册 `"lighthop.video"` 原生组件分别连接 `AMediaCodec`/`SurfaceView` 与 `AVSampleBufferDisplayLayer`/`VideoToolbox`，并在退后台时同步触发 `INPUT_RESET`。Android 经 `AndroidNetBridge`（零依赖系统 TLS / 自定义 CA PEM HTTP 与 RFC 6455 WSS）及 `KeystoreBridge` 主密钥加解封回调接入原生能力。
- **触控与虚拟键栏**：`core/include/lighthop/mobile_touch.hpp` 与 `app/MobileTouchController.ts` 实现触控板指针模式、黑边感知与双指缩放反投影的触屏直点模式、粘性修饰键及 `F1–F12`/`Ctrl+Alt+Del`；切模式、退后台（响应式 `effect()`）与断连统一清空按键账本。
- **机械隔离门禁**：`scripts/verify-mobile-isolation.mjs` 校验移动产物符号表不含任何被控端符号并用 `--self-test` 反向验证桌面库必命中；`scripts/governance/verify-boundaries.mjs` 禁止 `mobile/` 出现 `FOREGROUND_SERVICE_MEDIA_PROJECTION`、`BIND_ACCESSIBILITY_SERVICE` 与 `RPBroadcastSampleHandler`。

## Alternatives considered

- **在移动端使用单一全量核心库，仅靠运行时标志禁用被控端。** Rejected: 抓屏/注入符号仍留在二进制中，增加体积且无法通过符号级合规审计。
- **将官方 `nsh.aar` / `NativeShell.xcframework` 二进制直接提交进 Git 仓库。** Rejected: 单归档体积超过 140 MB，严重膨胀仓库；由构建脚本按固定 SHA-256 下载缓存更轻量可审计。
- **在移动端继续运行 Autotools `./configure` 编译 `libsodium`。** Rejected: 在 iOS/Android NDK 交叉工具链下易因宿主探测失败且引入脆弱的 shell 环境耦合。

## Consequences

- Android APK 与 iOS Simulator `.app` 均零业务 Rust，由 CI 在 `ubuntu-latest` 与 `macos-latest` 自动构建并执行符号表与权限双向隔离校验。
- `host.start` IPC RPC 与 `platform::check_role_supported(LH_ROLE_HOST)` 在主控专用构建下确定性返回 `LH_ERR_UNSUPPORTED_ROLE`（`-17`）。
- 升级 NSH 版本时需同步更新 `scripts/build-mobile-{android,ios}.sh` 中的版本号与 SHA-256。
