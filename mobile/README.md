# mobile — iOS / Android 主控专用薄宿主

本目录承载 Lighthop 移动端的原生薄宿主工程，通过嵌入 NSH `v0.6.1` 运行时加载 `app/` 的纯 TSX 控制面，并进程内拉起启用 `-DLIGHTHOP_CONTROLLER_ONLY=ON` 的 C++20 静态核心 `lighthop_core`。移动端**仅支持主控端**，物理排除抓屏、输入注入与无人值守被控端代码及系统权限。

## 目录结构

- `android/`：Android Controller-Only 薄宿主（包名 `dev.lighthop.mobile`，`minSdkVersion=26`，仅声明 `android.permission.INTERNET`）。
  - `cpp/`：NDK `arm64-v8a` JNI 桥接（强制 `LIGHTHOP_CONTROLLER_ONLY=ON`、`16 KB` 页对齐 `-Wl,-z,max-page-size=16384`），提供 `AMediaCodec` / `ANativeWindow` 硬件解码视图与退后台 `INPUT_RESET`。
  - `src/main/java/dev/lighthop/mobile/`：`MainActivity`（嵌入 `com.longbridge.nsh.NshView`）、`LighthopVideoComponent`（注册 `"lighthop.video"`）、`KeystoreBridge`（Android Keystore AES-256-GCM 主密钥加解封）、`AndroidNetBridge`（零第三方依赖系统 TLS / 自定义 CA PEM HTTP 与 RFC 6455 WSS 桥接）、`LighthopCoreBridge`。
- `ios/`：iOS Controller-Only 薄宿主（Bundle ID `dev.lighthop.mobile`，`MinimumOSVersion=15.0`，无 ReplayKit 广播扩展）。
  - `Bridge/`：Objective-C++ `LighthopCoreBridge`，托管进程内 C++ 核心与 `AVSampleBufferDisplayLayer` / `VideoToolbox` 硬件解码视图。
  - `Sources/`：`AppDelegate`、`LighthopViewController`（嵌入 `NativeShell.NshAppView`）与 `LighthopVideoComponent`（注册 `"lighthop.video"`）。

## 构建与隔离验证

```sh
# Android arm64-v8a APK（需 Android SDK 与 NDK r27c）
bash scripts/build-mobile-android.sh

# iOS Simulator arm64 .app（仅 macOS + Xcode）
bash scripts/build-mobile-ios.sh

# 二进制符号表与源码权限隔离审计（含针对桌面库的负向自检）
node scripts/verify-mobile-isolation.mjs \
  --self-test build/core/liblighthop_core.a \
  --lib build/mobile-android/cmake-arm64-v8a/core/liblighthop_core.a \
  --lib build/mobile-android/cmake-arm64-v8a/liblighthop_jni.so
```

构建脚本下载并校验官方 NSH `v0.6.1` 嵌入归档 SHA-256 到已忽略的 `build/cache/`，仓库不提交二进制 SDK。架构取舍见[移动端主控专用薄宿主决策笔记](../.agents/notes/implemented/architecture/2026-12-25-mobile-controller-only-embed-hosts.md)。
