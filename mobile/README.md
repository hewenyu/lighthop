# mobile — iOS / Android 主控专用薄宿主

本目录承载 Lighthop 移动端的原生薄宿主工程，通过嵌入 NSH `v0.6.1` 运行时加载 `app/` 的纯 TSX 控制面，并进程内拉起启用 `-DLIGHTHOP_CONTROLLER_ONLY=ON` 的 C++20 静态核心 `lighthop_core`。移动端**仅支持主控端**，物理排除抓屏、输入注入与无人值守被控端代码及系统权限。

## 目录结构

- `android/`：Android Controller-Only 薄宿主（包名 `dev.lighthop.mobile`，`minSdkVersion=26`，仅声明 `android.permission.INTERNET`）。
  - `MainActivity` 使用 `singleTask` 并支持双击返回退出。应用退到后台后，只要原实例仍在，点击桌面图标就会返回已有界面并复用同一个核心。切换深浅色主题时，`NshView` 接收 `uiMode` 变化，原地更新界面并保留登录状态和会话。
  - `cpp/` 使用 NDK 构建 `arm64-v8a` 或 `x86_64` 的 JNI 桥接（传递 `state_dir_utf8`、UTF-8 `byte[]` 与异常清理/密钥清零），强制主控裁剪。APK 中的原生库不压缩，ELF 和 ZIP 均按 16 KiB 对齐。视频经有界队列与异步 `pending_pli_` 唤醒送入 `AMediaCodec`（动态 `MAX_INPUT_SIZE`），通过 `ANativeWindow` 渲染到 `TextureView`。首帧按远端桌面比例适配后才显示。退到后台时发送 `INPUT_RESET`。窗口隐藏后解除视频回调、释放解码器，恢复显示时请求关键帧。
  - `src/main/java/dev/lighthop/mobile/`：`MainActivity`（嵌入 `com.longbridge.nsh.NshView`）、`LighthopVideoComponent` 与 `VideoTouchState`（注册 `"lighthop.video"`，维护直点拖动/双指缩放中点/触控板小数累加状态机）、`KeystoreBridge`（Android Keystore AES-256-GCM 主密钥加解封）、`AndroidNetBridge`（零第三方依赖系统 TLS / 自定义 CA PEM HTTP 与 RFC 6455 WSS 桥接，严格校验 cleartext、IPv6、101、RSV、Close 与有界线程池）、`LighthopCoreBridge`（`AtomicLong coreHandle` 托管核心句柄）。
- `ios/`：iOS Controller-Only 薄宿主（Bundle ID `dev.lighthop.mobile`，`MinimumOSVersion=15.0`，无 ReplayKit 广播扩展与 `NSMicrophoneUsageDescription`，`Info.plist` 启用 `NSAllowsLocalNetworking` 供本地回环调试）。
  - `Bridge/`：Objective-C++ `LighthopCoreBridge`，向核心传入 `state_dir_utf8`，托管进程内 C++ 核心与 `AVSampleBufferDisplayLayer` / `VideoToolbox` 硬件解码视图及异步 PLI 队列。
  - `Sources/`：`AppDelegate`、`LighthopViewController`（嵌入 `NativeShell.NshAppView`，同步 `beginBackgroundTask` 输入重置）与 `LighthopVideoComponent`（遵循 `NshComponent`，注册 `"lighthop.video"` 与完整直点/触控板 UIKit 手势）。

## 构建与隔离验证

Android 默认使用 HTTPS。本机 HTTP 联调须在界面显式允许，网络安全配置仅放行 `127.0.0.1`、`localhost` 和模拟器宿主地址 `10.0.2.2`。两端使用同一个控制服务端地址，见[连接指南](../docs/cookbook/linux-android.md)。

Android 的每条 WebSocket 连接由一个后台线程按入队顺序写帧。发送成功表示数据已复制并入队，最多缓存 64 帧。队列已满或连接已关闭时返回 `LH_ERR_IO`。主动断开时最多等待 250 毫秒发完剩余数据。运行 `bash scripts/verify-android-network.sh` 可验证慢连接、写入顺序、断开和分段读取。

在已安装 APK 并解锁的测试设备上运行 `bash scripts/verify-android-relaunch.sh`。脚本通过 ADB 启动应用、按 Home，再模拟点击桌面图标，检查任务栈中只保留原来的 `MainActivity`。连接多台设备时用 `ANDROID_SERIAL` 指定目标。

```sh
# Android 网络回归、手机与模拟器调试包
bash scripts/verify-android-network.sh
bash scripts/build-mobile-android.sh
ANDROID_ABI=x86_64 bash scripts/build-mobile-android.sh

# iOS Simulator arm64 .app（仅 macOS + Xcode）
bash scripts/build-mobile-ios.sh

# 二进制符号表与源码权限隔离审计（含针对桌面库的负向自检）
node scripts/verify-mobile-isolation.mjs \
  --self-test build/core/liblighthop_core.a \
  --lib build/mobile-android/cmake-arm64-v8a/core/liblighthop_core.a \
  --lib build/mobile-android/cmake-arm64-v8a/liblighthop_jni.so
```

构建脚本下载并校验官方 NSH `v0.6.1` 嵌入归档 SHA-256 到已忽略的 `build/cache/`，仓库不提交二进制 SDK。`verify-mobile-isolation.mjs` 使用 `nm --defined-only` 扫描导出符号并拒绝 `RECORD_AUDIO` / `NSMicrophoneUsageDescription` 等采集权限与符号。`scripts/build-mobile-android.sh` 默认以 `ANDROID_SIGN_MODE=debug` 输出调试包 `lighthop-mobile-debug.apk`；`v*` tag 发布由 `.kiln/workflows/release.yml` 的独立 `android-apk` 任务（`cache: false`、仓库级 `android-release` 环境）先以 `ANDROID_SIGN_MODE=unsigned` 结合 Git tag 推导 `versionName` 与单调确定性 `versionCode`（`MAJOR*10000000 + MINOR*100000 + PATCH*100 + STAGE`，同版本重编一致），再在仅注入签名凭据 `env:` 的步骤中通过 `ANDROID_SIGN_MODE=sign-only` 解码临时 PKCS12 密钥库、启用 APK Signature Scheme v2/v3 签名、立即清理临时密钥，并以 `apksigner verify --verbose --print-certs` 强制核对证书 SHA-256 与 `ANDROID_CERT_SHA256`、包名 `dev.lighthop.mobile` 及版本字段一致（失败立即阻断发布，禁止回退 Debug 签名）。架构取舍见[移动端主控专用薄宿主决策笔记](../.agents/notes/implemented/architecture/2026-12-25-mobile-controller-only-embed-hosts.md)。
