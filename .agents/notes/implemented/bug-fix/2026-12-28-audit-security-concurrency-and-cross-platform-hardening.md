# Agent Note: Five-wave audit hardening across Go control/relay, C++ core/TLS/ABI, native adapters, and supply-chain gates

Status: implemented

## Problem

安全与并发审计在 Go 服务端与中继、C++20 核心与 TLS/IPC、四端原生适配器及构建供应链暴露多处缺口：中继槽位缺少防篡改绑定、HTTPS 未 fail-closed、SQLite 读写竞争与 XFF 伪造；本地 keystore 缺少版本与 AAD、E2EE 握手未绑身份签名、非阻塞 TLS 与停机存在锁序竞争；各端存在跨线程 UI、手势与解析缺陷；构建下载与移动端隔离扫描存在盲区。

## Decision

分五波加固并保持历史兼容：

1. **Wave 1（Go Server/Relay/WS/Deploy）**：`BindProof` 追加 96B Ed25519 证明（`166B` 公共/`72+tLen+96` 私有；拒绝全零 `slot_secret`；70B 仅钉扎前兼容）。`internal/ws` 限连续控制帧 `16`，拒非最小/超限帧及 HTTP/1.0/pipelining。Server 与 Relay 的 `Validate()` 对非回环 `https` 强制 TLS 证书、`trusted_proxies` 或 `allow_insecure_http=true`，双端证书均按 `mtime` 热重载。Server 实施从右向左严格 XFF 剥离、单 IP `inFlight=1`、保护活跃失败窗口、每账号/注册/刷新限流（已知家族失效刷新不计入未知令牌枚举）、轮换令牌祖先上限 `16`/家族、SQLite `db(1)` + `readerDB(?mode=ro,8)` 读写分离与 POSIX `0600`/Windows 受保护单用户 DACL、`Hub` 对称绑定与 `sweepLoop`。Relay 限 WSS 连接、5s 初始 `BindProof` 超时、畸形帧断连、O(1) LRU IP 限流、`ceil(bps/8)` 下限与 `10m` 私有重绑宽限。移除 `/run/lighthop`（取代[多架构容器笔记](../architecture/2026-12-27-multi-arch-distroless-docker-role-image-and-kiln-buildkit-publish.md)中 `admin.runtime_dir` 的 `0700` 规范化细节），固定基础镜像摘要，启用 `cap_drop: [ALL]`，`LIGHTHOP_RELAY_BIND` 默认 `0.0.0.0`。
2. **Wave 2（C++ DataPlane/Crypto）**：keystore 用 `"LHS2"` 头与 `kind:name` AAD，POSIX/Keychain/Windows 受保护 DACL 均 fail-closed（Windows 无密码服务会话回退至绑定当前用户 SID 附加熵的 `CRYPTPROTECT_LOCAL_MACHINE`）。E2EE 升级 `lh-hs1-v2`/`lh-hs2-v2` 绑定 `ctrl_pk,host_pk,sig_c,sig_h`（**不含 `server_origin`**，防迁移域名破坏 TOFU）；X25519 低阶点与公钥失配校验前置至 TOFU 之前。传输层用 `1173B` MTU 探针、2 次确认与指数退避，修复 `WssRelay -> UdpRelay` 恢复；`VideoReassembler` 支持回绕安全；`PriorityMux` 增 `next_wakeup_ms()`、`1100B` 分片上限与 `256` OOO 窗口；`OpusCodec` 改 `OPUS_APPLICATION_AUDIO`+Float32+PLC；NEON 禁用收缩为 `if(IOS OR ANDROID)`，iOS `libsodium` 不定义 `HAVE_SYS_RANDOM_H` 以走 Apple `arc4random_buf`。
3. **Wave 3（HTTP/WS/TLS/ABI/IPC）**：非阻塞 TLS + `poll()`，锁序 `read_mu_ -> write_mu_ -> io_mu_ -> shutdown_mu_`，收紧 RFC 3986/HTTP/WS 校验。`lh_engine_config_t` 尾部追加 `state_dir_utf8`（兼容 8B）。`probed_udp_on_wss_timeout_` 防 WSS 超时抢回 UDP 槽位。被控端握手超时发 `reason="handshake_timeout"` 的 `signal.bye`，主控端归一映射 `LH_ERR_TIMEOUT`；`configure_server` 传播密钥库失败。`lh_engine_destroy` 与 `IpcServer::stop()` 串行化并配合 `ScopedCallbackFrame`；`LH_X11` 设为 `PUBLIC`；`ipc_json.hpp` 严格 UTF-8/last-key-wins；编译期 `hostSupported`。
4. **Wave 4（平台适配器/Mobile/UI）**：修复 `WinScreenCapturer` 语法及 DXGI/UI 线程/DACL/WinHTTP 禁重定向；macOS `SCStream` 串行队列、ARC 异步关窗与 Retina 缩放；Linux X11 控制器分离（`x11_clipboard.cpp`）。Android `VideoTouchState`、严格 `AndroidNetBridge`、UTF-8 JNI、`AtomicLong coreHandle` 与双击退出；iOS `AVSampleBufferDisplayLayer`、`LighthopVideoComponent`（`NshComponent`）手势、`NSAllowsLocalNetworking` 与同步 `beginBackgroundTask` 重置；NSH `sessionSync.ts`（`BigInt(seq)`/epoch 守卫）；Android NDK/Apple libc++ 浮点 `from_chars` 回退。
5. **Wave 5（治理/供应链/构建）**：SHA-256 固定 `install-nsh.{sh,ps1}`、cmdline-tools、Windows PG 与嵌入 zip；`checkNpmDependencies` 与 `find_library`/`pkg_check_modules` 扫描；`verify-mobile-isolation.mjs` `--defined-only` 与音频采集扫描；`DEP_FILES` 耦合 `core/CMakeLists.txt`、`core/cmake/dependencies.cmake` 与 `--check-change-face`；SemVer 预发布、`LIGHTHOP_CORE_VERSION`（默认 `"0.1.0"`）、`${HOME}/.cache/lighthop/runtime` 回退、libsodium 交叉宏与 `CMAKE_OSX_ARCHITECTURES`。

## Alternatives considered

- **在 `lh-hs1-v2`/`lh-hs2-v2` 绑定 `server_origin`。** Rejected: 控制面换域名会导致既有设备 TOFU 失效。
- **删除 `AdminConfig` 或原地改 `0001_auth.sql`/`0002_devices.sql`。** Rejected: 破坏旧配置解析与迁移校验和。
- **硬砍 70B `BindProof` 或 8B `lh_engine_config_t`。** Rejected: 追加兼容更利于平滑升级。
- **顺带重设计 `devices.id` 全局主键。** Rejected: 留待未来独立迁移。

## Consequences

- 冻结并保留 `0001_auth.sql`、`0002_devices.sql`、`protocol/wire-v1-vectors.json`、`Config.PublicURL`、`AdminConfig` 与 `SubscribeRevocations`/`RevocationTypeUser`；`devices.id` 全局主键推迟至后续迁移。
- 全链达到 fail-closed 契约；旧 `admin.runtime_dir` 仅解析忽略，容器不再创建 `/run/lighthop`。
