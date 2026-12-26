# core — C++20 客户端核心与纯 C ABI v1

`core` 以静态库 `lighthop_core` 与守护进程 `lighthop_ipc_daemon` 提供客户端底层能力。外部调用方只依赖 `include/lighthop_core.h` 的纯 C ABI；线协议实现位于 `include/lighthop/wire.hpp` 与 `src/wire.cpp`，与 Go `internal/wire` 对称并共同读取 [protocol/wire-v1-vectors.json](../protocol/wire-v1-vectors.json)。

## 静态依赖（`cmake/dependencies.cmake`）

- `libsodium`（`1.0.23`，`ISC`）：提供 ChaCha20-Poly1305-IETF AEAD、随机熵源、常量时间比较（`sodium_memcmp`）与敏感内存清零（`sodium_memzero`）；通过 `sodium_init() >= 0` 保证多次引擎创建幂等。
- `opus`（`1.6.1`，`BSD-3-Clause`）：提供 48kHz 低延迟单/双声道 PCM 编解码。
- 依赖源 URL 与 SHA-256 校验固定于 `cmake/dependencies.cmake` 的 `URL_HASH`，依赖 URL 与 SPDX 许可台账登记于 [dependency-licenses.json](../scripts/governance/dependency-licenses.json)，第三方头文件以 `SYSTEM` 隔离，不混入主工程告警选项。

## C ABI v1（`include/lighthop_core.h`）

- 头文件仅依赖 `<stdint.h>`，可由 C11 翻译单元直接包含并链接；所有符号使用 `extern "C"`，异常在 ABI 边界内转换为错误码。
- `LH_ABI_VERSION` 为 `1u`，`LH_INVALID_HANDLE` 为 `(lh_handle_t)0`；`lh_handle_t` 编码 `(generation << 32) | slot`。
- 错误码覆盖 `LH_OK (0)`、`LH_ERR_INVALID_ARG (-1)`、`LH_ERR_ABI_MISMATCH (-2)`、`LH_ERR_OUT_OF_MEMORY (-3)`、`LH_ERR_INTERNAL (-4)`、`LH_ERR_INVALID_HANDLE (-5)`、`LH_ERR_WOULD_DEADLOCK (-6)`、`LH_ERR_INVALID_STATE (-7)`、`LH_ERR_AUTH_FAILED (-8)`、`LH_ERR_IO (-9)`、`LH_ERR_CRYPTO (-10)`、`LH_ERR_CODEC (-11)`、`LH_ERR_PEER_KEY_MISMATCH (-12)`、`LH_ERR_REPLAY_DETECTED (-13)`、`LH_ERR_HANDSHAKE_FAILED (-14)`、`LH_ERR_HOST_BUSY (-15)`、`LH_ERR_PERMISSION_DENIED (-16)`、`LH_ERR_UNSUPPORTED_ROLE (-17)`、`LH_ERR_TIMEOUT (-18)`、`LH_ERR_CLIPBOARD_REJECTED (-19)`；事件常量含 `LH_EVENT_SESSION_STATE (1)`、`LH_EVENT_PEER_KEY_MISMATCH (2)`、`LH_EVENT_PATH_CHANGED (3)`、`LH_EVENT_HOST_BUSY (4)`、`LH_EVENT_INPUT_RESET (5)`。
- 会话生命周期接口（`lh_session_*`）提供状态机（`STOPPED` / `STARTING` / `RUNNING` / `STOPPING`）、桌面原生窗口钩子（`lh_window_callbacks_t`，含 `struct_size` 与 `abi_version` 校验、`on_open` 失败回滚与配对 `on_close`）与回调排空栅栏：所有用户回调均在不持有引擎锁和会话锁时执行；`lh_session_destroy` 与 `lh_session_set_event_callback` 同步排空在途回调后才释放槽位或返回；在同引擎回调线程内重入销毁、解绑或停止接口立即返回 `LH_ERR_WOULD_DEADLOCK`。
- 本机 IPC 接口（`lh_ipc_start` / `lh_ipc_stop`）仅监听 `127.0.0.1:0`（Windows 启用 `SO_EXCLUSIVEADDRUSE`），端点文件原子落盘（POSIX `0600` 且拒绝符号链接，Windows 受保护用户专属 DACL）。仅接受路径 `GET /ipc HTTP/1.1`、精确 `Host: 127.0.0.1:<port>` 与单行常量时间校验的 `Authorization: Bearer <64-hex>`；无条件拒绝携带 `Origin` 或 `Sec-Fetch-*` 的请求、未掩码客户端帧及超 `64 KiB` 消息，并在 `2000ms` 内踢出未完成握手的连接。

## 内部组件

- `include/lighthop/handle_table.hpp`：线程安全代际句柄表 `HandleTable<T>`；会话槽位存放堆分配 `std::shared_ptr<SessionControl>`，避免扩容悬垂。
- `include/lighthop/crypto.hpp`、`src/crypto.cpp`、`include/lighthop/keystore.hpp`、`src/keystore.cpp`：`libsodium` AEAD、Ed25519 密钥对、TOFU 钉扎与加密本地存储（支持平台主密钥封装回调、macOS Keychain 与 Windows DPAPI）。
- `include/lighthop/e2ee.hpp`、`src/e2ee.cpp`：线程安全端到端加密握手、密钥重协商与 4096-bit 防重放窗口。
- `include/lighthop/control_client.hpp`、`src/control_client.cpp`、`src/control_runtime.{hpp,cpp}`：无头控制面客户端、在线信令运行时（含 STUN/本地候选协商与 `signal.candidate`）及引擎内会话控制。
- `include/lighthop/transport.hpp`、`src/transport.cpp`、`include/lighthop/stun.hpp`、`src/stun.cpp`：P2P UDP 打洞与盲中继（UDP/WSS）无缝热迁移。
- `include/lighthop/mux.hpp`、`src/mux.cpp`、`include/lighthop/input_ledger.hpp`、`src/input_ledger.cpp`、`include/lighthop/clipboard_sync.hpp`、`src/clipboard_sync.cpp`、`include/lighthop/mobile_touch.hpp`、`src/mobile_touch.cpp`：优先级多路复用、反卡键账本、纯文本剪贴板同步与移动端触控状态机。
- `include/lighthop/audio_codec.hpp`、`src/audio_codec.cpp`、`include/lighthop/av_pipeline.hpp`、`src/av_pipeline.cpp`：`libopus` 48kHz 编解码与音画同步双档位（`LH_PROFILE_OFFICE` / `LH_PROFILE_GAMING`）。
- `include/lighthop/platform.hpp`、`src/platform/`：macOS（ScreenCaptureKit / VideoToolbox / Metal / CGEvent / Launchd）与 Windows（DXGI 抓屏与 D3D11 读回 / WASAPI 回环 / GDI `StretchDIBits` 窗口呈现 / Session 0 Named Pipe，`win_codec.cpp` 当前为 `SyntheticAvBackend` 帧封装）适配器；`LIGHTHOP_CONTROLLER_ONLY=ON` 时裁剪全部被控端实现。
- `src/ipc_server.cpp`、`src/ipc_daemon.cpp`：跨平台非阻塞 `poll`/`WSAPoll` RFC 6455 WebSocket 鉴权 IPC 服务与独立守护进程。
- `include/lighthop/wire.hpp`、`src/wire.cpp`：Wire v1 头部编解码、整帧校验与同端口 STUN 分流。

## 构建与测试

```sh
cmake -S core -B build/core -DCMAKE_BUILD_TYPE=Release
cmake --build build/core --config Release
ctest --test-dir build/core -C Release --output-on-failure --no-tests=error
```

测试覆盖 `c_abi_smoke_test`、`engine_abi_test`、`handle_table_test`、`wire_test`、`crypto_audio_test`、`session_lifecycle_test`、`ipc_server_test`、`e2ee_test`、`transport_migration_test`、`mux_input_clipboard_test`、`av_pipeline_test`、`platform_state_test`、`mobile_touch_test`、`controller_only_role_test` 以及对应平台的 `macos_platform_test` / `windows_platform_test`。工程命令见 [docs/development.md](../docs/development.md)。
