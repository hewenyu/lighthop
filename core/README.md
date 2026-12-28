# core — C++20 客户端核心与纯 C ABI v1

`core` 以静态库 `lighthop_core` 与守护进程 `lighthop_ipc_daemon` 提供客户端底层能力。外部调用方只依赖 `include/lighthop_core.h` 的纯 C ABI；线协议实现位于 `include/lighthop/wire.hpp` 与 `src/wire.cpp`，与 Go `internal/wire` 对称并共同读取 [protocol/wire-v1-vectors.json](../protocol/wire-v1-vectors.json)。

## 静态依赖（`cmake/dependencies.cmake`）

- `libsodium`（`1.0.23`，`ISC`）：提供 ChaCha20-Poly1305-IETF AEAD、随机熵源、常量时间比较（`sodium_memcmp`）与敏感内存清零（`sodium_memzero`）；通过 `sodium_init() >= 0` 保证多次引擎创建幂等。
- `opus`（`1.6.1`，`BSD-3-Clause`）：提供 48kHz 低延迟单/双声道 PCM 编解码。
- 依赖源 URL 与 SHA-256 校验固定于 `cmake/dependencies.cmake` 的 `URL_HASH`，依赖 URL 与 SPDX 许可台账登记于 [dependency-licenses.json](../scripts/governance/dependency-licenses.json)，第三方头文件以 `SYSTEM` 隔离，不混入主工程告警选项。

## C ABI v1（`include/lighthop_core.h`）

- 头文件仅依赖 `<stdint.h>`，可由 C11 翻译单元直接包含并链接；所有符号使用 `extern "C"`，异常在 ABI 边界内转换为错误码。
- `LH_ABI_VERSION` 为 `1u`，`lh_engine_t` 承载单引擎运行态生命周期（`lh_engine_create` / `lh_engine_destroy`）。`lh_engine_config_t` 尾部追加可选 `state_dir_utf8`，仅在 `struct_size` 覆盖该字段时读取，保持旧 `8` 字节配置兼容。
- 错误码与事件编号以 [lighthop_core.h](include/lighthop_core.h) 为准。
- 视频与输入接口提供原子回调排空栅栏的 `lh_engine_set_video_sink`（解绑等待在途回调退出）、`lh_engine_request_keyframe`、`lh_engine_send_pointer` 与 `lh_engine_reset_input`。
- 本机 IPC 接口（`lh_ipc_start` / `lh_ipc_stop`）仅监听 `127.0.0.1:0`（Windows 启用 `SO_EXCLUSIVEADDRUSE`），端点文件原子落盘（POSIX `0600` 且拒绝符号链接，Windows 受保护用户专属 DACL）。仅接受路径 `GET /ipc HTTP/1.1`、精确 `Host: 127.0.0.1:<port>` 与单行常量时间校验的 `Authorization: Bearer <64-hex>`；无条件拒绝携带 `Origin` 或 `Sec-Fetch-*` 的请求、未掩码客户端帧及超 `512 KiB`（`kMaxWsMessageBytes`）消息（写缓冲 `64 KiB` 触发即时刷写，`kMaxSendBufferBytes = 2 MiB`，`kMaxConnections = 64`），并在 `2000ms` 内踢出未完成握手的连接；`IpcServer::stop()` 串行化并配合 `ScopedCallbackFrame` 避免停机死锁。

## 桌面会话

登录、设备查询与连接等控制请求由 `RpcDispatcher` 与 `ipc_server.cpp` 放入有界异步队列（`kMaxControlRequests = 64`）串行执行；`engine.status`、`input.*` 与 `session.disconnect`（触发 `request_cancel_connect`）走快车道即时处理，不被慢网络请求阻塞。回复按连接和请求 ID 配对（`ipc_json.hpp` 严格 UTF-8 与 last-key-wins），可能与请求顺序不同；连接关闭时清除该连接的排队请求，丢弃迟到回复。

完整桌面包在 Linux 使用 `LIGHTHOP_ENABLE_X11=ON`（`LH_X11` 为 `PUBLIC` 编译定义，主控模式下保留查看器、解码器与 `x11_clipboard.cpp` 剪贴板同步，裁剪被控采集与注入），在 Windows 默认启用 MediaFoundation H.264 编解码、DXGI/GDI 采集（`PER_MONITOR_AWARE_V2` 与 HDR 回退）与专用 UI 线程 Win32 `ViewerWindow`（压缩包顶层仅暴露 `Lighthop.exe`，界面与核心守护进程置于 `runtime/`），在 macOS 默认启用串行队列 ScreenCaptureKit 采集、VideoToolbox H.264 编解码与 Retina 缩放 Metal `ViewerWindow`（守护进程主线程泵送 AppKit/RunLoop）。无头 Linux 构建默认关闭 `LIGHTHOP_ENABLE_X11`，`LIGHTHOP_CONTROLLER_ONLY=ON` 始终裁剪被控端。启动器通过 `--until-stdin-closes` 将核心生命周期绑定到自身，并将独立的回环 IPC 端点交给界面。

`server.configure` 的 `desktop: true` 启用桌面会话，须显式提供 `canHost: true` 才允许共享。`engine.status` 与 `permissions.status` 返回结构化被控能力与权限字段（编译期 `hostSupported`、`canShareDesktop`、`screenCaptureOk`、`accessibilityOk`、`screenCaptureRestartRequired`），`permissions.open_settings` 在 macOS 打开对应隐私设置面板。`devices.set_host_enabled` 更新当前设备的注册信息，关闭时先拒绝新连接并断开当前会话。`devices.rename` 更新显示名称，保持设备 ID 和密钥不变。

建立会话时，核心将直连候选按「同网段物理/隧道网卡 → 其余私网/CGNAT → 公网 STUN → 链路本地/回环」四级排序（支持 IPv6 / NAT64），并由被控端同步发送 RFC 5389 STUN 探针打通系统状态防火墙；主控端依次尝试局域网直连、公网 P2P、UDP 中继与按需绑定的 WSS 中继，选择「仅 P2P 直连」时跳过中继。P2P 探测使用 `1173B` MTU 探针、连续 2 次确认与指数退避防止抖动与 MTU 黑洞；中继绑定使用追加 `96B` Ed25519 签名的 `BindProof`（`166B` 公共 / `72+tLen+96` 私有）。

信令应答后，被控端分别等待握手首包和 `kInnerSessionReady`，每段最多等待 3.5 秒。首包通过验证后进入第二段，重复首包不会延长等待时间。被控端握手超时在 `signal.bye` 附带 `reason: "handshake_timeout"`，主控端据此归一返回 `LH_ERR_TIMEOUT`；主控端等待信令应答超时、收到其他 `signal.bye` 或任一端在应答后建立会话失败时，立即取消挂起握手并通知服务端释放对应会话的主机占用。

正常断开时，核心通过加密数据通道发送无载荷的 `kInnerSessionEnd`，并在信令连接可用时发送 `signal.bye`。接收端结束对应会话并释放输入。连续约 30 秒未收到对端的有效数据包（包括心跳）时也会结束会话。

直连超时后，核心按需重建 UDP 中继或异步拉起/重连 WSS 中继，只有在原路径仍然超时且收到对端匹配的 `PATH_RESPONSE` 时才切换至低优先级路径；`probed_udp_on_wss_timeout_` 防止 WSS 超时重绑抢回正在恢复的 UDP 中继槽位。使用中继期间持续多候选并行探测直连并在双向加密验证通过后于原会话内热切回 `P2P`。

重新绑定私有中继时，两端检查各自票据的 `exp_ms`。票据已过期、剩余有效期不足两秒或被中继拒绝时，客户端用原会话、设备对、中继和角色向控制服务端异步申请新票据。每端同时只发起一次申请，失败后按两秒的重新绑定间隔重试，直连恢复或会话结束后停止重试。正常直连和已在转发的中继无需定时续签。

会话内控制输入、移动合并事件与剪贴板统一经 `PriorityMux`（`kInnerMuxFrame = 0x19`、`next_wakeup_ms()`、`kMaxReliableChunkBytes = 1100`、`kMaxOooWindow = 256`）复用：`ControlInput` 与 `BulkClipboard` 走可靠通道，`UnreliableMotion` 合并高频指针位移。视频分片（`VideoFragmenter` 上限 `2048` 片，`VideoReassembler` 支持回绕安全帧跟踪）丢包支持选择性 `kInnerVideoNack`（`0x1A`）与立即 PLI 关键帧请求。桌面端会话（含 Linux X11 `x11_clipboard.cpp`）每 500ms 轮询系统剪贴板并经 `BulkClipboard` 双向同步，落盘后通过 `mark_host_applied` 抑制回环；`session.send_clipboard` 的去重记录和未完成分块随会话释放，本机发送失败后可重试相同文本。

`devices.list` 和 `devices.connect` 先用当前登录会话请求设备列表。如果本机已关闭远控、服务端仍标记为可被控，核心先同步关闭状态。同步此变更、信令 WebSocket 已断开或服务端未将本机列为在线时，核心用原设备身份重建连接。新连接发送 `ping`，收到服务端的 `pong`、在线状态或连接请求后才确认上线，再读取最新列表。刷新不会开启远控。

Linux X11、macOS 与 Windows 被控端采集桌面并叠加光标，按比例限制在 `1920 × 1080` 以内输出 H.264 4:2:0（编解码器校验上限 `3840 × 2160`）。办公与高帧率模式的目标上限分别为 15 和 30 fps，静止画面降低发送频率。桌面主控在原生窗口等比显示，Esc 解除相对鼠标锁定，窗口失焦时释放按键。移动端使用 `lh_engine_set_video_sink` 接收完整访问单元，解绑会等待当前回调退出。

视频和指针使用端到端加密的内层消息，外层遵循 [Wire v1](../protocol/README.md)。视频请求携带档位和关键帧标志各一字节。视频分片在 `VideoFragmenter` 输出前附加两个大端 16 位宽高值。指针载荷为一个动作字节和两个大端 16 位参数，坐标和按键约定见 [C ABI](include/lighthop_core.h)。主控挂载显示组件时周期请求画面，被控端超过 3 秒未收到请求便停止采集。

被控端在连接应答中声明 `key_tap: true` 时，主控将一次虚拟按键编码为一条 `kInnerKeyTap` 消息，载荷使用按下状态的 `KeyEvent`。被控端在同一次处理中按下按键，再松开按键和修饰键。对端未声明该能力时，主控核心连续发送按下和松开两条 `kInnerKeyEvent`。

远控窗口按住键鼠或 Android 长按拖动时，主控周期发送 `kInnerInputHold`。载荷为一字节鼠标按键掩码，后接按升序排列的 16 位大端 HID 键码。仅当按住的键鼠集合非空且与被控端记录完全相同时，才更新输入心跳。确认消息不会产生按键事件。输入超时、重置或断开时释放全部按键。

## 内部组件

- `include/lighthop/crypto.hpp`、`src/crypto.cpp`、`include/lighthop/keystore.hpp`、`src/keystore.cpp`：`libsodium` AEAD（iOS 交叉编译走 Apple `arc4random_buf`）、Ed25519 密钥对、TOFU 钉扎与 `"LHS2"` 头 + `kind:name` AAD 加密本地存储（POSIX `lstat`/`0700`、macOS Keychain `SecItemUpdate` 与 Windows 受保护 DACL 均 fail-closed；Windows 用户级 DPAPI 不可用时回退至绑定当前用户 SID 附加熵的 `CRYPTPROTECT_LOCAL_MACHINE`）。
- `include/lighthop/e2ee.hpp`、`src/e2ee.cpp`：线程安全端到端加密握手（`lh-hs1-v2`/`lh-hs2-v2` 转录绑定 `ctrl_pk`、`host_pk`、`sig_c`、`sig_h`，不绑定 `server_origin`；X25519 低阶点与公钥失配校验前置至 TOFU 前）、密钥重协商与 4096-bit 防重放窗口。
- `include/lighthop/control_client.hpp`、`src/control_client.cpp`、`src/control_runtime.{hpp,cpp}`、`src/http_ws.cpp`：无头控制面客户端、在线信令运行时，以及非阻塞 TLS HTTP/WS（无环锁序 `read_mu_ -> write_mu_ -> io_mu_ -> shutdown_mu_` 与严格 RFC 3986 / HTTP framing / WS 校验）。
- `src/rpc_dispatcher.{hpp,cpp}`、`src/desktop_stream.{hpp,cpp}`、`src/ipc_json.hpp`：IPC 快车道/异步队列分发器、严格 UTF-8 JSON 解析（含 Android NDK/Apple libc++ 浮点 `from_chars` 回退），以及桌面视频流采集、NACK/PLI 与渲染协调。
- `include/lighthop/transport.hpp`、`src/transport.cpp`、`include/lighthop/stun.hpp`、`src/stun.cpp`：P2P UDP 打洞（IPv6/NAT64、`1173B` MTU 探针、2 次确认与指数退避）、Ed25519 签名 `BindProof` 与盲中继（UDP/WSS）无缝热迁移。
- `include/lighthop/mux.hpp`、`src/mux.cpp`、`include/lighthop/input_ledger.hpp`、`src/input_ledger.cpp`、`include/lighthop/clipboard_sync.hpp`、`src/clipboard_sync.cpp`：优先级多路复用、反卡键账本与纯文本剪贴板同步。
- `include/lighthop/audio_codec.hpp`、`src/audio_codec.cpp`、`include/lighthop/av_pipeline.hpp`、`src/av_pipeline.cpp`：`libopus` 48kHz `OPUS_APPLICATION_AUDIO` + Float32 + `decode_plc`/`decode_plc_float` 编解码基础（`OPUS_DISABLE_INTRINSICS` 仅在 `if(IOS OR ANDROID)` 启用）与音画同步双档位（`LH_PROFILE_OFFICE` / `LH_PROFILE_GAMING`）。
- `include/lighthop/platform.hpp`、`src/platform/`：Linux X11（OpenH264/libyuv/`x11_clipboard.cpp`）、macOS（ScreenCaptureKit / VideoToolbox / Metal `ViewerWindow` / CGEvent / Mach-O 启动器）与 Windows（DXGI/GDI 抓屏、MediaFoundation H.264、Win32 双缓冲 `ViewerWindow` / `WM_INPUT` 与 `Lighthop.exe` 启动器）适配器；`LIGHTHOP_CONTROLLER_ONLY=ON` 时裁剪全部被控端实现。
- `src/ipc_server.cpp`、`src/ipc_daemon.cpp`：跨平台非阻塞 `poll`/`WSAPoll` RFC 6455 WebSocket 鉴权 IPC 服务与独立守护进程。
- `include/lighthop/wire.hpp`、`src/wire.cpp`：Wire v1 头部编解码、整帧校验与同端口 STUN 分流。

## 构建与测试

```sh
cmake -S core -B build/core -DCMAKE_BUILD_TYPE=Release
cmake --build build/core --config Release
ctest --test-dir build/core -C Release --output-on-failure --no-tests=error
```

各平台测试入口由 [CMakeLists.txt](CMakeLists.txt) 定义。启用 X11 时，`linux_desktop_test` 在 Xvfb 中验证采集、编解码、输入和窗口。桌面包构建与跨进程回归命令见 [docs/development.md](../docs/development.md)。
