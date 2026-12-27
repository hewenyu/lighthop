# core — C++20 客户端核心与纯 C ABI v1

`core` 以静态库 `lighthop_core` 与守护进程 `lighthop_ipc_daemon` 提供客户端底层能力。外部调用方只依赖 `include/lighthop_core.h` 的纯 C ABI；线协议实现位于 `include/lighthop/wire.hpp` 与 `src/wire.cpp`，与 Go `internal/wire` 对称并共同读取 [protocol/wire-v1-vectors.json](../protocol/wire-v1-vectors.json)。

## 静态依赖（`cmake/dependencies.cmake`）

- `libsodium`（`1.0.23`，`ISC`）：提供 ChaCha20-Poly1305-IETF AEAD、随机熵源、常量时间比较（`sodium_memcmp`）与敏感内存清零（`sodium_memzero`）；通过 `sodium_init() >= 0` 保证多次引擎创建幂等。
- `opus`（`1.6.1`，`BSD-3-Clause`）：提供 48kHz 低延迟单/双声道 PCM 编解码。
- 依赖源 URL 与 SHA-256 校验固定于 `cmake/dependencies.cmake` 的 `URL_HASH`，依赖 URL 与 SPDX 许可台账登记于 [dependency-licenses.json](../scripts/governance/dependency-licenses.json)，第三方头文件以 `SYSTEM` 隔离，不混入主工程告警选项。

## C ABI v1（`include/lighthop_core.h`）

- 头文件仅依赖 `<stdint.h>`，可由 C11 翻译单元直接包含并链接；所有符号使用 `extern "C"`，异常在 ABI 边界内转换为错误码。
- `LH_ABI_VERSION` 为 `1u`，`LH_INVALID_HANDLE` 为 `(lh_handle_t)0`；`lh_handle_t` 编码 `(generation << 32) | slot`。
- 错误码与事件编号以 [lighthop_core.h](include/lighthop_core.h) 为准。
- 会话生命周期接口（`lh_session_*`）提供状态机（`STOPPED` / `STARTING` / `RUNNING` / `STOPPING`）、桌面原生窗口钩子（`lh_window_callbacks_t`，含 `struct_size` 与 `abi_version` 校验、`on_open` 失败回滚与配对 `on_close`）与回调排空栅栏：所有用户回调均在不持有引擎锁和会话锁时执行；`lh_session_destroy` 与 `lh_session_set_event_callback` 同步排空在途回调后才释放槽位或返回；在同引擎回调线程内重入销毁、解绑或停止接口立即返回 `LH_ERR_WOULD_DEADLOCK`。
- 本机 IPC 接口（`lh_ipc_start` / `lh_ipc_stop`）仅监听 `127.0.0.1:0`（Windows 启用 `SO_EXCLUSIVEADDRUSE`），端点文件原子落盘（POSIX `0600` 且拒绝符号链接，Windows 受保护用户专属 DACL）。仅接受路径 `GET /ipc HTTP/1.1`、精确 `Host: 127.0.0.1:<port>` 与单行常量时间校验的 `Authorization: Bearer <64-hex>`；无条件拒绝携带 `Origin` 或 `Sec-Fetch-*` 的请求、未掩码客户端帧及超 `64 KiB` 消息，并在 `2000ms` 内踢出未完成握手的连接。

## 桌面会话

登录、设备查询与连接等控制请求在有界队列中串行执行。IPC 收发线程可同时响应 `engine.status` 和输入请求。回复按连接和请求 ID 配对，可能与请求顺序不同。连接关闭时清除该连接的排队请求，丢弃迟到回复。

完整桌面包在 Linux 使用 `LIGHTHOP_ENABLE_X11=ON`，在 Windows 默认启用 MediaFoundation H.264 编解码、DXGI/GDI 采集与原生 Win32 `ViewerWindow`（压缩包顶层仅暴露 `Lighthop.exe`，界面与核心守护进程置于 `runtime/`），在 macOS 默认启用 ScreenCaptureKit 采集、VideoToolbox H.264 编解码与 Metal `ViewerWindow`（守护进程主线程泵送 AppKit/RunLoop）。可选的 Linux X11 适配器动态链接系统 Xlib、XTest、Xfixes、OpenH264 和 libyuv。无头 Linux 构建默认关闭 `LIGHTHOP_ENABLE_X11`，`LIGHTHOP_CONTROLLER_ONLY=ON` 始终裁剪被控端。启动器通过 `--until-stdin-closes` 将核心生命周期绑定到自身，并将独立的回环 IPC 端点交给界面。

`server.configure` 的 `desktop: true` 启用桌面会话，须显式提供 `canHost: true` 才允许共享。`engine.status` 与 `permissions.status` 返回结构化被控能力与权限字段（`hostSupported`、`canShareDesktop`、`screenCaptureOk`、`accessibilityOk`、`screenCaptureRestartRequired`），`permissions.open_settings` 在 macOS 打开对应隐私设置面板。`devices.set_host_enabled` 更新当前设备的注册信息，关闭时先拒绝新连接并断开当前会话。`devices.rename` 更新显示名称，保持设备 ID 和密钥不变。

建立会话时，核心将直连候选按「同网段物理/隧道网卡 → 其余私网/CGNAT → 公网 STUN → 链路本地/回环」四级排序，并由被控端同步发送 RFC 5389 STUN 探针打通系统状态防火墙；主控端依次尝试局域网直连、公网 P2P、UDP 中继与按需绑定的 WSS 中继，选择「仅 P2P 直连」时跳过中继。

信令应答后，被控端分别等待握手首包和 `kInnerSessionReady`，每段最多等待 3.5 秒。首包通过验证后进入第二段，重复首包不会延长等待时间。主控端等待信令应答超时，或任一端在应答后建立会话失败时，仍在线的一端通过 `signal.bye` 通知服务端释放对应会话的主机占用。

正常断开时，核心通过加密数据通道发送无载荷的 `kInnerSessionEnd`，并在信令连接可用时发送 `signal.bye`。接收端结束对应会话并释放输入。连续约 30 秒未收到对端的有效数据包（包括心跳）时也会结束会话。

直连超时后，核心按需重建 UDP 中继或异步拉起/重连 WSS 中继，只有在原路径仍然超时且收到对端匹配的 `PATH_RESPONSE` 时才切换至低优先级路径；使用中继期间持续多候选并行探测直连并在双向加密验证通过后于原会话内热切回 `P2P`。

重新绑定私有中继时，两端检查各自票据的 `exp_ms`。票据已过期、剩余有效期不足两秒或被中继拒绝时，客户端用原会话、设备对、中继和角色向控制服务端异步申请新票据。每端同时只发起一次申请，失败后按两秒的重新绑定间隔重试，直连恢复或会话结束后停止重试。正常直连和已在转发的中继无需定时续签。

`session.send_clipboard` 的去重记录和未完成分块只属于当前远控会话。`sent: true` 表示所有分块均已交给本机传输层，对端完成重组后发出 `clipboard.received`。同一会话内跳过重复文本时返回 `sent: false`，本机发送失败后可重试相同文本。

`devices.list` 和 `devices.connect` 先用当前登录会话请求设备列表。如果本机已关闭远控、服务端仍标记为可被控，核心先同步关闭状态。同步此变更、信令 WebSocket 已断开或服务端未将本机列为在线时，核心用原设备身份重建连接。新连接发送 `ping`，收到服务端的 `pong`、在线状态或连接请求后才确认上线，再读取最新列表。刷新不会开启远控。

X11 被控端采集根窗口并叠加光标，按比例限制在 1600 × 900 以内，输出 H.264 4:2:0。办公与高帧率模式的目标上限分别为 15 和 30 fps，静止画面降低发送频率。Linux 主控在独立 X11 窗口等比显示，Esc 解除相对鼠标锁定，窗口失焦时释放按键。移动端使用 `lh_engine_set_video_sink` 接收完整访问单元，解绑会等待当前回调退出。

视频和指针使用端到端加密的内层消息，外层遵循 [Wire v1](../protocol/README.md)。视频请求携带档位和关键帧标志各一字节。视频分片在 `VideoFragmenter` 输出前附加两个大端 16 位宽高值。指针载荷为一个动作字节和两个大端 16 位参数，坐标和按键约定见 [C ABI](include/lighthop_core.h)。主控挂载显示组件时周期请求画面，被控端超过 3 秒未收到请求便停止采集。

被控端在连接应答中声明 `key_tap: true` 时，主控将一次虚拟按键编码为一条 `kInnerKeyTap` 消息，载荷使用按下状态的 `KeyEvent`。被控端在同一次处理中按下按键，再松开按键和修饰键。对端未声明该能力时，主控核心连续发送按下和松开两条 `kInnerKeyEvent`。

X11 远控窗口按住键鼠或 Android 长按拖动时，主控周期发送 `kInnerInputHold`。载荷为一字节鼠标按键掩码，后接按升序排列的 16 位大端 HID 键码。仅当按住的键鼠集合非空且与被控端记录完全相同时，才更新输入心跳。确认消息不会产生按键事件。输入超时、重置或断开时释放全部按键。

## 内部组件

- `include/lighthop/handle_table.hpp`：线程安全代际句柄表 `HandleTable<T>`；会话槽位存放堆分配 `std::shared_ptr<SessionControl>`，避免扩容悬垂。
- `include/lighthop/crypto.hpp`、`src/crypto.cpp`、`include/lighthop/keystore.hpp`、`src/keystore.cpp`：`libsodium` AEAD、Ed25519 密钥对、TOFU 钉扎与加密本地存储（支持平台主密钥封装回调、macOS Keychain 与 Windows DPAPI）。
- `include/lighthop/e2ee.hpp`、`src/e2ee.cpp`：线程安全端到端加密握手、密钥重协商与 4096-bit 防重放窗口。
- `include/lighthop/control_client.hpp`、`src/control_client.cpp`、`src/control_runtime.{hpp,cpp}`：无头控制面客户端、在线信令运行时（含 STUN/本地候选协商与 `signal.candidate`）及引擎内会话控制。
- `include/lighthop/transport.hpp`、`src/transport.cpp`、`include/lighthop/stun.hpp`、`src/stun.cpp`：P2P UDP 打洞与盲中继（UDP/WSS）无缝热迁移。
- `include/lighthop/mux.hpp`、`src/mux.cpp`、`include/lighthop/input_ledger.hpp`、`src/input_ledger.cpp`、`include/lighthop/clipboard_sync.hpp`、`src/clipboard_sync.cpp`、`include/lighthop/mobile_touch.hpp`、`src/mobile_touch.cpp`：优先级多路复用、反卡键账本、纯文本剪贴板同步与移动端触控状态机。
- `include/lighthop/audio_codec.hpp`、`src/audio_codec.cpp`、`include/lighthop/av_pipeline.hpp`、`src/av_pipeline.cpp`：`libopus` 48kHz 编解码与音画同步双档位（`LH_PROFILE_OFFICE` / `LH_PROFILE_GAMING`）。
- `include/lighthop/platform.hpp`、`src/platform/`：macOS（ScreenCaptureKit / VideoToolbox / Metal `ViewerWindow` / CGEvent / Launchd / Mach-O 启动器）与 Windows（DXGI 抓屏与 GDI 回退、MediaFoundation H.264 编解码、WASAPI 回环、GDI `StretchDIBits` `ViewerWindow`、Session 0 Named Pipe 与原生 `Lighthop.exe` 启动器）适配器；`LIGHTHOP_CONTROLLER_ONLY=ON` 时裁剪全部被控端实现。
- `src/ipc_server.cpp`、`src/ipc_daemon.cpp`：跨平台非阻塞 `poll`/`WSAPoll` RFC 6455 WebSocket 鉴权 IPC 服务与独立守护进程。
- `include/lighthop/wire.hpp`、`src/wire.cpp`：Wire v1 头部编解码、整帧校验与同端口 STUN 分流。

## 构建与测试

```sh
cmake -S core -B build/core -DCMAKE_BUILD_TYPE=Release
cmake --build build/core --config Release
ctest --test-dir build/core -C Release --output-on-failure --no-tests=error
```

各平台测试入口由 [CMakeLists.txt](CMakeLists.txt) 定义。启用 X11 时，`linux_desktop_test` 在 Xvfb 中验证采集、编解码、输入和窗口。桌面包构建与跨进程回归命令见 [docs/development.md](../docs/development.md)。
