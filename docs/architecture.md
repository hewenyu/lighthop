# Lighthop 架构总览

本文档描述 Lighthop 的组件边界、平台角色、连接路径与技术栈分工。决策理由与被放弃方案见 [.agents/notes/](../.agents/notes/README.md)。

## 组件与技术栈

| 组件 | 职责 | 技术栈 | 部署位置 |
|---|---|---|---|
| 客户端核心 | 交互式画面采集与 H.264 编解码、`libopus` 48kHz 编解码基础、输入注入、端到端加密、P2P 打洞、中继隧道与原生渲染边界 | C++20，纯 C ABI v1（[core/README.md](../core/README.md)） | 各终端本地 |
| 客户端界面 | 跨平台交互界面、设备列表管理、桌面与移动端操控模式切换、连接路径与画质模式控制 | [NSH (Native Shell)](https://github.com/longbridge/nsh) 纯 TSX 桌面控制面（[app/README.md](../app/README.md)），零业务 Rust | 各终端本地 |
| 控制服务端（`Server`） | 账号认证、设备注册、在线状态同步、节点信令与中继目录分发 | Go（[internal/server/README.md](../internal/server/README.md)、`cmd/lighthop-server`） | 私有化自托管 |
| 独立中继节点（`Relay`） | P2P 不可达时对端到端加密密文执行盲转发 | Go（`internal/relay`、`cmd/lighthop-relay`） | 公共中继或私有化自建 |

## 平台角色

| 平台 | 主控端 | 被控端 | 平台专属边界 |
|---|---|---|---|
| Windows | 支持 | 支持 | 交互式桌面共享：DXGI/GDI 采集、MediaFoundation H.264、Win32 `ViewerWindow` 与 `Lighthop.exe` 启动器 |
| macOS | 支持 | 支持 | 交互式桌面共享：ScreenCaptureKit、VideoToolbox/Metal `ViewerWindow`、显式 TCC 权限引导与 Mach-O 启动器 |
| Linux | 支持 | 支持 | X11 桌面构建，用户在当前图形会话内主动授权共享 |
| iOS | 支持 | 不支持 | 触控板指针模式与触屏直点模式切换 |
| Android | 支持 | 不支持 | MediaCodec 解码视频，支持触控板、直点、缩放和组合键 |

## 连接与数据流

`Server` 负责认证、设备发现与信令协调。主控端和被控端通过信令交换多网卡与 STUN 候选地址，由客户端核心按局域网直连优先策略自动择路；直连受限且策略允许时，`Relay` 盲转发密文，直连恢复后自动切回。

客户端核心将控制服务请求与本机 IPC 收发分开处理。会话期间由两端核心验证备用路径，剪贴板同步状态随连接结束而释放。具体行为见[桌面会话](../core/README.md#桌面会话)。

```mermaid
flowchart LR
  Ctrl["主控端 (C++ Core + NSH)"]
  Host["被控端 (C++ Core + NSH)"]
  Server["控制服务端 Server (Go)"]
  Relay["独立中继节点 Relay (Go)"]

  Ctrl <-- "认证 / 设备列表 / 信令" --> Server
  Host <-- "认证 / 在线状态 / 信令" --> Server
  Ctrl <-- "优先：P2P 直连 (E2EE)" --> Host
  Ctrl -. "兜底：密文盲转发 (E2EE)" .-> Relay
  Relay -. "兜底：密文盲转发 (E2EE)" .-> Host
```

## 核心边界与约束

- **端到端加密边界**：会话密钥仅在主控端与被控端协商与持有；无论接入公共还是私有 `Relay`，中继节点只能看到并转发加密密文，无法解密画面、音频、输入事件或剪贴板内容。
- **控制与中继独立部署**：`Server` 不承载媒体数据面流量，可独立扩缩容与自托管；`Relay` 可独立增删并支持公共与私有节点共存。
- **私有中继授权**：主控端和被控端分别向 `Server` 申请短期票据，`Relay` 在绑定时离线验票。长时间直连后需要重新绑定时，客户端按需[续签票据](../core/README.md#桌面会话)。
- **媒体与输入**：NSH 负责会话控制与状态展示。Linux、Windows、macOS 与 Android 的 H.264 画面在原生组件与核心之间传递，指针和键盘事件沿加密会话返回被控端。平台能力见 [core/README.md](../core/README.md) 和 [mobile/README.md](../mobile/README.md)。
- **免设备码直连**：主控端通过自托管 `Server` 获取个人名下在线设备列表后直接发起连接，不依赖临时设备码配对。

## 工程模块与协议边界

- **外层盲路由帧**：`protocol/` 定义固定 32 字节大端头部 `WireHeaderV1`、整帧 1200 字节上限与同端口 RFC 5389 STUN 分流规则；Go `internal/wire` 与 C++ `lighthop::wire` 对称实现并共同读取 [protocol/wire-v1-vectors.json](../protocol/wire-v1-vectors.json)，契约见 [protocol/README.md](../protocol/README.md)。
- **C++ 核心与前端**：`core/` 静态集成 `libsodium`（加密与随机数）与 `libopus`（低延迟音频编解码基础），通过 `core/include/lighthop_core.h` 暴露纯 C ABI v1（单引擎 `lh_engine_t`、原子 `VideoSink` 回调排空栅栏、`lh_engine_request_keyframe` 与 `127.0.0.1` 鉴权 WebSocket IPC 快车道分发）；`app/` 以纯 TSX NSH 承载控制面，通过 `SessionBridge` 经 `Authorization: Bearer` 仅连接 `ws://127.0.0.1:<port>/ipc`，不包含业务 Rust。
- **Go 独立部署单元**：`internal/server`（双数据库 SQLite/PostgreSQL 存储、Argon2id 鉴权、设备持钥注册、CAS 在线状态机、信令与无状态签票，见 [internal/server/README.md](../internal/server/README.md)）与 `internal/relay`（公共零放大 `BIND_COOKIE`、私有离线验票与 `WSS` 兜底，见 [internal/relay/README.md](../internal/relay/README.md)）双向依赖隔离，`internal/relay` 禁止引入 `database/sql`、SQL 驱动与 `argon2`，`internal/wire` 不依赖二者。
- **许可证与依赖**：仓库自有文件统一 `SPDX-License-Identifier: LicenseRef-MITNC-1.0`；第三方依赖登记于 [dependency-licenses.json](../scripts/governance/dependency-licenses.json) 允许宽松 SPDX 白名单。

## 部署与运维手册

- [在 Linux 与 Android 之间连接桌面](cookbook/linux-android.md)
- [部署 `lighthop-server` 控制服务端](cookbook/deploy-server.md)
- [部署 `lighthop-relay` 独立盲转发中继](cookbook/deploy-relay.md)

## 相关决策记录

- [控制面与盲转发中继解耦及 P2P 优先连接架构](../.agents/notes/implemented/architecture/2026-12-23-decoupled-control-plane-and-blind-e2ee-relay.md)
- [纯 TSX NSH 控制面与 C++20 核心边界](../.agents/notes/implemented/architecture/2026-12-23-pure-tsx-nsh-and-cpp-core-boundary.md)
- [固定 32 字节外层线协议头部与同端口 STUN 分流](../.agents/notes/implemented/architecture/2026-12-23-fixed-32b-outer-wire-header-and-stun-demux.md)
- [桌面回环鉴权 WebSocket IPC 与代际回调排空栅栏](../.agents/notes/implemented/architecture/2026-12-23-loopback-websocket-ipc-and-callback-drain-barrier.md)
- [双数据库存储、Argon2id 鉴权与本地即时吊销通道](../.agents/notes/implemented/architecture/2026-12-23-dual-driver-storage-argon2id-auth-and-instant-revocation.md)
- [优先级多路复用、音画同步与反卡键输入账本](../.agents/notes/implemented/architecture/2026-12-25-priority-mux-av-sync-and-anti-stuck-input.md)
- [移动端主控专用薄宿主与二进制隔离门禁](../.agents/notes/implemented/architecture/2026-12-25-mobile-controller-only-embed-hosts.md)
- [Windows 与 macOS 原生桌面串流及 Kiln 全平台打包流水线](../.agents/notes/implemented/architecture/2026-12-27-windows-and-macos-native-desktop-streaming-and-kiln-packaging.md)
- [多架构 Distroless 角色容器镜像与 Kiln BuildKit 发布](../.agents/notes/implemented/architecture/2026-12-27-multi-arch-distroless-docker-role-image-and-kiln-buildkit-publish.md)
- [统一单轨会话数据流与控制面状态机加固](../.agents/notes/implemented/simplification/2026-12-27-unified-session-dataflow-and-control-state-hardening.md)
- [低延迟 Opus 音频管线与自适应分数重采样设计（提案）](../.agents/notes/proposed/feature/2026-12-27-low-latency-opus-audio-pipeline-and-clock-drift-design.md)
