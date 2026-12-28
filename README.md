# Lighthop

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](./LICENSE)

**Lighthop** 是一个兼顾高画质与超低延迟的跨平台远程桌面与串流工具，面向远程办公写代码的文字清晰度与游戏娱乐的高帧率音画同步。

控制服务端管理账号和设备。两台设备在同一局域网时，Lighthop 默认按局域网直连、公网 P2P、UDP 中继、WSS 中继顺序自动择路。直连受限时由公共或自建中继转发端到端加密的数据，直连恢复后会话内自动切回。

直连中断后，客户端会尝试恢复中继绑定，按需续签过期的私有中继票据，收到对端探测应答后才显示中继路径。断开重连后可以再次发送相同的剪贴板文本。详见[桌面会话](core/README.md#桌面会话)。

## 连接 Linux 桌面

[构建 Linux 客户端和 Android APK，完成第一次连接](docs/cookbook/linux-android.md)。在原生 X11 桌面上登录并开启远控。用同一账号登录手机或另一台 Linux，等设备同步完成，再点主机旁的「连接」。首次连接可能需要几秒钟。若提示「无法连接目标设备」，刷新列表，待主机恢复「在线」后重试。

Android 在直连、UDP 中继和 WebSocket 中继下都可以用触控板移动鼠标，或切换到「触屏直点」。双指放大后可以平移画面，长按可拖动，停顿时继续按住，抬手即松开。切换系统深浅色主题时保留当前会话。

控制服务暂停期间，已建立的会话仍可传输画面、操作桌面或断开。在 Linux 关闭共享会立即断开会话，界面会确认「本机已关闭远控」。服务恢复后，先在 Linux 刷新设备列表，同步关闭状态。等主机重新上线，再在手机上刷新。

<p align="center">
  <img src="docs/images/linux-login.png" width="68%" alt="Linux 桌面的登录页与远控授权选项">
  <img src="docs/images/android-devices.png" width="26%" alt="Android 设备首页，两台 Linux 主机可连接">
</p>

[Linux 深色界面](docs/images/linux-devices.png) · [Android 横屏操控](docs/images/android-landscape.png) · [Android 后台恢复验证](mobile/README.md#构建与隔离验证)

## 产品目标与平台角色

- **P2P 优先 + 盲中继兜底**：打洞直连优先；中继节点（`Relay`）与控制服务端（`Server`）独立部署，公共与私有中继仅盲转发端到端加密密文。
- **私有化控制面**：自托管 `Server` 管理个人账号与在线设备列表，支持免设备码直连。
- **跨平台角色**：Linux（X11）、Windows 与 macOS 支持交互式桌面主控端与被控端（含纯文本剪贴板双向同步）；iOS / Android 仅支持主控端（触控板指针模式与触屏直点模式切换）。
- **办公与娱乐兼顾**：面向清晰文字显示、高帧率低延迟画面与纯文本剪贴板同步，并在 `core/` 内保留 `libopus` 48kHz `OPUS_APPLICATION_AUDIO` + Float32 + PLC 编解码基础以供后续音频管线接入。

## 仓库模块

- **外层盲路由线协议（`protocol/`、`internal/wire`）**：固定 32 字节大端 `WireHeaderV1`、1200 字节整帧上限、同端口 STUN 分流及 Go / C++ 共享测试向量（[protocol/README.md](protocol/README.md)）。
- **C++20 客户端核心（`core/`）**：静态库 `lighthop_core` 与守护进程 `lighthop_ipc_daemon`，覆盖 `"LHS2"` 密钥封装、`lh-hs1-v2`/`lh-hs2-v2` E2EE 握手/TOFU/重协商、4096-bit 防重放、P2P 打洞与签名 `BindProof` 盲中继热迁移、多路复用、反卡键账本、纯文本剪贴板同步、音画同步双档位、非阻塞 TLS HTTP/WS、Linux/macOS/Windows 原生平台适配器与 `LIGHTHOP_CONTROLLER_ONLY` 裁剪（[core/README.md](core/README.md)）。
- **控制服务端 & 独立中继节点（`cmd/lighthop-server`、`cmd/lighthop-relay`）**：两个双向依赖隔离的 Go 独立入口；`lighthop-server` 提供 SQLite 读写分离 / PostgreSQL 双库持久化、Argon2id 鉴权、设备持钥注册、CAS 在线状态机、fail-closed TLS 热重载、信令与无状态签票（[internal/server/README.md](internal/server/README.md)）；`lighthop-relay` 提供公共零放大与私有离线验票双模式、Ed25519 槽位证明钉扎与 WSS 兜底（[internal/relay/README.md](internal/relay/README.md)）。
- **纯 TSX NSH 控制面与移动端薄宿主（`app/`、`mobile/`）**：基于 [NSH (Native Shell)](https://github.com/longbridge/nsh) 的纯 TSX 界面（含 `sessionSync.ts` 单调序列与域 epoch 守卫），支持自适应深浅色主题、桌面会话状态、移动端触控和虚拟键盘组合键。iOS 和 Android 使用主控专用薄宿主，零业务 Rust（[app/README.md](app/README.md)、[mobile/README.md](mobile/README.md)）。
- **工程治理与端到端门禁（`scripts/`）**：文档预算、决策笔记、相对链接、变更面、模块隔离/零 Rust/依赖与许可证台账门禁，以及桌面 IPC、独立 X11 会话回归、全链路故障安全 E2E 与移动端 `--defined-only` 符号及采集权限隔离审计。

## 开发与部署

官方多架构容器镜像（`linux/amd64`、`linux/arm64`）发布于 Docker Hub [`hewenyulucky/lighthop`](https://hub.docker.com/r/hewenyulucky/lighthop)，同一镜像按启动角色分别运行独立的控制服务端或盲转发中继，与 GitHub Release 多平台二进制保持相同版本号：

```sh
# 使用 Docker Compose（支持单部署 Server、单部署 Relay、同机或跨机部署）
cd deploy
cp server.json.example server.json
cp relay.json.example relay.json
docker compose up -d

# 或直接通过 docker run 启动指定角色
docker run -d --name lighthop-server --restart unless-stopped \
  -p 8443:8443/tcp \
  -v "$PWD/server.json:/etc/lighthop/server.json:ro" \
  -v lighthop-server-data:/var/lib/lighthop \
  hewenyulucky/lighthop:latest server serve --config /etc/lighthop/server.json

docker run -d --name lighthop-relay --restart unless-stopped \
  -p 9443:9443/tcp -p 9444:9444/udp \
  -v "$PWD/relay.json:/etc/lighthop/relay.json:ro" \
  hewenyulucky/lighthop:latest relay serve --config /etc/lighthop/relay.json
```

环境依赖、构建与测试命令见 [docs/development.md](docs/development.md)；组件边界见 [docs/architecture.md](docs/architecture.md)；完整 Docker / 二进制部署、升级、备份与回滚指南见 [deploy-server.md](docs/cookbook/deploy-server.md) 与 [deploy-relay.md](docs/cookbook/deploy-relay.md)。

## 许可证 (License)

本项目采用 **[MIT + NO CLAUDE License (`MITNC-1.0`)](./LICENSE)** 协议发布（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）。Linux、Windows、macOS 和 Android 构建包附带项目及所用运行库的许可声明。
