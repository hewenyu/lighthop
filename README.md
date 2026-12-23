# Lighthop

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](./LICENSE)

**Lighthop** 是一个兼顾高画质与超低延迟的跨平台远程桌面与串流工具，同时满足远程办公写代码的文字清晰度与游戏娱乐的高帧率音画同步。

网络层采用**控制面与数据中继面解耦**的设计（类 Headscale + DERP）：优先 **P2P 打洞直连**，复杂网络下自动回退至**全程端到端加密（E2EE）的盲转发中继节点**（支持接入公共中继或私有化自建）。

## 核心能力

- **P2P 优先 + 盲中继兜底**：打洞直连优先；中继节点（Relay）与控制服务端（Server）独立部署，公共与私有中继仅盲转发端到端加密密文。
- **私有化控制面**：自托管 Server 管理个人登录与在线设备列表，免设备码一键直连。
- **跨平台角色**：
  - **Windows / macOS**：主控端 + 被控端
  - **iOS / Android**：主控端（触控板指针模式与触屏直点模式切换）
- **办公与娱乐兼顾**：清晰文字显示、高帧率低延迟画面、系统音频同步与纯文本剪贴板同步。
- **无人值守**：开机自启、系统锁屏界面远程输密码唤醒、Windows UAC 提权弹窗可见可操作。

## 技术栈

- **客户端底层核心**：C++20，纯 C ABI v1（[core/README.md](core/README.md)）
- **控制服务端 & 独立中继节点**：Go（`cmd/lighthop-server`、`cmd/lighthop-relay`）
- **跨平台前端界面**：[NSH (Native Shell)](https://github.com/longbridge/nsh) 纯 TSX 桌面控制面（[app/README.md](app/README.md)），零业务 Rust
- **外层盲路由线协议**：固定 32 字节大端 `WireHeaderV1` 与同端口 STUN 分流（[protocol/README.md](protocol/README.md)）

## 开发

环境依赖与 Go / C++ CMake / NSH / 治理脚本命令见 [docs/development.md](docs/development.md)；组件边界见 [docs/architecture.md](docs/architecture.md)。

## 许可证 (License)

本项目采用 **[MIT + NO CLAUDE License (`MITNC-1.0`)](./LICENSE)** 协议发布（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）。
