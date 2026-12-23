# Lighthop

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](./LICENSE)

**Lighthop** 是一个兼顾高画质与超低延迟的跨平台远程桌面与串流工具，面向远程办公写代码的文字清晰度与游戏娱乐的高帧率音画同步。

网络架构采用**控制面与数据中继面解耦**设计（类 Headscale + DERP）：优先 **P2P 打洞直连**，复杂网络下回退至**全程端到端加密（E2EE）的盲转发中继节点**（支持公共中继与私有化自建）。

## 产品目标与平台角色

- **P2P 优先 + 盲中继兜底**：打洞直连优先；中继节点（`Relay`）与控制服务端（`Server`）独立部署，公共与私有中继仅盲转发端到端加密密文。
- **私有化控制面**：自托管 `Server` 管理个人账号与在线设备列表，支持免设备码直连。
- **跨平台角色**：Windows / macOS 支持主控端与被控端（涵盖开机自启、锁屏远程唤醒与 Windows UAC 交互）；iOS / Android 支持主控端（触控板指针模式与触屏直点模式切换）。
- **办公与娱乐兼顾**：同时面向清晰文字显示、高帧率低延迟画面、系统音频同步与纯文本剪贴板同步。

## 仓库模块

- **外层盲路由线协议（`protocol/`、`internal/wire`）**：固定 32 字节大端 `WireHeaderV1`、1200 字节整帧上限、同端口 STUN 分流及 Go / C++ 共享测试向量（[protocol/README.md](protocol/README.md)）。
- **C++20 客户端核心（`core/`）**：静态库 `lighthop_core` 与守护进程 `lighthop_ipc_daemon`，静态集成 `libsodium` 与 `libopus`，暴露纯 C ABI v1（`core/include/lighthop_core.h`），内含代际会话回调排空栅栏、桌面 `127.0.0.1` 鉴权 WebSocket IPC 服务与 Wire v1 编解码（[core/README.md](core/README.md)）。
- **控制服务端 & 独立中继节点（`cmd/lighthop-server`、`cmd/lighthop-relay`）**：两个双向依赖隔离的 Go 独立入口；`lighthop-server` 提供 SQLite/PostgreSQL 双数据库持久化、本地账号密码鉴权 API、`serve`/`user` 管理 CLI 与本地即时吊销通道（[internal/server/README.md](internal/server/README.md)），`lighthop-relay` 保持与数据库及密码哈希栈完全隔离。
- **纯 TSX NSH 桌面控制面（`app/`）**：基于 [NSH (Native Shell)](https://github.com/longbridge/nsh) 的纯 TSX 界面、`SessionBridge` 本机鉴权 IPC 客户端与跨进程端到端验证，零业务 Rust（[app/README.md](app/README.md)）。
- **工程治理门禁（`scripts/governance/`）**：文档字数预算、决策笔记规范、Markdown 链接校验，以及模块隔离、零 Rust 与许可证台账门禁。

## 开发

环境依赖、构建与测试命令见 [docs/development.md](docs/development.md)；组件边界见 [docs/architecture.md](docs/architecture.md)。

## 许可证 (License)

本项目采用 **[MIT + NO CLAUDE License (`MITNC-1.0`)](./LICENSE)** 协议发布（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）。
