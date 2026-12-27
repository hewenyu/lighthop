# Agent Note: Decoupled Go control server and blind E2EE relay over monolithic media proxy

Status: implemented

## Problem

跨平台远程桌面需兼顾 NAT 可达性、超低延迟串流与私有化隐私边界。若账号信令与媒体转发耦合，自托管服务器既要扛高额视频带宽，又会在接入第三方中继时暴露明文；若不做 P2P 直连，局域网与可穿透会话将被迫绕行中继。

## Decision

采用控制面与数据中继面解耦架构（见 [docs/architecture.md](../../../../docs/architecture.md)）：

- **控制服务端（`Server`，Go）**：私有化自托管，仅处理登录认证、设备注册、在线状态同步、信令交换、短期 `Ed25519` 票据签发与中继目录分发，不承载媒体流量。
- **独立中继节点（`Relay`，Go）**：独立部署，支持公共模式（零放大 `BIND_COOKIE`）与私有模式（离线验票）共存；仅在 P2P 失败时兜底，盲转发端到端密文，不持会话密钥、不解密音视频/输入/剪贴板。
- **客户端（C++20 核心 + 纯 TSX NSH 界面）**：主被控端直接完成 E2EE 握手并优先建立 P2P 直连；不可达或切网时无缝迁移至 `UDP Relay` 或 `WSS Relay`。

## Alternatives considered

- **依靠预绑定标记直接切换，或持续通过中继发送会话心跳。** 前者无法发现已回收的绑定，后者会在正常直连时消耗中继带宽和会话配额。两端在直连超时后按需重建 UDP 绑定，以对端的加密探测应答确认链路，保持直连时中继业务流量为零。

- **控制面与媒体中继合一。** Rejected: 个人服务器需同时负担认证与视频带宽，无法复用公共中继或独立扩缩容。
- **`Relay` 终止加密或转码合流。** Rejected: 无法安全接入公共中继，破坏 E2EE 边界并增加算力与延迟开销。
- **纯中继转发，不做 P2P 打洞。** Rejected: 局域网与可穿透会话绕行中继，恶化延迟与带宽。
- **临时设备码配对替代账号设备列表。** Rejected: 违背个人多设备无人值守一键直连场景。

## Consequences

- `cmd/lighthop-server` 与 `cmd/lighthop-relay` 独立部署；`scripts/verify-desktop-full-e2e.mjs` 在 SQLite 与 PostgreSQL 上验证 P2P 直连中继转发 `0` 字节、`UDP Relay` 无明文泄露、`Server` 重启不中断会话及 `WSS Relay` 自动回退。
- NAT 打洞、回退与 E2EE 协商均归 C++20 核心。若后续引入解包录制或多人观摩能力，须另起笔记评估。
