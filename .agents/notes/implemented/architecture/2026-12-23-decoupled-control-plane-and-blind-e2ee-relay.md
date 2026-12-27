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

- **只尝试信令首个地址或仅主控单向发包。** Rejected: 路由器常禁 NAT 回环，多网卡与系统防火墙会拦单向首包。改为「同网段 → 私网/CGNAT → STUN 公网 → 链路本地/回环」四级排序、被控端发 20 字节 STUN 探针（不改 Wire v1）及中继期多候选并发 `PATH_CHALLENGE` 恢复，保直连率与零中继字节。
- **定时续签私有票据或延长有效期。** Rejected: 定时续签徒增健康直连时的服务端负载，延长有效期也难覆盖长会话。改为重绑时按需异步续签并由运行时统一收尾，避免阻塞收包或回调死锁。
- **依靠预绑定标记直切或持续发中继心跳。** Rejected: 无法发现已回收绑定或浪费中继配额。直连超时后按需重建 UDP 绑定或重连 WSS，经加密 `PATH_RESPONSE` 确认链路，直连期中继业务流量为零。

- **控制面与媒体中继合一。** Rejected: 个人服务器需同时负担认证与视频带宽，无法复用公共中继或独立扩缩容。
- **`Relay` 终止加密或转码合流。** Rejected: 无法安全接入公共中继，破坏 E2EE 边界并增加算力与延迟开销。
- **纯中继转发，不做 P2P 打洞。** Rejected: 局域网与可穿透会话绕行中继，恶化延迟与带宽。
- **临时设备码配对替代账号设备列表。** Rejected: 违背个人多设备无人值守一键直连场景。

## Consequences

- 三平台的传输测试缩短本地缓存期限，快速覆盖重新绑定和签票重试。Linux CI 另用实际的签票时长验证两端配置，UDP 和 WebSocket 同时等待，避免每个平台都增加两轮等待。
- `cmd/lighthop-server` 与 `cmd/lighthop-relay` 独立部署；`scripts/verify-desktop-full-e2e.mjs` 在 SQLite 与 PostgreSQL 上验证 P2P 直连中继转发 `0` 字节、`UDP Relay` 无明文泄露、`Server` 重启不中断会话及 `WSS Relay` 自动回退。
- NAT 打洞、回退与 E2EE 协商均归 C++20 核心。若后续引入解包录制或多人观摩能力，须另起笔记评估。
