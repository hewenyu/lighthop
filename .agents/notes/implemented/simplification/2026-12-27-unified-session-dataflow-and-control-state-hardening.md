# Agent Note: Unified single-track session dataflow and hardened control state machines over parallel unwired subsystems

Status: implemented

## Problem

v1 演进中积累了多组未接通或重复代码（`HandleTable`/`lh_session_*`、`mobile_touch.{hpp,cpp}`、`Diagnostics.tsx`、半成品无人值守管道与 Launchd、本地 `admin*.go`、假静音开关、`docs-context.mjs` 与约 1,600 行闲置 npm 锁解析器）。同时会话媒体存在绕过 `PriorityMux` 的双轨路径，缺少 NACK/PLI 与桌面剪贴板自动同步，慢控制 RPC 阻塞输入/断连，且握手取消、中继白名单、平台输入及 Go 并发路径存在缺陷。

## Decision

收敛为单轨数据流、移除死代码并加固控制面与多端状态机：

1. **删除未接通/半成品模块**：
   - 服务端删除 `internal/server/admin{,_unix,_windows}.go`（保留并忽略旧 `AdminConfig`），改由事务递增 `auth_version` 并实时 `JOIN users` 即时吊销；新增只读 `user list`、`ticket-pubkey` CLI，启用 `private` 中继时强制填写 `ticket_signing_seed_hex`。
   - 核心与前端删除 `handle_table.hpp`、`mobile_touch.{hpp,cpp}`、`macos_unattended.mm`、`win_unattended_pipe.cpp`、`Diagnostics.tsx`、对应旧测试、`docs/cookbook/desktop-unattended.md` 与假静音按钮（原笔记归档至 [2026-12-25-desktop-native-host-and-unattended-privilege-split.md](../../archived/architecture/2026-12-25-desktop-native-host-and-unattended-privilege-split.md)）。
   - 治理移除 `docs-context.mjs`、`docs-ownership.manifest.json` 及闲置 npm 锁解析器，新增 CMake `find_package` 许可校验。
2. **单轨会话数据流与快车道 RPC**：
   - `ControlRuntime` 将控制/输入、合并移动与剪贴板收口至 `PriorityMux`（`kInnerMuxFrame = 0x19`），增加选择性 `kInnerVideoNack`（`0x1A`）、立即 PLI（`lh_engine_request_keyframe`）与 500ms 桌面系统剪贴板双向同步（`mark_host_applied` 防回环）。
   - `RpcDispatcher` 将 `engine.status`、`input.*`、`session.disconnect` 划入快车道并直接调用 `request_cancel_connect()`，其余控制请求走有界异步队列（`128`）。
3. **控制面、传输与多端加固**：
   - `e2ee.cpp` 先验后消 `msg1`、TOFU 前验签名、恢复丢失的 `SessionReady` 并在未就绪时处理 `RekeyAnnounce`。
   - `control_runtime.cpp` 用单槽 `host_offer_thread_` + `cancel_offer_` 响应 `signal.bye` 防止即时重连误报 `ERR_HOST_BUSY`，严格校验服务端 `list_relays()` 白名单。
   - `transport.cpp` 加固 `closed_`、`ticket_renewal_` 与 P2P 活性校验；Go 服务端/中继修复竞争与资源上限。
   - 三端桌面统一 `1920×1080` 采集与完整键位映射，修复 X11/macOS/Windows 窗口、输入与 HTTP/WS 校验；前端推迟清密、解耦断开与 `busy()`、防抖 `presence.updated` 并补齐 QWERTY + 符号键盘；Android 加固分片重组、`csd-0/1`、`low-latency`、锁外关键帧回调与 `thread_local` JNI 守卫；iOS 补局域网权限并修泄漏。

## Alternatives considered

- **保留旁路代码并仅加文档标注。** Rejected: 持续制造双轨负担，删除后仍可从 Git 历史追溯。
- **保留本地 Admin Socket 与 `auth_version` 双轨吊销。** Rejected: 跨平台维护成本高，而 API 鉴权已零延迟生效。
- **在 v1 直接合入未验证的系统音频采集。** Rejected: 时钟漂移与真静音未验证易致卡顿；保留 `OpusCodec` 并另立 [音频提案](../../proposed/feature/2026-12-27-low-latency-opus-audio-pipeline-and-clock-drift-design.md)。

## Consequences

- 代码大幅瘦身，数据流收敛为单轨 `PriorityMux` + `DesktopStream`，控制面与建连取消确定性收敛。
- 全部治理脚本、Go 双库 `-race`、C++ 三构建（含 ASan+UBSan）、移动隔离、`nsh test`、Android 网络、IPC 与 Linux 双库全链路 E2E 及打包校验均通过。
- `0001_auth.sql`、`0002_devices.sql` 与 `protocol/wire-v1-vectors.json` 保持零改动。
