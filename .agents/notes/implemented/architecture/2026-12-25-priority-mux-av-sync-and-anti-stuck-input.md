# Agent Note: Priority mux lanes, A/V clock sync, and anti-stuck input ledger over single FIFO stream

Status: implemented

## Problem

远程桌面与串流同时承载控制信令、键鼠输入、实时音视频与剪贴板数据。若所有载荷共享单一 FIFO 可靠流，大帧视频分片重传会队头阻塞键鼠输入与音频；若缺少输入状态账本，丢包、断线或焦点切换会导致 `Ctrl`、`Alt`、`Shift` 或鼠标按键卡死在被控端；若办公文字与高帧率游戏共用同一套编码参数，难以兼顾文字锐利度与低延迟跟手度。

## Decision

在 C++20 核心 `core/` 内实现多路优先级复用、音画同步自适应档位与状态化反卡键账本：

- **优先级复用（`core/include/lighthop/mux.hpp`、`core/src/mux.cpp`）**：经 `kInnerMuxFrame`（`0x19`）接入实时会话——控制/输入/剪贴板走高优先级可靠通道，`UnreliableMotion` 合并高频位移；视频丢片走选择性 `kInnerVideoNack`（`0x1A`）与立即 PLI 关键帧请求。
- **反卡键输入账本（`core/include/lighthop/input_ledger.hpp`、`core/src/input_ledger.cpp`）**：追踪所有已按下的键盘键码与鼠标按键，支持序列去重；断连、切换模式、应用退后台或触发 `INPUT_RESET` 时一次性合成释放事件清空所有活跃按键。
- **纯文本剪贴板同步（`core/include/lighthop/clipboard_sync.hpp`、`core/src/clipboard_sync.cpp`）**：仅同步合法 UTF-8 纯文本，经 `libsodium` SHA-256 指纹去重并限制体积，防止回环风暴与异常载荷；超出或非法 UTF-8 返回 `LH_ERR_CLIPBOARD_REJECTED`（`-19`）。
- **音画同步与场景档位（`core/include/lighthop/av_pipeline.hpp`、`core/src/av_pipeline.cpp`）**：复用 C ABI 既有常量 `LH_PROFILE_OFFICE`（`1u`）与 `LH_PROFILE_GAMING`（`2u`），分别偏向文字清晰度（较低帧率、高清晰度约束）与游戏高帧率低延迟；后续完整低延迟 Opus 音频管线见 [2026-12-27-low-latency-opus-audio-pipeline-and-clock-drift-design.md](../../proposed/feature/2026-12-27-low-latency-opus-audio-pipeline-and-clock-drift-design.md)。

## Alternatives considered

- **让剪贴板去重记录与核心进程同寿命。** 同一进程可以先后连接不同桌面，上一会话的摘要会误拦下一会话的首次发送。去重与分块状态和远控会话一起释放，本地发送失败时撤销此次去重记录。

- **单一可靠 TCP/QUIC 式 FIFO 流承载全部数据。** Rejected: 视频关键帧分片丢包重传会直接拖慢鼠标移动与按键回执，无法达到办公与游戏场景的交互延迟要求。
- **无状态转发原始键鼠事件。** Rejected: 网络闪断、切屏或 UAC 桌面切换时丢失 key-up 事件会导致被控端修饰键长期卡死。
- **同步富文本、图片或任意文件剪贴板。** Rejected: 增加跨平台序列化与安全解析攻击面，超出当前纯文本同步边界。

## Consequences

- `mux_input_clipboard_test` 与 `av_pipeline_test` 在 Release、ASan+UBSan 与 TSan 下均验证了高优抢占、反卡键全释放、剪贴板去重/拒收与双档位行为。
- 上层平台采集与渲染只需实现 `core/include/lighthop/platform.hpp` 抽象接口即可复用同一套同步与安全语义。
- 若未来引入文件传输或富文本剪贴板，需新增独立通道类型并保持与既有帧类型向后兼容。
