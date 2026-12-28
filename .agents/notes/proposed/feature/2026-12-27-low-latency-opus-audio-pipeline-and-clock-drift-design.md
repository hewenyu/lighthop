# Agent Note: OPUS_APPLICATION_AUDIO and buffer-level PI drift control over RESTRICTED_LOWDELAY and video-PTS resampling

Status: proposed

## Problem

`core/` 已集成 `opus-1.6.1`（48kHz `OpusCodec`），但尚未接通环回采集、网络发送、抖动缓冲与播放链路。早期草案选用 `OPUS_APPLICATION_RESTRICTED_LOWDELAY` 与视频 `pts_us` 驱动重采样：前者禁用 SILK 并破坏 LBRR 带内 FEC/DTX；后者受 CPU 回读抖动污染易致变调咔嗒；可靠重传会造成队头阻塞，而以音频时钟阻塞视频帧会恶化交互延迟。

## Proposal

不改动 Wire v1 外层格式，按六项契约接入端到端加密音频：

1. **编码与 PLC 基础（已落地）**：[audio_codec.cpp](../../../../core/src/audio_codec.cpp) 已改用 `OPUS_APPLICATION_AUDIO`、Float32（`encode_float`/`decode_float`）与显式 CELT 丢包补偿（`decode_plc`/`decode_plc_float`）。相比 `RESTRICTED_LOWDELAY`，48kHz 下仅增 `4ms` 前瞻（`6.5ms`/`312` vs `2.5ms`/`120` 样本），保留 SILK/CELT 混合、LBRR FEC 与 DTX。因 `decode`/`decode_float` 拒绝空包，PLC 须显式调用 `decode_plc*`。采集端后续叠加 RMS 静音门控。[dependencies.cmake](../../../../core/cmake/dependencies.cmake) 已将 `OPUS_DISABLE_INTRINSICS` 收缩为 `if(IOS OR ANDROID)`。
2. **采集与隔离（48kHz stereo）**：Windows 用 WASAPI loopback；macOS 复用单个 `SCStream` 接收 planar `float32` 转 packed，避免双流触发 TCC 与抖动；Linux 运行时 `dlopen` PipeWire/PulseAudio monitor，缺失则降级无音频。移动端不声明 `RECORD_AUDIO`/`NSMicrophoneUsageDescription`，零采集符号。
3. **解耦 `pump_thread_`**：新增独立泵线程，将 1080p 解码、约 `8.3MB` 拷贝与剪贴板锁隔离出音频实时调度。
4. **4 车道步进 `PriorityMux` 与 `16B AudioFrameHeaderV1`**：基于现有 `ControlInput`/`BulkClipboard`/`UnreliableMotion`/`UnreliableMedia` 与 `next_wakeup_ms()` 扩展 4 车道步进（`ControlInput > UnreliableMotion > Audio > VideoFragment > BulkClipboard`），音频不重传。拟定 `16B` 大端 `AudioFrameHeaderV1` 承载序号、时长、格式与静音/FEC 标志。
5. **Audio-Master-Clock 与 PI 漂移控制**：以播放设备时钟为基准，脱离视频 `pts_us`。缓冲按 `2–5s` 水位经 PI 控制器在 `±0.2%` 内做分数重采样追平漂移，视频渲染零阻塞。
6. **提案 C ABI `lh_engine_read_audio_pcm`**：拟在 [lighthop_core.h](../../../../core/include/lighthop_core.h) 尾部追加（**尚未实现**），供原生播放回调从无锁 SPSC 环拉取 Float32 PCM。静音时 50ms 内本地归零并通知被控停采停编。

## Alternatives considered

- **继续用 `RESTRICTED_LOWDELAY`。** Rejected: 禁用 SILK 损失 LBRR FEC/DTX，省 `4ms` 得不偿失。
- **空包隐式触发 PLC。** Rejected: 破坏坏包拒绝契约，显式 `decode_plc`/`decode_plc_float` 更安全。
- **视频 `pts_us` 驱动重采样。** Rejected: CPU 回读抖动会导致音频变调。
- **可靠通道传输音频或阻塞视频。** Rejected: 分别导致队头阻塞与交互滞后。
- **macOS 双 `SCStream` 或 Linux 静态链接 PipeWire。** Rejected: 分别增加权限开销与削弱无音频环境兼容性。

## Acceptance criteria

- 桌面三端稳定输出 48kHz stereo Float32，macOS 单 `SCStream` 无二次弹窗。
- 高负载视频与剪贴板并发下，`pump_thread_` 维持音频抖动小于单帧周期。
- 局域网 `gaming` 延迟 ≤ 60ms，1% 丢包下 FEC/`decode_plc_float` 无明显断音，RMS 静音门控与双向静音 50ms 内归零停发。
- 1 小时 `±100ppm` 漂移下 PI 比率收敛于 `±0.2%`，视频零阻塞。
- `LIGHTHOP_CONTROLLER_ONLY=ON` 与移动端零采集符号且无麦克风权限。

## Risks

- **`4ms` 额外前瞻**：须纳入总延迟预算，配合 `10ms` 帧长控延。
- **Linux `dlopen` ABI 差异**：运行时验签失败须安全降级。
- **极端 Wi-Fi 抖动**：超 `±0.2%` 时须淡入淡出扩缩缓冲避免咔嗒。
