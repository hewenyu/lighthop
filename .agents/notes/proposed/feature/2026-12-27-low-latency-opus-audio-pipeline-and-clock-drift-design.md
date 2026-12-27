# Agent Note: Low-latency Opus audio pipeline with adaptive fractional resampling over blocking A/V master-clock stalls

Status: proposed

## Problem

`core/` 已集成 `opus-1.6.1`（48kHz `OpusCodec`），但尚未接通系统音频环回采集、网络发送、抖动缓冲与播放链路，旧前端也曾存在无法停采停编的假静音开关。远程桌面同时承载键鼠与实时视频，可靠重传会造成音频队头阻塞，而以音频时钟阻塞视频帧会恶化交互跟手度。

## Proposal

在不改变 Wire v1 外层格式的前提下，沿单轨 `PriorityMux` 接入五层低延迟端到端加密音频：

1. **环回采集归一化（48kHz stereo）**：Windows 用 WASAPI loopback，macOS 用 ScreenCaptureKit（planar `float32` 转 packed），Linux 用 PipeWire/PulseAudio monitor；原生采样率非 48kHz 时经轻量多相重采样统一。
2. **`OpusCodec` 低延迟编码**：采用 `OPUS_APPLICATION_RESTRICTED_LOWDELAY`，`gaming` 用 10ms、`office` 用 20ms 帧长，开启 in-band FEC 与静音 DTX，`64–128 kbps` 自适应码率。
3. **不可靠音频车道**：在 `PriorityMux` 内新增音频车道，优先级 `ControlInput > UnreliableMotion > Audio > VideoFragment > BulkClipboard`；不重传，单包丢失交给 FEC 与 PLC，避免阻塞输入或视频。
4. **抖动缓冲与分数重采样**：收包经无锁 SPSC 环送入原生播放回调（WASAPI / `AudioUnit` / ALSA-PipeWire / `AAudio` / `AVAudioEngine`）。缓冲目标 `25ms`、上限 `45ms`，按 `AvSyncCoordinator` 漂移测量做 `±0.5%` 分数重采样平滑追平，绝不阻塞视频渲染。
5. **端到端真静音**：主控 `muted` 时立即将本地输出置零，并经 `DesktopStream` 控制请求通知被控端暂停采集与编码以节省 CPU 与带宽；恢复时唤醒并重置水位。

## Alternatives considered

- **用可靠重传通道承载音频。** Rejected: 重传延迟叠加抖动会造成持续积压与断音。
- **按传统播放器用音频时钟阻塞/丢弃桌面视频帧。** Rejected: 远程桌面优先保证输入与画面跟手度，微调重采样对人耳无感且视频零阻塞。
- **仅在主控单侧静音。** Rejected: 被控端继续采集编码浪费算力与带宽。

## Acceptance criteria

- Windows/macOS/Linux 被控端稳定采集 48kHz 音频，44.1kHz/96kHz 设备重采样无爆音。
- 局域网 `gaming` 档位延迟 ≤ 60ms，1% 丢包经 FEC/PLC 无明显断音，不抢占输入车道。
- 连续 1 小时 `±100ppm` 时钟漂移下，缓冲稳定在 `25ms ± 10ms` 且不阻塞视频。
- 静音 50ms 内本地归零且被控停止发包；`LIGHTHOP_CONTROLLER_ONLY=ON` 零采集符号。

## Risks

- **Linux 后端差异**：无 PipeWire 环境需优雅降级为无音频会话并如实上报。
- **macOS TCC 权限耦合**：系统音频复用屏幕录制权限，须避免权限变更中断视频流。
- **极端 Wi-Fi 抖动**：超 `45ms` 时需平滑扩缩缓冲避免咔嗒声。
