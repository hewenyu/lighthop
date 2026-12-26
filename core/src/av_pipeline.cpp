#include "lighthop/av_pipeline.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace lighthop::av {

namespace {

constexpr double kPi = 3.14159265358979323846;

void write_u16_be(std::uint8_t* dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_u32_be(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_u64_be(std::uint8_t* dst, std::uint64_t v) noexcept {
    for (int i = 7; i >= 0; --i) {
        dst[i] = static_cast<std::uint8_t>(v & 0xFFu);
        v >>= 8;
    }
}

std::uint16_t read_u16_be(const std::uint8_t* src) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(src[0]) << 8) | src[1]);
}

std::uint32_t read_u32_be(const std::uint8_t* src) noexcept {
    return (static_cast<std::uint32_t>(src[0]) << 24)
        | (static_cast<std::uint32_t>(src[1]) << 16)
        | (static_cast<std::uint32_t>(src[2]) << 8)
        | static_cast<std::uint32_t>(src[3]);
}

std::uint64_t read_u64_be(const std::uint8_t* src) noexcept {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | static_cast<std::uint64_t>(src[i]);
    }
    return v;
}

}

VideoCodec negotiate_codec(
    const CodecCapabilities& local,
    const CodecCapabilities& remote,
    ProfileMode profile
) noexcept {
    if (profile == ProfileMode::OfficeClarity && local.hevc_444 && remote.hevc_444) {
        return VideoCodec::HEVC_444;
    }
    if (local.hevc_420 && remote.hevc_420) {
        return VideoCodec::HEVC_420;
    }
    return VideoCodec::H264_420;
}

VideoFragmenter::VideoFragmenter(std::size_t cache_capacity)
    : cache_capacity_(cache_capacity == 0 ? 1u : cache_capacity) {}

std::vector<std::vector<std::uint8_t>> VideoFragmenter::fragment(const VideoFrame& frame) {
    std::vector<std::vector<std::uint8_t>> out;
    if (frame.bitstream.empty()) return out;

    const std::size_t frag_cnt = (frame.bitstream.size() + kMaxVideoFragPayloadBytes - 1u) / kMaxVideoFragPayloadBytes;
    if (frag_cnt == 0u || frag_cnt > kMaxVideoFragCount) return out;

    const std::uint8_t flags = static_cast<std::uint8_t>(
        (frame.keyframe ? kFragFlagKeyframe : 0u) | (frame.refinement ? kFragFlagRefinement : 0u));
    out.reserve(frag_cnt);
    for (std::size_t i = 0; i < frag_cnt; ++i) {
        const std::size_t off = i * kMaxVideoFragPayloadBytes;
        const std::size_t len = std::min(kMaxVideoFragPayloadBytes, frame.bitstream.size() - off);
        std::vector<std::uint8_t> pkt(kVideoFragHeaderBytes + len);
        write_u32_be(pkt.data(), frame.frame_id);
        write_u64_be(pkt.data() + 4, frame.pts_us);
        pkt[12] = static_cast<std::uint8_t>(frame.codec);
        pkt[13] = flags;
        write_u16_be(pkt.data() + 14, static_cast<std::uint16_t>(i));
        write_u16_be(pkt.data() + 16, static_cast<std::uint16_t>(frag_cnt));
        write_u16_be(pkt.data() + 18, static_cast<std::uint16_t>(len));
        std::copy(frame.bitstream.data() + off, frame.bitstream.data() + off + len, pkt.data() + kVideoFragHeaderBytes);

        if (cache_.size() >= cache_capacity_) {
            cache_.pop_front();
        }
        cache_.push_back(CachedFrag{frame.frame_id, static_cast<std::uint16_t>(i), false, pkt});
        out.push_back(std::move(pkt));
    }
    return out;
}

std::optional<std::vector<std::uint8_t>> VideoFragmenter::handle_nack(const NackRequest& req) {
    for (auto it = cache_.rbegin(); it != cache_.rend(); ++it) {
        if (it->frame_id == req.frame_id && it->frag_idx == req.frag_idx) {
            if (it->retransmitted) return std::nullopt;
            it->retransmitted = true;
            return it->packet;
        }
    }
    return std::nullopt;
}

std::optional<PliRequest> VideoReassembler::maybe_emit_pli(std::uint32_t frame_id, std::uint64_t now_us) {
    if (has_emitted_pli_ && now_us < last_pli_us_ + kMinPliIntervalUs) {
        return std::nullopt;
    }
    has_emitted_pli_ = true;
    last_pli_us_ = now_us;
    ++pli_emitted_;
    return PliRequest{frame_id, now_us};
}

ReassemblyStatus VideoReassembler::ingest(
    std::span<const std::uint8_t> packet,
    std::uint64_t now_us,
    VideoFrame& out_frame,
    std::vector<NackRequest>& out_nacks
) {
    out_frame = {};
    if (packet.size() < kVideoFragHeaderBytes) {
        ++dropped_invalid_;
        return ReassemblyStatus::Invalid;
    }
    const std::uint32_t frame_id = read_u32_be(packet.data());
    const std::uint64_t pts_us = read_u64_be(packet.data() + 4);
    const std::uint8_t codec_byte = packet[12];
    const std::uint8_t flags = packet[13];
    const std::uint16_t frag_idx = read_u16_be(packet.data() + 14);
    const std::uint16_t frag_cnt = read_u16_be(packet.data() + 16);
    const std::uint16_t payload_len = read_u16_be(packet.data() + 18);

    if (codec_byte < 1u || codec_byte > 3u ||
        frag_cnt == 0u || frag_cnt > kMaxVideoFragCount ||
        frag_idx >= frag_cnt ||
        payload_len == 0u || payload_len > kMaxVideoFragPayloadBytes ||
        kVideoFragHeaderBytes + payload_len != packet.size()) {
        ++dropped_invalid_;
        return ReassemblyStatus::Invalid;
    }

    auto it = frames_.find(frame_id);
    if (it == frames_.end()) {
        while (frames_.size() >= kMaxIncompleteFrames) {
            frames_.erase(frames_.begin());
        }
        IncompleteFrame inc{};
        inc.first_seen_us = now_us;
        inc.pts_us = pts_us;
        inc.codec = static_cast<VideoCodec>(codec_byte);
        inc.keyframe = (flags & kFragFlagKeyframe) != 0u;
        inc.refinement = (flags & kFragFlagRefinement) != 0u;
        inc.frag_cnt = frag_cnt;
        inc.nacked.assign(frag_cnt, false);
        it = frames_.emplace(frame_id, std::move(inc)).first;
    } else if (it->second.frag_cnt != frag_cnt || it->second.pts_us != pts_us ||
               static_cast<std::uint8_t>(it->second.codec) != codec_byte) {
        ++dropped_invalid_;
        return ReassemblyStatus::Invalid;
    }

    auto& inc = it->second;
    if (inc.parts.find(frag_idx) != inc.parts.end()) {
        return ReassemblyStatus::Duplicate;
    }
    inc.parts.emplace(frag_idx, std::vector<std::uint8_t>(
        packet.begin() + static_cast<std::ptrdiff_t>(kVideoFragHeaderBytes), packet.end()));

    for (std::uint16_t i = 0; i < frag_idx; ++i) {
        if (inc.parts.find(i) == inc.parts.end() && !inc.nacked[i]) {
            inc.nacked[i] = true;
            out_nacks.push_back(NackRequest{frame_id, i});
        }
    }

    if (inc.parts.size() < inc.frag_cnt) {
        return ReassemblyStatus::Incomplete;
    }

    out_frame.frame_id = frame_id;
    out_frame.pts_us = inc.pts_us;
    out_frame.codec = inc.codec;
    out_frame.keyframe = inc.keyframe;
    out_frame.refinement = inc.refinement;
    for (std::uint16_t i = 0; i < inc.frag_cnt; ++i) {
        const auto& part = inc.parts.at(i);
        out_frame.bitstream.insert(out_frame.bitstream.end(), part.begin(), part.end());
    }
    frames_.erase(it);
    return ReassemblyStatus::Complete;
}

std::optional<PliRequest> VideoReassembler::poll_timeout_pli(std::uint64_t now_us) {
    std::optional<std::uint32_t> expired_id;
    for (auto it = frames_.begin(); it != frames_.end();) {
        if (now_us >= it->second.first_seen_us + kFrameReassemblyTimeoutUs) {
            expired_id = it->first;
            it = frames_.erase(it);
        } else {
            ++it;
        }
    }
    if (expired_id.has_value()) {
        return maybe_emit_pli(*expired_id, now_us);
    }
    return std::nullopt;
}

CongestionController::CongestionController(ProfileConfig cfg) : cfg_(cfg) {
    set_profile(cfg);
}

void CongestionController::set_profile(ProfileConfig cfg) noexcept {
    cfg_ = cfg;
    if (cfg_.min_bitrate_bps == 0u) cfg_.min_bitrate_bps = 250000u;
    if (cfg_.max_bitrate_bps < cfg_.min_bitrate_bps) cfg_.max_bitrate_bps = cfg_.min_bitrate_bps;
    target_bps_ = std::clamp(target_bps_, cfg_.min_bitrate_bps, cfg_.max_bitrate_bps);
    if (cfg_.mode == ProfileMode::GamingLowLatency) {
        target_fps_ = std::max(60u, cfg_.active_fps);
    } else {
        target_fps_ = std::clamp(cfg_.active_fps, 5u, 60u);
    }
}

void CongestionController::on_feedback(std::uint64_t rtt_us, double loss_ratio, std::uint64_t now_us) noexcept {
    if (rtt_us > 0u) {
        if (min_rtt_us_ == 0u || rtt_us < min_rtt_us_) min_rtt_us_ = rtt_us;
        if (smoothed_rtt_us_ == 0u) smoothed_rtt_us_ = rtt_us;
        else smoothed_rtt_us_ = (smoothed_rtt_us_ * 7u + rtt_us) / 8u;
    }
    const std::uint64_t queue_delay_us = (smoothed_rtt_us_ > min_rtt_us_) ? (smoothed_rtt_us_ - min_rtt_us_) : 0u;
    const bool congested = (loss_ratio > 0.05) || (queue_delay_us > 25000u);
    if (congested) {
        const double next = static_cast<double>(target_bps_) * 0.8;
        target_bps_ = std::max(cfg_.min_bitrate_bps, static_cast<std::uint32_t>(next));
        if (cfg_.mode == ProfileMode::GamingLowLatency) {
            target_fps_ = std::max(60u, cfg_.active_fps);
        }
    } else if (now_us >= last_probe_us_ + 200000u) {
        const std::uint32_t step = std::max(100000u, cfg_.max_bitrate_bps / 25u);
        target_bps_ = std::min(cfg_.max_bitrate_bps, target_bps_ + step);
        last_probe_us_ = now_us;
    }
}

AdaptivePacer::AdaptivePacer(ProfileConfig cfg) : cfg_(cfg) {}

void AdaptivePacer::set_profile(ProfileConfig cfg) noexcept {
    cfg_ = cfg;
    refinement_sent_ = false;
}

AdaptivePacer::Decision AdaptivePacer::evaluate(std::uint64_t frame_hash, std::uint64_t now_us) noexcept {
    Decision d{};
    const bool changed = (!has_last_hash_ || frame_hash != last_hash_);
    if (changed) {
        has_last_hash_ = true;
        last_hash_ = frame_hash;
        last_motion_us_ = now_us;
        refinement_sent_ = false;
    }

    if (cfg_.mode == ProfileMode::GamingLowLatency) {
        const std::uint32_t fps = std::max(60u, cfg_.active_fps);
        const std::uint64_t interval_us = 1000000u / fps;
        d.target_fps = fps;
        if (last_emit_us_ == 0u || now_us >= last_emit_us_ + interval_us) {
            d.encode_now = true;
            last_emit_us_ = now_us;
        }
        return d;
    }

    const std::uint64_t idle_for_us = (now_us >= last_motion_us_) ? (now_us - last_motion_us_) : 0u;
    if (!changed && !refinement_sent_ && idle_for_us >= cfg_.refinement_delay_us) {
        refinement_sent_ = true;
        last_emit_us_ = now_us;
        d.encode_now = true;
        d.is_refinement = true;
        d.high_qp_sharp = true;
        d.target_fps = std::clamp(cfg_.idle_fps, 5u, 15u);
        return d;
    }

    const std::uint32_t fps = changed
        ? std::clamp(cfg_.active_fps, 15u, 60u)
        : std::clamp(cfg_.idle_fps, 5u, 15u);
    const std::uint64_t interval_us = 1000000u / fps;
    d.target_fps = fps;
    d.high_qp_sharp = true;
    if (last_emit_us_ == 0u || now_us >= last_emit_us_ + interval_us) {
        d.encode_now = true;
        last_emit_us_ = now_us;
    }
    return d;
}

void AvSyncClock::on_audio_pts(std::uint64_t audio_pts_us, std::uint64_t now_us) noexcept {
    has_audio_ = true;
    last_audio_pts_us_ = audio_pts_us;
    last_audio_rx_us_ = now_us;
    has_monotonic_anchor_ = true;
    anchor_pts_us_ = audio_pts_us;
    anchor_now_us_ = now_us;
}

SyncClockMode AvSyncClock::mode(std::uint64_t now_us) const noexcept {
    if (has_audio_ && now_us >= last_audio_rx_us_ && (now_us - last_audio_rx_us_) <= kAudioMasterTimeoutUs) {
        return SyncClockMode::AudioMaster;
    }
    return SyncClockMode::MonotonicFallback;
}

std::uint64_t AvSyncClock::master_pts_us(std::uint64_t now_us) const noexcept {
    std::uint64_t candidate = now_us;
    if (mode(now_us) == SyncClockMode::AudioMaster) {
        candidate = last_audio_pts_us_ + (now_us - last_audio_rx_us_);
    } else if (has_monotonic_anchor_ && now_us >= anchor_now_us_) {
        candidate = anchor_pts_us_ + (now_us - anchor_now_us_);
    }
    return std::max(candidate, max_returned_pts_us_);
}

PresentationAction AvSyncClock::evaluate_video_frame(
    std::uint64_t video_pts_us,
    bool is_keyframe,
    std::uint64_t now_us,
    std::int64_t& out_drift_us
) noexcept {
    if (!has_monotonic_anchor_) {
        has_monotonic_anchor_ = true;
        anchor_pts_us_ = video_pts_us;
        anchor_now_us_ = now_us;
    }
    const std::uint64_t master = master_pts_us(now_us);
    max_returned_pts_us_ = master;
    out_drift_us = static_cast<std::int64_t>(video_pts_us) - static_cast<std::int64_t>(master);
    if (out_drift_us < -kMaxAvDriftUs && !is_keyframe) {
        return PresentationAction::DropLate;
    }
    if (out_drift_us > kMaxAvDriftUs) {
        return PresentationAction::Wait;
    }
    return PresentationAction::Present;
}

std::vector<std::uint8_t> SyntheticAvBackend::generate_code_grid_rgba(
    std::uint32_t width,
    std::uint32_t height,
    std::uint32_t tick,
    bool move_cursor
) {
    std::vector<std::uint8_t> rgba(static_cast<std::size_t>(width) * height * 4u, 0u);
    const std::uint32_t cursor_x = move_cursor ? ((tick * 13u) % std::max(1u, width)) : 16u;
    const std::uint32_t cursor_y = move_cursor ? ((tick * 7u) % std::max(1u, height)) : 16u;
    for (std::uint32_t y = 0; y < height; ++y) {
        for (std::uint32_t x = 0; x < width; ++x) {
            const std::size_t idx = (static_cast<std::size_t>(y) * width + x) * 4u;
            const bool grid = ((x % 16u) == 0u) || ((y % 16u) == 0u);
            const bool glyph = ((x % 8u) == 2u || (x % 8u) == 3u) && ((y % 16u) >= 4u && (y % 16u) <= 11u);
            const bool cursor = (x >= cursor_x && x < cursor_x + 4u && y >= cursor_y && y < cursor_y + 12u);
            if (cursor) {
                rgba[idx] = 255u; rgba[idx + 1] = 220u; rgba[idx + 2] = 64u; rgba[idx + 3] = 255u;
            } else if (glyph) {
                rgba[idx] = 230u; rgba[idx + 1] = 236u; rgba[idx + 2] = 245u; rgba[idx + 3] = 255u;
            } else if (grid) {
                rgba[idx] = 48u; rgba[idx + 1] = 56u; rgba[idx + 2] = 70u; rgba[idx + 3] = 255u;
            } else {
                rgba[idx] = 18u; rgba[idx + 1] = 22u; rgba[idx + 2] = 30u; rgba[idx + 3] = 255u;
            }
        }
    }
    return rgba;
}

std::uint64_t SyntheticAvBackend::hash_rgba(std::span<const std::uint8_t> rgba) noexcept {
    std::uint64_t h = 14695981039346656037ULL;
    for (std::uint8_t b : rgba) {
        h ^= b;
        h *= 1099511628211ULL;
    }
    return h;
}

VideoFrame SyntheticAvBackend::encode_synthetic_frame(
    std::uint32_t frame_id,
    std::uint64_t pts_us,
    VideoCodec codec,
    std::uint32_t width,
    std::uint32_t height,
    std::span<const std::uint8_t> rgba,
    bool keyframe,
    bool refinement
) {
    VideoFrame f{};
    f.frame_id = frame_id;
    f.pts_us = pts_us;
    f.codec = codec;
    f.keyframe = keyframe;
    f.refinement = refinement;

    const std::size_t payload_sz = keyframe ? 2400u : 900u;
    f.bitstream.resize(20u + payload_sz, 0x33u);
    f.bitstream[0] = 0x00; f.bitstream[1] = 0x00; f.bitstream[2] = 0x00; f.bitstream[3] = 0x01;
    write_u32_be(f.bitstream.data() + 4, width);
    write_u32_be(f.bitstream.data() + 8, height);
    write_u64_be(f.bitstream.data() + 12, hash_rgba(rgba));
    return f;
}

bool SyntheticAvBackend::decode_synthetic_frame(
    const VideoFrame& frame,
    std::uint32_t& out_width,
    std::uint32_t& out_height,
    std::uint64_t& out_hash
) noexcept {
    if (frame.bitstream.size() < 20u) return false;
    if (frame.bitstream[0] != 0x00 || frame.bitstream[1] != 0x00 ||
        frame.bitstream[2] != 0x00 || frame.bitstream[3] != 0x01) {
        return false;
    }
    out_width = read_u32_be(frame.bitstream.data() + 4);
    out_height = read_u32_be(frame.bitstream.data() + 8);
    out_hash = read_u64_be(frame.bitstream.data() + 12);
    return out_width > 0u && out_height > 0u;
}

std::vector<std::int16_t> SyntheticAvBackend::generate_sine_pcm_440hz(
    int sample_rate,
    int channels,
    int frame_size_per_channel,
    std::uint64_t sample_offset
) {
    std::vector<std::int16_t> pcm(static_cast<std::size_t>(frame_size_per_channel * channels));
    for (int i = 0; i < frame_size_per_channel; ++i) {
        const double t = static_cast<double>(sample_offset + static_cast<std::uint64_t>(i)) / static_cast<double>(sample_rate);
        const std::int16_t sample = static_cast<std::int16_t>(std::sin(2.0 * kPi * 440.0 * t) * 12000.0);
        for (int c = 0; c < channels; ++c) {
            pcm[static_cast<std::size_t>(i * channels + c)] = sample;
        }
    }
    return pcm;
}

}
