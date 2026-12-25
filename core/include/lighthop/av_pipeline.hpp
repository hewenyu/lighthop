#pragma once

#include "lighthop/audio_codec.hpp"
#include "lighthop_core.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <vector>

namespace lighthop::av {

inline constexpr std::size_t kVideoFragHeaderBytes = 20;
inline constexpr std::size_t kMaxVideoFragPayloadBytes = 1100;
inline constexpr std::size_t kMaxVideoFragCount = 512;
inline constexpr std::size_t kMaxIncompleteFrames = 16;
inline constexpr std::uint64_t kFrameReassemblyTimeoutUs = 250000u;
inline constexpr std::uint64_t kMinPliIntervalUs = 250000u;
inline constexpr std::int64_t kMaxAvDriftUs = 45000;
inline constexpr std::uint64_t kAudioMasterTimeoutUs = 200000u;

enum class VideoCodec : std::uint8_t {
    H264_420 = 1,
    HEVC_420 = 2,
    HEVC_444 = 3,
};

enum class ProfileMode : std::uint8_t {
    OfficeClarity = LH_PROFILE_OFFICE,
    GamingLowLatency = LH_PROFILE_GAMING,
};

inline constexpr std::uint8_t kFragFlagKeyframe = 1u << 0;
inline constexpr std::uint8_t kFragFlagRefinement = 1u << 1;

struct CodecCapabilities {
    bool h264_420 = true;
    bool hevc_420 = false;
    bool hevc_444 = false;
};

VideoCodec negotiate_codec(
    const CodecCapabilities& local,
    const CodecCapabilities& remote,
    ProfileMode profile
) noexcept;

struct VideoFrame {
    std::uint32_t frame_id = 0;
    std::uint64_t pts_us = 0;
    VideoCodec codec = VideoCodec::H264_420;
    bool keyframe = false;
    bool refinement = false;
    std::vector<std::uint8_t> bitstream;
};

struct NackRequest {
    std::uint32_t frame_id = 0;
    std::uint16_t frag_idx = 0;
};

struct PliRequest {
    std::uint32_t reason_frame_id = 0;
    std::uint64_t ts_us = 0;
};

class VideoFragmenter {
public:
    explicit VideoFragmenter(std::size_t cache_capacity = 256);

    std::vector<std::vector<std::uint8_t>> fragment(const VideoFrame& frame);
    std::optional<std::vector<std::uint8_t>> handle_nack(const NackRequest& req);

private:
    struct CachedFrag {
        std::uint32_t frame_id = 0;
        std::uint16_t frag_idx = 0;
        bool retransmitted = false;
        std::vector<std::uint8_t> packet;
    };

    std::size_t cache_capacity_;
    std::deque<CachedFrag> cache_;
};

enum class ReassemblyStatus {
    Incomplete,
    Complete,
    Duplicate,
    Invalid,
};

class VideoReassembler {
public:
    ReassemblyStatus ingest(
        std::span<const std::uint8_t> packet,
        std::uint64_t now_us,
        VideoFrame& out_frame,
        std::vector<NackRequest>& out_nacks
    );

    std::optional<PliRequest> poll_timeout_pli(std::uint64_t now_us);
    std::size_t incomplete_frame_count() const noexcept { return frames_.size(); }
    std::uint64_t dropped_invalid_count() const noexcept { return dropped_invalid_; }
    std::uint64_t pli_emitted_count() const noexcept { return pli_emitted_; }

private:
    struct IncompleteFrame {
        std::uint64_t first_seen_us = 0;
        std::uint64_t pts_us = 0;
        VideoCodec codec = VideoCodec::H264_420;
        bool keyframe = false;
        bool refinement = false;
        std::uint16_t frag_cnt = 0;
        std::map<std::uint16_t, std::vector<std::uint8_t>> parts;
        std::vector<bool> nacked;
    };

    std::optional<PliRequest> maybe_emit_pli(std::uint32_t frame_id, std::uint64_t now_us);

    std::map<std::uint32_t, IncompleteFrame> frames_;
    std::uint64_t last_pli_us_ = 0;
    bool has_emitted_pli_ = false;
    std::uint64_t dropped_invalid_ = 0;
    std::uint64_t pli_emitted_ = 0;
};

struct ProfileConfig {
    ProfileMode mode = ProfileMode::OfficeClarity;
    std::uint32_t min_bitrate_bps = 500000u;
    std::uint32_t max_bitrate_bps = 20000000u;
    std::uint32_t active_fps = 60u;
    std::uint32_t idle_fps = 10u;
    std::uint64_t refinement_delay_us = 150000u;
};

class CongestionController {
public:
    explicit CongestionController(ProfileConfig cfg = {});

    void set_profile(ProfileConfig cfg) noexcept;
    ProfileMode mode() const noexcept { return cfg_.mode; }
    std::uint32_t target_bitrate_bps() const noexcept { return target_bps_; }
    std::uint32_t target_fps() const noexcept { return target_fps_; }
    bool allow_b_frames() const noexcept { return false; }

    void on_feedback(std::uint64_t rtt_us, double loss_ratio, std::uint64_t now_us) noexcept;

private:
    ProfileConfig cfg_;
    std::uint32_t target_bps_ = 4000000u;
    std::uint32_t target_fps_ = 60u;
    std::uint64_t min_rtt_us_ = 0;
    std::uint64_t smoothed_rtt_us_ = 0;
    std::uint64_t last_probe_us_ = 0;
};

class AdaptivePacer {
public:
    explicit AdaptivePacer(ProfileConfig cfg = {});

    struct Decision {
        bool encode_now = false;
        bool is_refinement = false;
        bool high_qp_sharp = false;
        std::uint32_t target_fps = 60u;
    };

    void set_profile(ProfileConfig cfg) noexcept;
    Decision evaluate(std::uint64_t frame_hash, std::uint64_t now_us) noexcept;

private:
    ProfileConfig cfg_;
    bool has_last_hash_ = false;
    std::uint64_t last_hash_ = 0;
    std::uint64_t last_motion_us_ = 0;
    std::uint64_t last_emit_us_ = 0;
    bool refinement_sent_ = false;
};

enum class SyncClockMode {
    MonotonicFallback,
    AudioMaster,
};

enum class PresentationAction {
    Wait,
    Present,
    DropLate,
};

class AvSyncClock {
public:
    void on_audio_pts(std::uint64_t audio_pts_us, std::uint64_t now_us) noexcept;
    SyncClockMode mode(std::uint64_t now_us) const noexcept;
    std::uint64_t master_pts_us(std::uint64_t now_us) const noexcept;
    PresentationAction evaluate_video_frame(
        std::uint64_t video_pts_us,
        bool is_keyframe,
        std::uint64_t now_us,
        std::int64_t& out_drift_us
    ) noexcept;

private:
    bool has_audio_ = false;
    std::uint64_t last_audio_pts_us_ = 0;
    std::uint64_t last_audio_rx_us_ = 0;
    bool has_monotonic_anchor_ = false;
    std::uint64_t anchor_pts_us_ = 0;
    std::uint64_t anchor_now_us_ = 0;
    std::uint64_t max_returned_pts_us_ = 0;
};

class SyntheticAvBackend {
public:
    static std::vector<std::uint8_t> generate_code_grid_rgba(
        std::uint32_t width,
        std::uint32_t height,
        std::uint32_t tick,
        bool move_cursor
    );
    static std::uint64_t hash_rgba(std::span<const std::uint8_t> rgba) noexcept;
    static VideoFrame encode_synthetic_frame(
        std::uint32_t frame_id,
        std::uint64_t pts_us,
        VideoCodec codec,
        std::uint32_t width,
        std::uint32_t height,
        std::span<const std::uint8_t> rgba,
        bool keyframe,
        bool refinement
    );
    static bool decode_synthetic_frame(
        const VideoFrame& frame,
        std::uint32_t& out_width,
        std::uint32_t& out_height,
        std::uint64_t& out_hash
    ) noexcept;
    static std::vector<std::int16_t> generate_sine_pcm_440hz(
        int sample_rate,
        int channels,
        int frame_size_per_channel,
        std::uint64_t sample_offset
    );
};

}
