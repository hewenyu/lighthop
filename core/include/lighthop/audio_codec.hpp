#pragma once

#include "lighthop_core.h"

#include <cstdint>
#include <span>
#include <vector>

struct OpusEncoder;
struct OpusDecoder;

namespace lighthop::audio {

inline constexpr int kDefaultSampleRate = 48000;
inline constexpr int kDefaultBitrate = 64000;

class OpusCodec {
public:
    OpusCodec() = default;
    ~OpusCodec();

    OpusCodec(const OpusCodec&) = delete;
    OpusCodec& operator=(const OpusCodec&) = delete;
    OpusCodec(OpusCodec&& other) noexcept;
    OpusCodec& operator=(OpusCodec&& other) noexcept;

    static lh_error_t create(int sample_rate, int channels, int bitrate, OpusCodec& out_codec);

    int sample_rate() const noexcept { return sample_rate_; }
    int channels() const noexcept { return channels_; }
    int lookahead_samples() const noexcept;

    lh_error_t encode(
        std::span<const std::int16_t> pcm,
        int frame_size_per_channel,
        std::vector<std::uint8_t>& out_packet
    );

    lh_error_t encode_float(
        std::span<const float> pcm,
        int frame_size_per_channel,
        std::vector<std::uint8_t>& out_packet
    );

    lh_error_t decode(
        std::span<const std::uint8_t> packet,
        int frame_size_per_channel,
        std::vector<std::int16_t>& out_pcm
    );

    lh_error_t decode_float(
        std::span<const std::uint8_t> packet,
        int frame_size_per_channel,
        std::vector<float>& out_pcm
    );

    lh_error_t decode_plc(
        int frame_size_per_channel,
        std::vector<std::int16_t>& out_pcm
    );

    lh_error_t decode_plc_float(
        int frame_size_per_channel,
        std::vector<float>& out_pcm
    );

private:
    void reset() noexcept;

    OpusEncoder* encoder_ = nullptr;
    OpusDecoder* decoder_ = nullptr;
    int sample_rate_ = 0;
    int channels_ = 0;
};

}
