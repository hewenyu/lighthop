#include "lighthop/audio_codec.hpp"

#include <opus.h>

#include <cstddef>
#include <limits>
#include <utility>

namespace lighthop::audio {

namespace {

constexpr std::size_t kMaxOpusPacketBytes = 4000;

bool is_supported_sample_rate(int sample_rate) noexcept {
    return sample_rate == 8000
        || sample_rate == 12000
        || sample_rate == 16000
        || sample_rate == 24000
        || sample_rate == 48000;
}

}

OpusCodec::~OpusCodec() {
    reset();
}

OpusCodec::OpusCodec(OpusCodec&& other) noexcept
    : encoder_(std::exchange(other.encoder_, nullptr)),
      decoder_(std::exchange(other.decoder_, nullptr)),
      sample_rate_(std::exchange(other.sample_rate_, 0)),
      channels_(std::exchange(other.channels_, 0)) {}

OpusCodec& OpusCodec::operator=(OpusCodec&& other) noexcept {
    if (this != &other) {
        reset();
        encoder_ = std::exchange(other.encoder_, nullptr);
        decoder_ = std::exchange(other.decoder_, nullptr);
        sample_rate_ = std::exchange(other.sample_rate_, 0);
        channels_ = std::exchange(other.channels_, 0);
    }
    return *this;
}

void OpusCodec::reset() noexcept {
    if (encoder_ != nullptr) {
        opus_encoder_destroy(encoder_);
        encoder_ = nullptr;
    }
    if (decoder_ != nullptr) {
        opus_decoder_destroy(decoder_);
        decoder_ = nullptr;
    }
    sample_rate_ = 0;
    channels_ = 0;
}

lh_error_t OpusCodec::create(int sample_rate, int channels, int bitrate, OpusCodec& out_codec) {
    out_codec.reset();
    if (!is_supported_sample_rate(sample_rate) || (channels != 1 && channels != 2) || bitrate <= 0) {
        return LH_ERR_INVALID_ARG;
    }

    int err = OPUS_OK;
    OpusEncoder* encoder = opus_encoder_create(sample_rate, channels, OPUS_APPLICATION_AUDIO, &err);
    if (encoder == nullptr || err != OPUS_OK) {
        if (encoder != nullptr) opus_encoder_destroy(encoder);
        return LH_ERR_CODEC;
    }

    if (opus_encoder_ctl(encoder, OPUS_SET_BITRATE(bitrate)) != OPUS_OK) {
        opus_encoder_destroy(encoder);
        return LH_ERR_CODEC;
    }

    OpusDecoder* decoder = opus_decoder_create(sample_rate, channels, &err);
    if (decoder == nullptr || err != OPUS_OK) {
        opus_encoder_destroy(encoder);
        if (decoder != nullptr) opus_decoder_destroy(decoder);
        return LH_ERR_CODEC;
    }

    out_codec.encoder_ = encoder;
    out_codec.decoder_ = decoder;
    out_codec.sample_rate_ = sample_rate;
    out_codec.channels_ = channels;
    return LH_OK;
}

lh_error_t OpusCodec::encode(
    std::span<const std::int16_t> pcm,
    int frame_size_per_channel,
    std::vector<std::uint8_t>& out_packet
) {
    out_packet.clear();
    if (encoder_ == nullptr || frame_size_per_channel <= 0 || channels_ <= 0) {
        return LH_ERR_INVALID_STATE;
    }
    const std::size_t expected_samples = static_cast<std::size_t>(frame_size_per_channel) * static_cast<std::size_t>(channels_);
    if (pcm.size() != expected_samples) {
        return LH_ERR_INVALID_ARG;
    }

    out_packet.resize(kMaxOpusPacketBytes);
    const opus_int32 encoded = opus_encode(
        encoder_,
        pcm.data(),
        frame_size_per_channel,
        out_packet.data(),
        static_cast<opus_int32>(out_packet.size())
    );
    if (encoded < 0) {
        out_packet.clear();
        return LH_ERR_CODEC;
    }
    out_packet.resize(static_cast<std::size_t>(encoded));
    return LH_OK;
}

lh_error_t OpusCodec::decode(
    std::span<const std::uint8_t> packet,
    int frame_size_per_channel,
    std::vector<std::int16_t>& out_pcm
) {
    out_pcm.clear();
    if (decoder_ == nullptr || frame_size_per_channel <= 0 || channels_ <= 0) {
        return LH_ERR_INVALID_STATE;
    }
    if (packet.empty() || packet.size() > static_cast<std::size_t>(std::numeric_limits<opus_int32>::max())) {
        return LH_ERR_CODEC;
    }

    const std::size_t capacity = static_cast<std::size_t>(frame_size_per_channel) * static_cast<std::size_t>(channels_);
    out_pcm.resize(capacity);
    const int decoded_per_channel = opus_decode(
        decoder_,
        packet.data(),
        static_cast<opus_int32>(packet.size()),
        out_pcm.data(),
        frame_size_per_channel,
        0
    );
    if (decoded_per_channel <= 0) {
        out_pcm.clear();
        return LH_ERR_CODEC;
    }
    out_pcm.resize(static_cast<std::size_t>(decoded_per_channel) * static_cast<std::size_t>(channels_));
    return LH_OK;
}

int OpusCodec::lookahead_samples() const noexcept {
    if (encoder_ == nullptr) return 0;
    opus_int32 lookahead = 0;
    if (opus_encoder_ctl(encoder_, OPUS_GET_LOOKAHEAD(&lookahead)) != OPUS_OK || lookahead < 0) {
        return 0;
    }
    return static_cast<int>(lookahead);
}

lh_error_t OpusCodec::encode_float(
    std::span<const float> pcm,
    int frame_size_per_channel,
    std::vector<std::uint8_t>& out_packet
) {
    out_packet.clear();
    if (encoder_ == nullptr || frame_size_per_channel <= 0 || channels_ <= 0) {
        return LH_ERR_INVALID_STATE;
    }
    const std::size_t expected_samples = static_cast<std::size_t>(frame_size_per_channel) * static_cast<std::size_t>(channels_);
    if (pcm.size() != expected_samples) {
        return LH_ERR_INVALID_ARG;
    }

    out_packet.resize(kMaxOpusPacketBytes);
    const opus_int32 encoded = opus_encode_float(
        encoder_,
        pcm.data(),
        frame_size_per_channel,
        out_packet.data(),
        static_cast<opus_int32>(out_packet.size())
    );
    if (encoded < 0) {
        out_packet.clear();
        return LH_ERR_CODEC;
    }
    out_packet.resize(static_cast<std::size_t>(encoded));
    return LH_OK;
}

lh_error_t OpusCodec::decode_float(
    std::span<const std::uint8_t> packet,
    int frame_size_per_channel,
    std::vector<float>& out_pcm
) {
    out_pcm.clear();
    if (decoder_ == nullptr || frame_size_per_channel <= 0 || channels_ <= 0) {
        return LH_ERR_INVALID_STATE;
    }
    if (packet.empty() || packet.size() > static_cast<std::size_t>(std::numeric_limits<opus_int32>::max())) {
        return LH_ERR_CODEC;
    }

    const std::size_t capacity = static_cast<std::size_t>(frame_size_per_channel) * static_cast<std::size_t>(channels_);
    out_pcm.resize(capacity);
    const int decoded_per_channel = opus_decode_float(
        decoder_,
        packet.data(),
        static_cast<opus_int32>(packet.size()),
        out_pcm.data(),
        frame_size_per_channel,
        0
    );
    if (decoded_per_channel <= 0) {
        out_pcm.clear();
        return LH_ERR_CODEC;
    }
    out_pcm.resize(static_cast<std::size_t>(decoded_per_channel) * static_cast<std::size_t>(channels_));
    return LH_OK;
}

lh_error_t OpusCodec::decode_plc(
    int frame_size_per_channel,
    std::vector<std::int16_t>& out_pcm
) {
    out_pcm.clear();
    if (decoder_ == nullptr || frame_size_per_channel <= 0 || channels_ <= 0) {
        return LH_ERR_INVALID_STATE;
    }

    const std::size_t capacity = static_cast<std::size_t>(frame_size_per_channel) * static_cast<std::size_t>(channels_);
    out_pcm.resize(capacity);
    const int decoded_per_channel = opus_decode(
        decoder_,
        nullptr,
        0,
        out_pcm.data(),
        frame_size_per_channel,
        0
    );
    if (decoded_per_channel <= 0) {
        out_pcm.clear();
        return LH_ERR_CODEC;
    }
    out_pcm.resize(static_cast<std::size_t>(decoded_per_channel) * static_cast<std::size_t>(channels_));
    return LH_OK;
}

lh_error_t OpusCodec::decode_plc_float(
    int frame_size_per_channel,
    std::vector<float>& out_pcm
) {
    out_pcm.clear();
    if (decoder_ == nullptr || frame_size_per_channel <= 0 || channels_ <= 0) {
        return LH_ERR_INVALID_STATE;
    }

    const std::size_t capacity = static_cast<std::size_t>(frame_size_per_channel) * static_cast<std::size_t>(channels_);
    out_pcm.resize(capacity);
    const int decoded_per_channel = opus_decode_float(
        decoder_,
        nullptr,
        0,
        out_pcm.data(),
        frame_size_per_channel,
        0
    );
    if (decoded_per_channel <= 0) {
        out_pcm.clear();
        return LH_ERR_CODEC;
    }
    out_pcm.resize(static_cast<std::size_t>(decoded_per_channel) * static_cast<std::size_t>(channels_));
    return LH_OK;
}

}
