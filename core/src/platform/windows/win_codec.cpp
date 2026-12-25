#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <mfapi.h>
#include <mftransform.h>

namespace lighthop::platform {

namespace {

class WinVideoEncoder final : public IVideoEncoder {
public:
    WinVideoEncoder() { (void)::MFStartup(MF_VERSION, MFSTARTUP_LITE); }
    ~WinVideoEncoder() override { (void)::MFShutdown(); }

    av::CodecCapabilities capabilities() const noexcept override { return {true, false, false}; }

    lh_error_t configure(av::VideoCodec codec, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) override {
        codec_ = codec;
        return LH_OK;
    }

    lh_error_t update_bitrate(std::uint32_t) override { return LH_OK; }

    lh_error_t encode(const VideoFrameRaw& raw, bool force_keyframe, av::VideoFrame& out_frame) override {
        if (raw.width == 0u || raw.height == 0u) return LH_ERR_INVALID_ARG;
        const std::uint32_t id = ++frame_id_;
        out_frame = av::SyntheticAvBackend::encode_synthetic_frame(
            id, raw.pts_us, codec_, raw.width, raw.height, raw.bgra, force_keyframe || id == 1u, false);
        return LH_OK;
    }

private:
    av::VideoCodec codec_ = av::VideoCodec::H264_420;
    std::uint32_t frame_id_ = 0;
};

class WinVideoDecoder final : public IVideoDecoder {
public:
    WinVideoDecoder() { (void)::MFStartup(MF_VERSION, MFSTARTUP_LITE); }
    ~WinVideoDecoder() override { (void)::MFShutdown(); }

    av::CodecCapabilities capabilities() const noexcept override { return {true, false, false}; }

    lh_error_t configure(av::VideoCodec) override { return LH_OK; }

    lh_error_t decode(const av::VideoFrame& encoded, VideoFrameRaw& out_raw) override {
        if (encoded.bitstream.size() < 5u || encoded.bitstream.size() > (8u << 20)) {
            return LH_ERR_INVALID_ARG;
        }
        std::uint64_t hash = 0;
        if (!av::SyntheticAvBackend::decode_synthetic_frame(encoded, out_raw.width, out_raw.height, hash)) {
            return LH_ERR_INVALID_ARG;
        }
        out_raw.pts_us = encoded.pts_us;
        return LH_OK;
    }
};

}

std::unique_ptr<IVideoEncoder> create_platform_video_encoder() {
    return std::make_unique<WinVideoEncoder>();
}

std::unique_ptr<IVideoDecoder> create_platform_video_decoder() {
    return std::make_unique<WinVideoDecoder>();
}

}
