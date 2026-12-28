#include "lighthop/platform.hpp"

#include <libyuv/convert.h>
#include <libyuv/convert_argb.h>
#include <wels/codec_api.h>

namespace lighthop::platform {
namespace {

void release_encoder(ISVCEncoder* codec) {
    codec->Uninitialize();
    WelsDestroySVCEncoder(codec);
}

void release_decoder(ISVCDecoder* codec) {
    codec->Uninitialize();
    WelsDestroyDecoder(codec);
}

class Encoder final : public IVideoEncoder {
public:
    av::CodecCapabilities capabilities() const noexcept override { return {true, false, false}; }

    lh_error_t configure(av::VideoCodec codec, std::uint32_t width, std::uint32_t height,
                         std::uint32_t bitrate, std::uint32_t fps) override {
        if (codec != av::VideoCodec::H264_420 || width < 16 || height < 16 ||
            width > 3840 || height > 2160 || (width | height) % 2 || fps == 0 || fps > 60 ||
            bitrate < 64000 || bitrate > 50000000) return LH_ERR_INVALID_ARG;
        ISVCEncoder* enc = nullptr;
        if (WelsCreateSVCEncoder(&enc) != 0 || !enc) return LH_ERR_CODEC;
        codec_.reset(enc);
        SEncParamExt params{};
        if (enc->GetDefaultParams(&params) != cmResultSuccess) return LH_ERR_CODEC;
        params.iUsageType = SCREEN_CONTENT_REAL_TIME;
        params.iPicWidth = static_cast<int>(width);
        params.iPicHeight = static_cast<int>(height);
        params.fMaxFrameRate = static_cast<float>(fps);
        params.iTargetBitrate = static_cast<int>(bitrate);
        params.iMaxBitrate = static_cast<int>(bitrate);
        params.iRCMode = RC_TIMESTAMP_MODE;
        params.bEnableFrameSkip = true;
        params.bEnableAdaptiveQuant = false;
        params.bEnableBackgroundDetection = false;
        params.uiIntraPeriod = fps * 2u;
        params.iSpatialLayerNum = 1;
        params.iTemporalLayerNum = 1;
        params.iMultipleThreadIdc = 1;
        auto& layer = params.sSpatialLayers[0];
        layer.iVideoWidth = params.iPicWidth;
        layer.iVideoHeight = params.iPicHeight;
        layer.fFrameRate = params.fMaxFrameRate;
        layer.iSpatialBitrate = params.iTargetBitrate;
        layer.iMaxSpatialBitrate = params.iMaxBitrate;
        layer.uiProfileIdc = PRO_BASELINE;
        if (enc->InitializeExt(&params) != cmResultSuccess) {
            codec_.reset();
            return LH_ERR_CODEC;
        }
        width_ = width;
        height_ = height;
        target_bitrate_ = bitrate;
        start_us_ = 0;
        yuv_.resize(static_cast<std::size_t>(width) * height * 3u / 2u);
        return LH_OK;
    }

    lh_error_t update_bitrate(std::uint32_t bitrate) override {
        if (!codec_) return LH_ERR_INVALID_STATE;
        if (bitrate < 64000 || bitrate > 50000000) return LH_ERR_INVALID_ARG;
        SBitrateInfo layer_info{SPATIAL_LAYER_0, static_cast<int>(bitrate)};
        SBitrateInfo all_info{SPATIAL_LAYER_ALL, static_cast<int>(bitrate)};
        // Raise max before target when increasing, and lower target before max when decreasing.
        if (bitrate >= target_bitrate_) {
            if (codec_->SetOption(ENCODER_OPTION_MAX_BITRATE, &layer_info) != cmResultSuccess) return LH_ERR_CODEC;
            if (codec_->SetOption(ENCODER_OPTION_MAX_BITRATE, &all_info) != cmResultSuccess) return LH_ERR_CODEC;
            if (codec_->SetOption(ENCODER_OPTION_BITRATE, &layer_info) != cmResultSuccess) return LH_ERR_CODEC;
            if (codec_->SetOption(ENCODER_OPTION_BITRATE, &all_info) != cmResultSuccess) return LH_ERR_CODEC;
        } else {
            if (codec_->SetOption(ENCODER_OPTION_BITRATE, &layer_info) != cmResultSuccess) return LH_ERR_CODEC;
            if (codec_->SetOption(ENCODER_OPTION_BITRATE, &all_info) != cmResultSuccess) return LH_ERR_CODEC;
            if (codec_->SetOption(ENCODER_OPTION_MAX_BITRATE, &layer_info) != cmResultSuccess) return LH_ERR_CODEC;
            if (codec_->SetOption(ENCODER_OPTION_MAX_BITRATE, &all_info) != cmResultSuccess) return LH_ERR_CODEC;
        }
        target_bitrate_ = bitrate;
        return LH_OK;
    }

    lh_error_t encode(const VideoFrameRaw& raw, bool force, av::VideoFrame& out) override {
        if (!codec_) return LH_ERR_INVALID_STATE;
        if (raw.width != width_ || raw.height != height_ ||
            raw.bgra.size() != static_cast<std::size_t>(width_) * height_ * 4u) {
            return LH_ERR_INVALID_ARG;
        }
        out = {};
        const int w = static_cast<int>(width_);
        const int h = static_cast<int>(height_);
        const std::size_t y_bytes = static_cast<std::size_t>(width_) * static_cast<std::size_t>(height_);
        SSourcePicture pic{};
        pic.iPicWidth = w;
        pic.iPicHeight = h;
        pic.iColorFormat = videoFormatI420;
        if (!start_us_ || raw.pts_us < start_us_) start_us_ = raw.pts_us;
        pic.uiTimeStamp = static_cast<long long>((raw.pts_us - start_us_) / 1000u);
        pic.iStride[0] = w;
        pic.iStride[1] = pic.iStride[2] = w / 2;
        pic.pData[0] = yuv_.data();
        pic.pData[1] = yuv_.data() + y_bytes;
        pic.pData[2] = pic.pData[1] + y_bytes / 4u;
        if (libyuv::ARGBToI420(raw.bgra.data(), w * 4, pic.pData[0], w, pic.pData[1], w / 2,
                               pic.pData[2], w / 2, w, h) != 0) return LH_ERR_CODEC;
        if (force) codec_->ForceIntraFrame(true);
        SFrameBSInfo info{};
        if (codec_->EncodeFrame(&pic, &info) != cmResultSuccess) return LH_ERR_CODEC;
        if (info.eFrameType == videoFrameTypeSkip) return LH_OK;
        out.frame_id = ++frame_id_;
        out.pts_us = raw.pts_us;
        out.keyframe = info.eFrameType == videoFrameTypeIDR;
        for (int i = 0; i < info.iLayerNum; ++i) {
            const auto& layer = info.sLayerInfo[i];
            int bytes = 0;
            for (int j = 0; j < layer.iNalCount; ++j) bytes += layer.pNalLengthInByte[j];
            out.bitstream.insert(out.bitstream.end(), layer.pBsBuf, layer.pBsBuf + bytes);
        }
        return out.bitstream.empty() ? LH_ERR_CODEC : LH_OK;
    }

private:
    std::unique_ptr<ISVCEncoder, decltype(&release_encoder)> codec_{nullptr, release_encoder};
    std::uint32_t width_ = 0, height_ = 0, frame_id_ = 0, target_bitrate_ = 0;
    std::uint64_t start_us_ = 0;
    std::vector<std::uint8_t> yuv_;
};

class Decoder final : public IVideoDecoder {
public:
    av::CodecCapabilities capabilities() const noexcept override { return {true, false, false}; }

    lh_error_t configure(av::VideoCodec codec) override {
        if (codec != av::VideoCodec::H264_420) return LH_ERR_INVALID_ARG;
        ISVCDecoder* dec = nullptr;
        if (WelsCreateDecoder(&dec) != 0 || !dec) return LH_ERR_CODEC;
        codec_.reset(dec);
        SDecodingParam params{};
        params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
        if (dec->Initialize(&params) != 0) {
            codec_.reset();
            return LH_ERR_CODEC;
        }
        return LH_OK;
    }

    lh_error_t decode(const av::VideoFrame& frame, VideoFrameRaw& raw) override {
        if (!codec_) return LH_ERR_INVALID_STATE;
        if (frame.codec != av::VideoCodec::H264_420 || frame.bitstream.empty() ||
            frame.bitstream.size() > av::kMaxVideoFragCount * av::kMaxVideoFragPayloadBytes) return LH_ERR_INVALID_ARG;
        SBufferInfo info{};
        unsigned char* data[3]{};
        const auto rc = codec_->DecodeFrameNoDelay(frame.bitstream.data(), static_cast<int>(frame.bitstream.size()), data, &info);
        if (rc != dsErrorFree || !info.iBufferStatus || !data[0] || !data[1] || !data[2]) return LH_ERR_CODEC;
        const auto& buffer = info.UsrData.sSystemBuffer;
        const int w = buffer.iWidth;
        const int h = buffer.iHeight;
        if (w < 16 || h < 16 || w > 3840 || h > 2160) return LH_ERR_CODEC;
        raw.width = static_cast<unsigned>(w);
        raw.height = static_cast<unsigned>(h);
        raw.pts_us = frame.pts_us;
        raw.bgra.resize(static_cast<std::size_t>(raw.width) * raw.height * 4u);
        const int result = libyuv::I420ToARGB(data[0], buffer.iStride[0], data[1], buffer.iStride[1],
            data[2], buffer.iStride[1], raw.bgra.data(), w * 4, w, h);
        return result == 0 ? LH_OK : LH_ERR_CODEC;
    }

private:
    std::unique_ptr<ISVCDecoder, decltype(&release_decoder)> codec_{nullptr, release_decoder};
};

}

std::unique_ptr<IVideoEncoder> create_platform_video_encoder() { return std::make_unique<Encoder>(); }
std::unique_ptr<IVideoDecoder> create_platform_video_decoder() { return std::make_unique<Decoder>(); }

}
