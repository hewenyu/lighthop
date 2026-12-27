#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <mfapi.h>
#include <mferror.h>
#include <mftransform.h>
#include <strmif.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

namespace lighthop::platform {

namespace {

constexpr GUID kClsidH264EncoderMft = {
    0x6ca50344u, 0x051au, 0x4dedu, {0x97u, 0x79u, 0xa4u, 0x33u, 0x05u, 0x16u, 0x5eu, 0x35u}
};
constexpr GUID kClsidH264DecoderMft = {
    0x62ce7e72u, 0x4c71u, 0x4d20u, {0xb1u, 0x5du, 0x45u, 0x28u, 0x31u, 0xa8u, 0x7du, 0x9du}
};
constexpr GUID kIidCodecApi = {
    0x901db4c7u, 0x31ceu, 0x41a2u, {0x85u, 0xdcu, 0x8fu, 0xa0u, 0xbfu, 0x41u, 0xb8u, 0xdau}
};
constexpr GUID kCodecApiLowLatencyMode = {
    0x9c27891au, 0xed7au, 0x40e1u, {0x88u, 0xe8u, 0xb2u, 0x27u, 0x27u, 0xa0u, 0x24u, 0xeeu}
};
constexpr GUID kCodecApiMeanBitRate = {
    0xf7222374u, 0x2144u, 0x4815u, {0xb5u, 0x50u, 0xa3u, 0x7fu, 0x8eu, 0x12u, 0xeeu, 0x52u}
};
constexpr GUID kCodecApiGopSize = {
    0x95f31b26u, 0x95a4u, 0x41aau, {0x93u, 0x03u, 0x24u, 0x6au, 0x7fu, 0xc6u, 0xeeu, 0xf1u}
};
constexpr GUID kCodecApiForceKeyFrame = {
    0x398c1b98u, 0x8353u, 0x475au, {0x9eu, 0xf2u, 0x8fu, 0x26u, 0x5du, 0x26u, 0x03u, 0x45u}
};
constexpr UINT32 kH264ProfileBase = 66u;

struct ComScope {
    bool initialized = false;
    ComScope() noexcept {
        const HRESULT hr = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        initialized = SUCCEEDED(hr);
    }
    ~ComScope() noexcept {
        if (initialized) ::CoUninitialize();
    }
    ComScope(const ComScope&) = delete;
    ComScope& operator=(const ComScope&) = delete;
};

std::uint8_t clamp_u8(int v) noexcept {
    if (v < 0) return 0u;
    if (v > 255) return 255u;
    return static_cast<std::uint8_t>(v);
}

void bgra_to_nv12(
    const std::uint8_t* bgra,
    std::uint32_t width,
    std::uint32_t height,
    std::uint8_t* dst_y,
    std::uint32_t stride_y,
    std::uint8_t* dst_uv,
    std::uint32_t stride_uv
) noexcept {
    for (std::uint32_t y = 0; y < height; ++y) {
        const std::uint8_t* row = bgra + static_cast<std::size_t>(y) * width * 4u;
        std::uint8_t* y_out = dst_y + static_cast<std::size_t>(y) * stride_y;
        for (std::uint32_t x = 0; x < width; ++x) {
            const int b = row[x * 4u];
            const int g = row[x * 4u + 1u];
            const int r = row[x * 4u + 2u];
            y_out[x] = clamp_u8(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
        }
    }
    for (std::uint32_t y = 0; y + 1u < height; y += 2u) {
        const std::uint8_t* r0 = bgra + static_cast<std::size_t>(y) * width * 4u;
        const std::uint8_t* r1 = bgra + static_cast<std::size_t>(y + 1u) * width * 4u;
        std::uint8_t* uv_out = dst_uv + static_cast<std::size_t>(y / 2u) * stride_uv;
        for (std::uint32_t x = 0; x + 1u < width; x += 2u) {
            const std::size_t o0 = static_cast<std::size_t>(x) * 4u;
            const std::size_t o1 = static_cast<std::size_t>(x + 1u) * 4u;
            const int b = (r0[o0] + r0[o1] + r1[o0] + r1[o1] + 2) >> 2;
            const int g = (r0[o0 + 1u] + r0[o1 + 1u] + r1[o0 + 1u] + r1[o1 + 1u] + 2) >> 2;
            const int r = (r0[o0 + 2u] + r0[o1 + 2u] + r1[o0 + 2u] + r1[o1 + 2u] + 2) >> 2;
            uv_out[x] = clamp_u8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
            uv_out[x + 1u] = clamp_u8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
        }
    }
}

void nv12_to_bgra(
    const std::uint8_t* src_y,
    std::uint32_t stride_y,
    const std::uint8_t* src_uv,
    std::uint32_t stride_uv,
    std::uint32_t off_x,
    std::uint32_t off_y,
    std::uint32_t width,
    std::uint32_t height,
    std::uint8_t* bgra
) noexcept {
    for (std::uint32_t y = 0; y < height; ++y) {
        const std::uint32_t sy = off_y + y;
        const std::uint8_t* y_row = src_y + static_cast<std::size_t>(sy) * stride_y;
        const std::uint8_t* uv_row = src_uv + static_cast<std::size_t>(sy / 2u) * stride_uv;
        std::uint8_t* out = bgra + static_cast<std::size_t>(y) * width * 4u;
        for (std::uint32_t x = 0; x < width; ++x) {
            const std::uint32_t sx = off_x + x;
            const int c = static_cast<int>(y_row[sx]) - 16;
            const int d = static_cast<int>(uv_row[(sx & ~1u)]) - 128;
            const int e = static_cast<int>(uv_row[(sx & ~1u) + 1u]) - 128;
            const int c298 = 298 * c + 128;
            out[x * 4u] = clamp_u8((c298 + 516 * d) >> 8);
            out[x * 4u + 1u] = clamp_u8((c298 - 100 * d - 208 * e) >> 8);
            out[x * 4u + 2u] = clamp_u8((c298 + 409 * e) >> 8);
            out[x * 4u + 3u] = 255u;
        }
    }
}

bool has_annex_b_start_code(std::span<const std::uint8_t> data) noexcept {
    if (data.size() >= 4u && data[0] == 0u && data[1] == 0u && data[2] == 0u && data[3] == 1u) return true;
    if (data.size() >= 3u && data[0] == 0u && data[1] == 0u && data[2] == 1u) return true;
    return false;
}

void inspect_h264_nals(std::span<const std::uint8_t> data, bool& has_sps, bool& has_idr, bool& has_aud) noexcept {
    has_sps = false;
    has_idr = false;
    has_aud = false;
    for (std::size_t i = 0; i + 3u < data.size(); ++i) {
        std::size_t sc = 0;
        if (data[i] == 0u && data[i + 1u] == 0u && data[i + 2u] == 1u) sc = 3u;
        else if (i + 4u < data.size() && data[i] == 0u && data[i + 1u] == 0u && data[i + 2u] == 0u && data[i + 3u] == 1u) sc = 4u;
        if (sc == 0u) continue;
        const std::uint8_t nt = data[i + sc] & 0x1Fu;
        if (nt == 7u) has_sps = true;
        else if (nt == 5u) has_idr = true;
        else if (nt == 9u) has_aud = true;
        i += sc;
    }
}

void set_codec_api_bool(ICodecAPI* api, const GUID& param, bool value) noexcept {
    if (!api) return;
    VARIANT v{};
    v.vt = VT_BOOL;
    v.boolVal = value ? VARIANT_TRUE : VARIANT_FALSE;
    (void)api->SetValue(&param, &v);
}

void set_codec_api_u32(ICodecAPI* api, const GUID& param, std::uint32_t value) noexcept {
    if (!api) return;
    VARIANT v{};
    v.vt = VT_UI4;
    v.ulVal = value;
    (void)api->SetValue(&param, &v);
}

class WinVideoEncoder final : public IVideoEncoder {
public:
    WinVideoEncoder() { mf_ok_ = SUCCEEDED(::MFStartup(MF_VERSION, MFSTARTUP_LITE)); }
    ~WinVideoEncoder() override {
        destroy();
        if (mf_ok_) (void)::MFShutdown();
    }

    av::CodecCapabilities capabilities() const noexcept override { return {true, false, false}; }

    lh_error_t configure(
        av::VideoCodec codec,
        std::uint32_t width,
        std::uint32_t height,
        std::uint32_t bitrate_bps,
        std::uint32_t fps
    ) override {
        destroy();
        if (!mf_ok_) return LH_ERR_CODEC;
        if (codec != av::VideoCodec::H264_420 || width < 64u || height < 64u ||
            width > 1920u || height > 1080u || ((width | height) & 1u) != 0u ||
            fps == 0u || fps > 60u || bitrate_bps < 64000u || bitrate_bps > 50000000u) {
            return LH_ERR_INVALID_ARG;
        }
        ComScope com;
        IMFTransform* mft = nullptr;
        if (FAILED(::CoCreateInstance(kClsidH264EncoderMft, nullptr, CLSCTX_INPROC_SERVER,
                __uuidof(IMFTransform), reinterpret_cast<void**>(&mft))) || !mft) {
            return LH_ERR_CODEC;
        }
        mft_ = mft;

        IMFAttributes* attrs = nullptr;
        if (SUCCEEDED(mft_->GetAttributes(&attrs)) && attrs) {
            (void)attrs->SetUINT32(MF_LOW_LATENCY, TRUE);
            attrs->Release();
        }
        (void)mft_->QueryInterface(kIidCodecApi, reinterpret_cast<void**>(&codec_api_));
        set_codec_api_bool(codec_api_, kCodecApiLowLatencyMode, true);
        set_codec_api_u32(codec_api_, kCodecApiGopSize, fps * 2u);
        set_codec_api_u32(codec_api_, kCodecApiMeanBitRate, bitrate_bps);

        IMFMediaType* out_type = nullptr;
        if (FAILED(::MFCreateMediaType(&out_type)) || !out_type) {
            destroy();
            return LH_ERR_CODEC;
        }
        (void)out_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        (void)out_type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_H264);
        (void)out_type->SetUINT32(MF_MT_AVG_BITRATE, bitrate_bps);
        (void)out_type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        (void)out_type->SetUINT32(MF_MT_MPEG2_PROFILE, kH264ProfileBase);
        (void)::MFSetAttributeSize(out_type, MF_MT_FRAME_SIZE, width, height);
        (void)::MFSetAttributeRatio(out_type, MF_MT_FRAME_RATE, fps, 1u);
        (void)::MFSetAttributeRatio(out_type, MF_MT_PIXEL_ASPECT_RATIO, 1u, 1u);
        const HRESULT hr_out = mft_->SetOutputType(0u, out_type, 0u);
        out_type->Release();
        if (FAILED(hr_out)) {
            destroy();
            return LH_ERR_CODEC;
        }

        IMFMediaType* in_type = nullptr;
        if (FAILED(::MFCreateMediaType(&in_type)) || !in_type) {
            destroy();
            return LH_ERR_CODEC;
        }
        (void)in_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        (void)in_type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
        (void)in_type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        (void)::MFSetAttributeSize(in_type, MF_MT_FRAME_SIZE, width, height);
        (void)::MFSetAttributeRatio(in_type, MF_MT_FRAME_RATE, fps, 1u);
        (void)::MFSetAttributeRatio(in_type, MF_MT_PIXEL_ASPECT_RATIO, 1u, 1u);
        const HRESULT hr_in = mft_->SetInputType(0u, in_type, 0u);
        in_type->Release();
        if (FAILED(hr_in)) {
            destroy();
            return LH_ERR_CODEC;
        }

        IMFMediaType* cur_out = nullptr;
        if (SUCCEEDED(mft_->GetOutputCurrentType(0u, &cur_out)) && cur_out) {
            UINT32 hdr_len = 0;
            if (SUCCEEDED(cur_out->GetBlobSize(MF_MT_MPEG_SEQUENCE_HEADER, &hdr_len)) && hdr_len > 0u) {
                seq_header_.resize(hdr_len);
                if (FAILED(cur_out->GetBlob(MF_MT_MPEG_SEQUENCE_HEADER, seq_header_.data(), hdr_len, &hdr_len))) {
                    seq_header_.clear();
                }
            }
            cur_out->Release();
        }

        MFT_INPUT_STREAM_INFO in_info{};
        if (SUCCEEDED(mft_->GetInputStreamInfo(0u, &in_info))) {
            min_input_bytes_ = in_info.cbSize;
        }
        MFT_OUTPUT_STREAM_INFO out_info{};
        if (SUCCEEDED(mft_->GetOutputStreamInfo(0u, &out_info))) {
            out_flags_ = out_info.dwFlags;
            out_buf_bytes_ = out_info.cbSize;
        }

        if (FAILED(mft_->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)) ||
            FAILED(mft_->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0))) {
            destroy();
            return LH_ERR_CODEC;
        }

        codec_ = codec;
        width_ = width;
        height_ = height;
        fps_ = fps;
        start_us_ = 0u;
        return LH_OK;
    }

    lh_error_t update_bitrate(std::uint32_t bitrate_bps) override {
        if (!mft_) return LH_ERR_INVALID_STATE;
        if (bitrate_bps < 64000u || bitrate_bps > 50000000u) return LH_ERR_INVALID_ARG;
        ComScope com;
        set_codec_api_u32(codec_api_, kCodecApiMeanBitRate, bitrate_bps);
        return LH_OK;
    }

    lh_error_t encode(const VideoFrameRaw& raw, bool force_keyframe, av::VideoFrame& out_frame) override {
        out_frame = {};
        if (!mft_) return LH_ERR_INVALID_STATE;
        if (raw.width != width_ || raw.height != height_ ||
            raw.bgra.size() != static_cast<std::size_t>(width_) * height_ * 4u) {
            return LH_ERR_INVALID_ARG;
        }
        ComScope com;
        if (force_keyframe) {
            set_codec_api_u32(codec_api_, kCodecApiForceKeyFrame, 1u);
        }

        const DWORD nv12_bytes = static_cast<DWORD>(static_cast<std::size_t>(width_) * height_ * 3u / 2u);
        const DWORD alloc_bytes = std::max(nv12_bytes, min_input_bytes_);
        IMFMediaBuffer* in_buf = nullptr;
        if (FAILED(::MFCreateMemoryBuffer(alloc_bytes, &in_buf)) || !in_buf) return LH_ERR_OUT_OF_MEMORY;
        BYTE* dst = nullptr;
        if (FAILED(in_buf->Lock(&dst, nullptr, nullptr)) || !dst) {
            in_buf->Release();
            return LH_ERR_CODEC;
        }
        bgra_to_nv12(
            raw.bgra.data(),
            width_,
            height_,
            dst,
            width_,
            dst + static_cast<std::size_t>(width_) * height_,
            width_);
        (void)in_buf->Unlock();
        (void)in_buf->SetCurrentLength(nv12_bytes);

        IMFSample* in_sample = nullptr;
        if (FAILED(::MFCreateSample(&in_sample)) || !in_sample) {
            in_buf->Release();
            return LH_ERR_OUT_OF_MEMORY;
        }
        (void)in_sample->AddBuffer(in_buf);
        in_buf->Release();
        if (start_us_ == 0u || raw.pts_us < start_us_) start_us_ = raw.pts_us;
        const LONGLONG sample_time = static_cast<LONGLONG>((raw.pts_us - start_us_) * 10u);
        const LONGLONG sample_dur = static_cast<LONGLONG>(10000000u / fps_);
        (void)in_sample->SetSampleTime(sample_time);
        (void)in_sample->SetSampleDuration(sample_dur);

        const HRESULT hr_in = mft_->ProcessInput(0u, in_sample, 0u);
        in_sample->Release();
        if (FAILED(hr_in)) return LH_ERR_CODEC;

        std::vector<std::uint8_t> bitstream;
        bool is_key = false;
        const bool mft_provides = (out_flags_ & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0u;

        for (int attempt = 0; attempt < 8; ++attempt) {
            MFT_OUTPUT_DATA_BUFFER out_db{};
            IMFSample* caller_sample = nullptr;
            if (!mft_provides) {
                const DWORD out_cap = std::max<DWORD>(out_buf_bytes_, std::max<DWORD>(nv12_bytes, 262144u));
                IMFMediaBuffer* ob = nullptr;
                if (FAILED(::MFCreateMemoryBuffer(out_cap, &ob)) || !ob) return LH_ERR_OUT_OF_MEMORY;
                if (FAILED(::MFCreateSample(&caller_sample)) || !caller_sample) {
                    ob->Release();
                    return LH_ERR_OUT_OF_MEMORY;
                }
                (void)caller_sample->AddBuffer(ob);
                ob->Release();
                out_db.pSample = caller_sample;
            }
            DWORD status = 0u;
            const HRESULT hr_out = mft_->ProcessOutput(0u, 1u, &out_db, &status);
            if (out_db.pEvents) out_db.pEvents->Release();
            if (hr_out == MF_E_TRANSFORM_NEED_MORE_INPUT) {
                if (caller_sample) caller_sample->Release();
                break;
            }
            if (hr_out == MF_E_TRANSFORM_STREAM_CHANGE) {
                if (caller_sample) caller_sample->Release();
                IMFMediaType* cur = nullptr;
                if (SUCCEEDED(mft_->GetOutputCurrentType(0u, &cur)) && cur) {
                    UINT32 hdr_len = 0;
                    if (SUCCEEDED(cur->GetBlobSize(MF_MT_MPEG_SEQUENCE_HEADER, &hdr_len)) && hdr_len > 0u) {
                        seq_header_.resize(hdr_len);
                        if (FAILED(cur->GetBlob(MF_MT_MPEG_SEQUENCE_HEADER, seq_header_.data(), hdr_len, &hdr_len))) {
                            seq_header_.clear();
                        }
                    }
                    cur->Release();
                }
                continue;
            }
            if (FAILED(hr_out)) {
                if (caller_sample) caller_sample->Release();
                return LH_ERR_CODEC;
            }
            IMFSample* out_sample = out_db.pSample;
            if (out_sample) {
                UINT32 clean = 0u;
                if (SUCCEEDED(out_sample->GetUINT32(MFSampleExtension_CleanPoint, &clean)) && clean != 0u) {
                    is_key = true;
                }
                IMFMediaBuffer* contig = nullptr;
                if (SUCCEEDED(out_sample->ConvertToContiguousBuffer(&contig)) && contig) {
                    BYTE* ptr = nullptr;
                    DWORD cur_len = 0u;
                    if (SUCCEEDED(contig->Lock(&ptr, nullptr, &cur_len)) && ptr && cur_len > 0u) {
                        bitstream.insert(bitstream.end(), ptr, ptr + cur_len);
                        (void)contig->Unlock();
                    }
                    contig->Release();
                }
                out_sample->Release();
            }
            if (!bitstream.empty()) break;
        }

        if (bitstream.empty()) return LH_OK;

        bool has_sps = false;
        bool has_idr = false;
        bool has_aud = false;
        inspect_h264_nals(bitstream, has_sps, has_idr, has_aud);
        is_key = is_key || has_idr;
        if (is_key && !has_sps && !seq_header_.empty()) {
            bitstream.insert(bitstream.begin(), seq_header_.begin(), seq_header_.end());
        }

        out_frame.frame_id = ++frame_id_;
        out_frame.pts_us = raw.pts_us;
        out_frame.codec = codec_;
        out_frame.keyframe = is_key;
        out_frame.bitstream = std::move(bitstream);
        return LH_OK;
    }

private:
    void destroy() noexcept {
        if (codec_api_) {
            codec_api_->Release();
            codec_api_ = nullptr;
        }
        if (mft_) {
            mft_->Release();
            mft_ = nullptr;
        }
        seq_header_.clear();
        width_ = 0u;
        height_ = 0u;
        min_input_bytes_ = 0u;
        out_flags_ = 0u;
        out_buf_bytes_ = 0u;
    }

    bool mf_ok_ = false;
    IMFTransform* mft_ = nullptr;
    ICodecAPI* codec_api_ = nullptr;
    av::VideoCodec codec_ = av::VideoCodec::H264_420;
    std::uint32_t width_ = 0u;
    std::uint32_t height_ = 0u;
    std::uint32_t fps_ = 30u;
    std::uint32_t frame_id_ = 0u;
    std::uint64_t start_us_ = 0u;
    DWORD min_input_bytes_ = 0u;
    DWORD out_flags_ = 0u;
    DWORD out_buf_bytes_ = 0u;
    std::vector<std::uint8_t> seq_header_;
};

class WinVideoDecoder final : public IVideoDecoder {
public:
    WinVideoDecoder() { mf_ok_ = SUCCEEDED(::MFStartup(MF_VERSION, MFSTARTUP_LITE)); }
    ~WinVideoDecoder() override {
        destroy();
        if (mf_ok_) (void)::MFShutdown();
    }

    av::CodecCapabilities capabilities() const noexcept override { return {true, false, false}; }

    lh_error_t configure(av::VideoCodec codec) override {
        destroy();
        if (!mf_ok_) return LH_ERR_CODEC;
        if (codec != av::VideoCodec::H264_420) return LH_ERR_INVALID_ARG;
        ComScope com;

        IMFTransform* mft = nullptr;
        if (FAILED(::CoCreateInstance(kClsidH264DecoderMft, nullptr, CLSCTX_INPROC_SERVER,
                __uuidof(IMFTransform), reinterpret_cast<void**>(&mft))) || !mft) {
            return LH_ERR_CODEC;
        }
        mft_ = mft;

        IMFAttributes* attrs = nullptr;
        if (SUCCEEDED(mft_->GetAttributes(&attrs)) && attrs) {
            (void)attrs->SetUINT32(MF_LOW_LATENCY, TRUE);
            attrs->Release();
        }
        ICodecAPI* api = nullptr;
        if (SUCCEEDED(mft_->QueryInterface(kIidCodecApi, reinterpret_cast<void**>(&api))) && api) {
            set_codec_api_bool(api, kCodecApiLowLatencyMode, true);
            api->Release();
        }

        IMFMediaType* in_type = nullptr;
        if (FAILED(::MFCreateMediaType(&in_type)) || !in_type) {
            destroy();
            return LH_ERR_CODEC;
        }
        (void)in_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        (void)in_type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_H264);
        (void)in_type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        const HRESULT hr_in = mft_->SetInputType(0u, in_type, 0u);
        in_type->Release();
        if (FAILED(hr_in)) {
            destroy();
            return LH_ERR_CODEC;
        }

        if (!select_nv12_output_type()) {
            destroy();
            return LH_ERR_CODEC;
        }

        if (FAILED(mft_->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)) ||
            FAILED(mft_->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0))) {
            destroy();
            return LH_ERR_CODEC;
        }
        return LH_OK;
    }

    lh_error_t decode(const av::VideoFrame& encoded, VideoFrameRaw& out_raw) override {
        out_raw = {};
        if (!mft_) return LH_ERR_INVALID_STATE;
        if (encoded.codec != av::VideoCodec::H264_420 ||
            encoded.bitstream.size() < 5u ||
            encoded.bitstream.size() > (8u << 20) ||
            !has_annex_b_start_code(encoded.bitstream)) {
            return LH_ERR_INVALID_ARG;
        }
        ComScope com;

        bool has_sps = false;
        bool has_idr = false;
        bool has_aud = false;
        inspect_h264_nals(encoded.bitstream, has_sps, has_idr, has_aud);
        static constexpr std::array<std::uint8_t, 6> kAudNal{0u, 0u, 0u, 1u, 0x09u, 0xF0u};
        const std::size_t in_bytes = encoded.bitstream.size() + (has_aud ? 0u : kAudNal.size());

        IMFMediaBuffer* in_buf = nullptr;
        if (FAILED(::MFCreateMemoryBuffer(static_cast<DWORD>(in_bytes), &in_buf)) || !in_buf) {
            return LH_ERR_OUT_OF_MEMORY;
        }
        BYTE* ptr = nullptr;
        if (FAILED(in_buf->Lock(&ptr, nullptr, nullptr)) || !ptr) {
            in_buf->Release();
            return LH_ERR_CODEC;
        }
        std::memcpy(ptr, encoded.bitstream.data(), encoded.bitstream.size());
        if (!has_aud) {
            std::memcpy(ptr + encoded.bitstream.size(), kAudNal.data(), kAudNal.size());
        }
        (void)in_buf->Unlock();
        (void)in_buf->SetCurrentLength(static_cast<DWORD>(in_bytes));

        IMFSample* in_sample = nullptr;
        if (FAILED(::MFCreateSample(&in_sample)) || !in_sample) {
            in_buf->Release();
            return LH_ERR_OUT_OF_MEMORY;
        }
        (void)in_sample->AddBuffer(in_buf);
        in_buf->Release();
        (void)in_sample->SetSampleTime(static_cast<LONGLONG>(encoded.pts_us * 10u));

        const HRESULT hr_in = mft_->ProcessInput(0u, in_sample, 0u);
        in_sample->Release();
        if (FAILED(hr_in)) return LH_ERR_CODEC;

        for (int attempt = 0; attempt < 8; ++attempt) {
            const bool mft_provides = (out_flags_ & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0u;
            MFT_OUTPUT_DATA_BUFFER out_db{};
            IMFSample* caller_sample = nullptr;
            if (!mft_provides) {
                const DWORD min_cap = std::max<DWORD>(out_buf_bytes_, static_cast<DWORD>(coded_w_ * coded_h_ * 3u / 2u));
                const DWORD cap = std::max<DWORD>(min_cap, 262144u);
                IMFMediaBuffer* ob = nullptr;
                if (FAILED(::MFCreateMemoryBuffer(cap, &ob)) || !ob) return LH_ERR_OUT_OF_MEMORY;
                if (FAILED(::MFCreateSample(&caller_sample)) || !caller_sample) {
                    ob->Release();
                    return LH_ERR_OUT_OF_MEMORY;
                }
                (void)caller_sample->AddBuffer(ob);
                ob->Release();
                out_db.pSample = caller_sample;
            }
            DWORD status = 0u;
            const HRESULT hr_out = mft_->ProcessOutput(0u, 1u, &out_db, &status);
            if (out_db.pEvents) out_db.pEvents->Release();
            if (hr_out == MF_E_TRANSFORM_STREAM_CHANGE) {
                if (caller_sample) caller_sample->Release();
                if (!select_nv12_output_type()) return LH_ERR_CODEC;
                continue;
            }
            if (hr_out == MF_E_TRANSFORM_NEED_MORE_INPUT) {
                if (caller_sample) caller_sample->Release();
                return LH_ERR_CODEC;
            }
            if (FAILED(hr_out)) {
                if (caller_sample) caller_sample->Release();
                return LH_ERR_CODEC;
            }
            IMFSample* out_sample = out_db.pSample;
            if (!out_sample) return LH_ERR_CODEC;
            const lh_error_t conv_rc = extract_nv12_sample(out_sample, encoded.pts_us, out_raw);
            out_sample->Release();
            return conv_rc;
        }
        return LH_ERR_CODEC;
    }

private:
    bool select_nv12_output_type() noexcept {
        for (DWORD idx = 0u; idx < 32u; ++idx) {
            IMFMediaType* cand = nullptr;
            const HRESULT hr = mft_->GetOutputAvailableType(0u, idx, &cand);
            if (FAILED(hr) || !cand) break;
            GUID sub{};
            const bool is_nv12 = SUCCEEDED(cand->GetGUID(MF_MT_SUBTYPE, &sub)) && (sub == MFVideoFormat_NV12);
            if (is_nv12 && SUCCEEDED(mft_->SetOutputType(0u, cand, 0u))) {
                read_output_geometry(cand);
                cand->Release();
                MFT_OUTPUT_STREAM_INFO info{};
                if (SUCCEEDED(mft_->GetOutputStreamInfo(0u, &info))) {
                    out_flags_ = info.dwFlags;
                    out_buf_bytes_ = info.cbSize;
                }
                return true;
            }
            cand->Release();
        }
        return false;
    }

    void read_output_geometry(IMFMediaType* mt) noexcept {
        UINT32 w = 0u;
        UINT32 h = 0u;
        if (SUCCEEDED(::MFGetAttributeSize(mt, MF_MT_FRAME_SIZE, &w, &h)) && w > 0u && h > 0u) {
            coded_w_ = w;
            coded_h_ = h;
        }
        UINT32 stride_u32 = 0u;
        if (SUCCEEDED(mt->GetUINT32(MF_MT_DEFAULT_STRIDE, &stride_u32))) {
            const auto signed_stride = static_cast<INT32>(stride_u32);
            stride_ = signed_stride >= 0 ? static_cast<std::uint32_t>(signed_stride) : static_cast<std::uint32_t>(-signed_stride);
        } else {
            stride_ = coded_w_;
        }
        crop_x_ = 0u;
        crop_y_ = 0u;
        visible_w_ = coded_w_;
        visible_h_ = coded_h_;
        MFVideoArea area{};
        if (SUCCEEDED(mt->GetBlob(MF_MT_MINIMUM_DISPLAY_APERTURE, reinterpret_cast<UINT8*>(&area), sizeof(area), nullptr)) ||
            SUCCEEDED(mt->GetBlob(MF_MT_GEOMETRIC_APERTURE, reinterpret_cast<UINT8*>(&area), sizeof(area), nullptr))) {
            if (area.Area.cx > 0 && area.Area.cy > 0) {
                crop_x_ = area.OffsetX.value >= 0 ? static_cast<std::uint32_t>(area.OffsetX.value) : 0u;
                crop_y_ = area.OffsetY.value >= 0 ? static_cast<std::uint32_t>(area.OffsetY.value) : 0u;
                visible_w_ = static_cast<std::uint32_t>(area.Area.cx);
                visible_h_ = static_cast<std::uint32_t>(area.Area.cy);
            }
        }
    }

    lh_error_t extract_nv12_sample(IMFSample* sample, std::uint64_t pts_us, VideoFrameRaw& out_raw) const {
        if (visible_w_ < 16u || visible_h_ < 16u || visible_w_ > 1920u || visible_h_ > 1080u ||
            crop_x_ + visible_w_ > coded_w_ || crop_y_ + visible_h_ > coded_h_) {
            return LH_ERR_CODEC;
        }
        IMFMediaBuffer* buf = nullptr;
        if (FAILED(sample->ConvertToContiguousBuffer(&buf)) || !buf) return LH_ERR_CODEC;

        const std::uint32_t eff_stride = std::max(stride_, coded_w_);
        const std::size_t uv_offset = static_cast<std::size_t>(eff_stride) * coded_h_;
        const std::size_t needed = uv_offset + static_cast<std::size_t>(eff_stride) * ((coded_h_ + 1u) / 2u);

        BYTE* data = nullptr;
        DWORD cur_len = 0u;
        lh_error_t rc = LH_ERR_CODEC;
        if (SUCCEEDED(buf->Lock(&data, nullptr, &cur_len)) && data && cur_len >= needed) {
            out_raw.width = visible_w_;
            out_raw.height = visible_h_;
            out_raw.pts_us = pts_us;
            out_raw.bgra.resize(static_cast<std::size_t>(visible_w_) * visible_h_ * 4u);
            nv12_to_bgra(
                data,
                eff_stride,
                data + uv_offset,
                eff_stride,
                crop_x_,
                crop_y_,
                visible_w_,
                visible_h_,
                out_raw.bgra.data());
            rc = LH_OK;
            (void)buf->Unlock();
        }
        buf->Release();
        return rc;
    }

    void destroy() noexcept {
        if (mft_) {
            mft_->Release();
            mft_ = nullptr;
        }
        coded_w_ = coded_h_ = visible_w_ = visible_h_ = crop_x_ = crop_y_ = stride_ = 0u;
        out_flags_ = 0u;
        out_buf_bytes_ = 0u;
    }

    bool mf_ok_ = false;
    IMFTransform* mft_ = nullptr;
    std::uint32_t coded_w_ = 0u;
    std::uint32_t coded_h_ = 0u;
    std::uint32_t visible_w_ = 0u;
    std::uint32_t visible_h_ = 0u;
    std::uint32_t crop_x_ = 0u;
    std::uint32_t crop_y_ = 0u;
    std::uint32_t stride_ = 0u;
    DWORD out_flags_ = 0u;
    DWORD out_buf_bytes_ = 0u;
};

}

std::unique_ptr<IVideoEncoder> create_platform_video_encoder() {
    return std::make_unique<WinVideoEncoder>();
}

std::unique_ptr<IVideoDecoder> create_platform_video_decoder() {
    return std::make_unique<WinVideoDecoder>();
}

}
