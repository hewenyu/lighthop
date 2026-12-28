#include "lighthop/platform.hpp"

#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <VideoToolbox/VideoToolbox.h>

#include <algorithm>
#include <cstring>
#include <mutex>
#include <vector>

namespace lighthop::platform {

namespace {

std::vector<std::vector<std::uint8_t>> split_annex_b_nals(std::span<const std::uint8_t> data) {
    std::vector<std::vector<std::uint8_t>> nals;
    std::size_t i = 0;
    auto find_start = [&](std::size_t from) -> std::pair<std::size_t, std::size_t> {
        for (std::size_t p = from; p + 3u < data.size(); ++p) {
            if (data[p] == 0 && data[p + 1] == 0 && data[p + 2] == 1) return {p, 3u};
            if (p + 4u <= data.size() && data[p] == 0 && data[p + 1] == 0 && data[p + 2] == 0 && data[p + 3] == 1) {
                return {p, 4u};
            }
        }
        return {std::string::npos, 0u};
    };
    auto [pos, sc_len] = find_start(i);
    while (pos != std::string::npos) {
        const std::size_t nal_start = pos + sc_len;
        auto [next_pos, next_sc] = find_start(nal_start);
        const std::size_t nal_end = (next_pos == std::string::npos) ? data.size() : next_pos;
        if (nal_end > nal_start) {
            nals.emplace_back(data.begin() + static_cast<std::ptrdiff_t>(nal_start),
                              data.begin() + static_cast<std::ptrdiff_t>(nal_end));
        }
        pos = next_pos;
        sc_len = next_sc;
    }
    return nals;
}

void write_u32_be(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

class MacVideoEncoder final : public IVideoEncoder {
public:
    ~MacVideoEncoder() override { destroy(); }

    av::CodecCapabilities capabilities() const noexcept override {
        return {true, true, false};
    }

    lh_error_t configure(
        av::VideoCodec codec,
        std::uint32_t width,
        std::uint32_t height,
        std::uint32_t bitrate_bps,
        std::uint32_t fps
    ) override {
        destroy();
        if (width == 0u || height == 0u) return LH_ERR_INVALID_ARG;
        codec_ = codec;
        width_ = width;
        height_ = height;
        const CMVideoCodecType vt_type = (codec == av::VideoCodec::H264_420) ? kCMVideoCodecType_H264 : kCMVideoCodecType_HEVC;
        OSStatus st = VTCompressionSessionCreate(
            kCFAllocatorDefault,
            static_cast<int32_t>(width),
            static_cast<int32_t>(height),
            vt_type,
            NULL,
            NULL,
            kCFAllocatorDefault,
            &MacVideoEncoder::output_cb,
            this,
            &session_);
        if (st != noErr || session_ == NULL) {
            return LH_ERR_IO;
        }
        VTSessionSetProperty(session_, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue);
        VTSessionSetProperty(session_, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse);
        const int32_t br = static_cast<int32_t>(bitrate_bps > 0 ? bitrate_bps : 4000000u);
        CFNumberRef br_num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &br);
        VTSessionSetProperty(session_, kVTCompressionPropertyKey_AverageBitRate, br_num);
        CFRelease(br_num);
        const int32_t f = static_cast<int32_t>(fps > 0 ? fps : 60u);
        CFNumberRef fps_num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &f);
        VTSessionSetProperty(session_, kVTCompressionPropertyKey_ExpectedFrameRate, fps_num);
        CFRelease(fps_num);
        if (codec == av::VideoCodec::H264_420) {
            VTSessionSetProperty(session_, kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_H264_High_AutoLevel);
        } else {
            VTSessionSetProperty(session_, kVTCompressionPropertyKey_ProfileLevel, kVTProfileLevel_HEVC_Main_AutoLevel);
        }
        st = VTCompressionSessionPrepareToEncodeFrames(session_);
        return (st == noErr) ? LH_OK : LH_ERR_IO;
    }

    lh_error_t update_bitrate(std::uint32_t bitrate_bps) override {
        if (session_ == NULL) return LH_ERR_INVALID_STATE;
        const int32_t br = static_cast<int32_t>(bitrate_bps > 0 ? bitrate_bps : 500000u);
        CFNumberRef br_num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &br);
        const OSStatus st = VTSessionSetProperty(session_, kVTCompressionPropertyKey_AverageBitRate, br_num);
        CFRelease(br_num);
        return (st == noErr) ? LH_OK : LH_ERR_IO;
    }

    lh_error_t encode(const VideoFrameRaw& raw, bool force_keyframe, av::VideoFrame& out_frame) override {
        out_frame = {};
        if (session_ == NULL) return LH_ERR_INVALID_STATE;
        if (raw.width != width_ || raw.height != height_ ||
            raw.bgra.size() < static_cast<std::size_t>(width_) * height_ * 4u) {
            return LH_ERR_INVALID_ARG;
        }
        CVPixelBufferRef pb = NULL;
        const OSStatus pbs = CVPixelBufferCreate(
            kCFAllocatorDefault, width_, height_, kCVPixelFormatType_32BGRA, NULL, &pb);
        if (pbs != noErr || pb == NULL) return LH_ERR_IO;
        CVPixelBufferLockBaseAddress(pb, 0);
        const std::size_t bpr = CVPixelBufferGetBytesPerRow(pb);
        auto* dst = static_cast<std::uint8_t*>(CVPixelBufferGetBaseAddress(pb));
        for (std::uint32_t y = 0; y < height_; ++y) {
            std::memcpy(dst + static_cast<std::size_t>(y) * bpr,
                        raw.bgra.data() + static_cast<std::size_t>(y) * width_ * 4u,
                        static_cast<std::size_t>(width_) * 4u);
        }
        CVPixelBufferUnlockBaseAddress(pb, 0);

        CFMutableDictionaryRef props = NULL;
        if (force_keyframe) {
            props = CFDictionaryCreateMutable(kCFAllocatorDefault, 1,
                &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
            CFDictionarySetValue(props, kVTEncodeFrameOptionKey_ForceKeyFrame, kCFBooleanTrue);
        }
        {
            std::lock_guard<std::mutex> lock(mu_);
            last_encoded_.clear();
            last_keyframe_ = false;
        }
        const CMTime pts = CMTimeMake(static_cast<int64_t>(raw.pts_us), 1000000);
        const OSStatus enc = VTCompressionSessionEncodeFrame(session_, pb, pts, kCMTimeInvalid, props, NULL, NULL);
        if (props != NULL) CFRelease(props);
        CVPixelBufferRelease(pb);
        if (enc != noErr) return LH_ERR_IO;
        (void)VTCompressionSessionCompleteFrames(session_, kCMTimeInvalid);

        std::lock_guard<std::mutex> lock(mu_);
        if (last_encoded_.empty()) return LH_ERR_IO;
        out_frame.frame_id = ++frame_id_;
        out_frame.pts_us = raw.pts_us;
        out_frame.codec = codec_;
        out_frame.keyframe = last_keyframe_;
        out_frame.bitstream = std::move(last_encoded_);
        return LH_OK;
    }

private:
    static void output_cb(
        void* ref,
        void*,
        OSStatus status,
        VTEncodeInfoFlags,
        CMSampleBufferRef sample_buffer
    ) {
        if (status != noErr || sample_buffer == NULL || ref == nullptr) return;
        auto* self = static_cast<MacVideoEncoder*>(ref);
        bool is_key = false;
        CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sample_buffer, false);
        if (attachments != NULL && CFArrayGetCount(attachments) > 0) {
            auto dict = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(attachments, 0));
            is_key = !CFDictionaryContainsKey(dict, kCMSampleAttachmentKey_NotSync);
        }

        std::vector<std::uint8_t> annex_b;
        static constexpr std::uint8_t kStartCode[4] = {0, 0, 0, 1};
        if (is_key) {
            CMFormatDescriptionRef fmt = CMSampleBufferGetFormatDescription(sample_buffer);
            if (fmt != NULL) {
                std::size_t count = 0;
                if (self->codec_ == av::VideoCodec::H264_420) {
                    if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, 0, nullptr, nullptr, &count, nullptr) == noErr) {
                        for (std::size_t i = 0; i < count; ++i) {
                            const uint8_t* ptr = nullptr;
                            size_t sz = 0;
                            if (CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, i, &ptr, &sz, nullptr, nullptr) == noErr && ptr != nullptr && sz > 0) {
                                annex_b.insert(annex_b.end(), kStartCode, kStartCode + 4);
                                annex_b.insert(annex_b.end(), ptr, ptr + sz);
                            }
                        }
                    }
                } else {
                    if (CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(fmt, 0, nullptr, nullptr, &count, nullptr) == noErr) {
                        for (std::size_t i = 0; i < count; ++i) {
                            const uint8_t* ptr = nullptr;
                            size_t sz = 0;
                            if (CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(fmt, i, &ptr, &sz, nullptr, nullptr) == noErr && ptr != nullptr && sz > 0) {
                                annex_b.insert(annex_b.end(), kStartCode, kStartCode + 4);
                                annex_b.insert(annex_b.end(), ptr, ptr + sz);
                            }
                        }
                    }
                }
            }
        }

        CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sample_buffer);
        if (block == NULL) return;
        const size_t total_len = CMBlockBufferGetDataLength(block);
        std::size_t off = 0u;
        while (off + 4u <= total_len) {
            uint32_t nal_len_be = 0u;
            if (CMBlockBufferCopyDataBytes(block, off, 4u, &nal_len_be) != kCMBlockBufferNoErr) break;
            const uint32_t nal_len = CFSwapInt32BigToHost(nal_len_be);
            off += 4u;
            if (nal_len == 0u || static_cast<size_t>(nal_len) > total_len - off) break;
            annex_b.insert(annex_b.end(), kStartCode, kStartCode + 4);
            const std::size_t dst_off = annex_b.size();
            annex_b.resize(dst_off + nal_len);
            if (CMBlockBufferCopyDataBytes(block, off, nal_len, annex_b.data() + dst_off) != kCMBlockBufferNoErr) {
                annex_b.resize(dst_off);
                break;
            }
            off += nal_len;
        }
        std::lock_guard<std::mutex> lock(self->mu_);
        self->last_keyframe_ = is_key;
        self->last_encoded_ = std::move(annex_b);
    }

    void destroy() noexcept {
        if (session_ != NULL) {
            VTCompressionSessionInvalidate(session_);
            CFRelease(session_);
            session_ = NULL;
        }
    }

    VTCompressionSessionRef session_ = NULL;
    av::VideoCodec codec_ = av::VideoCodec::H264_420;
    std::uint32_t width_ = 0;
    std::uint32_t height_ = 0;
    std::uint32_t frame_id_ = 0;
    std::mutex mu_;
    bool last_keyframe_ = false;
    std::vector<std::uint8_t> last_encoded_;
};

class MacVideoDecoder final : public IVideoDecoder {
public:
    ~MacVideoDecoder() override { destroy(); }

    av::CodecCapabilities capabilities() const noexcept override { return {true, true, false}; }

    lh_error_t configure(av::VideoCodec codec) override {
        destroy();
        codec_ = codec;
        return LH_OK;
    }

    lh_error_t decode(const av::VideoFrame& encoded, VideoFrameRaw& out_raw) override {
        out_raw = {};
        if (encoded.bitstream.size() < 5u || encoded.bitstream.size() > (8u << 20)) {
            return LH_ERR_INVALID_ARG;
        }
        const auto nals = split_annex_b_nals(encoded.bitstream);
        if (nals.empty()) return LH_ERR_INVALID_ARG;

        std::vector<std::uint8_t> sps, pps, vps;
        std::vector<std::uint8_t> avcc_data;
        for (const auto& nal : nals) {
            if (nal.empty()) continue;
            if (codec_ == av::VideoCodec::H264_420) {
                const std::uint8_t nt = nal[0] & 0x1Fu;
                if (nt == 7u) { sps = nal; continue; }
                if (nt == 8u) { pps = nal; continue; }
            } else {
                const std::uint8_t nt = (nal[0] >> 1) & 0x3Fu;
                if (nt == 32u) { vps = nal; continue; }
                if (nt == 33u) { sps = nal; continue; }
                if (nt == 34u) { pps = nal; continue; }
            }
            if (nal.size() > (4u << 20)) return LH_ERR_INVALID_ARG;
            const std::size_t off = avcc_data.size();
            avcc_data.resize(off + 4u + nal.size());
            write_u32_be(avcc_data.data() + off, static_cast<std::uint32_t>(nal.size()));
            std::memcpy(avcc_data.data() + off + 4u, nal.data(), nal.size());
        }

        if (!sps.empty() && !pps.empty()) {
            const bool need_recreate = (session_ == NULL || fmt_ == NULL || active_codec_ != codec_ ||
                                        sps != last_sps_ || pps != last_pps_ || vps != last_vps_);
            if (need_recreate) {
                CMVideoFormatDescriptionRef new_fmt = NULL;
                OSStatus fs = noErr;
                if (codec_ == av::VideoCodec::H264_420) {
                    const uint8_t* ptrs[2] = {sps.data(), pps.data()};
                    const size_t szs[2] = {sps.size(), pps.size()};
                    fs = CMVideoFormatDescriptionCreateFromH264ParameterSets(
                        kCFAllocatorDefault, 2, ptrs, szs, 4, &new_fmt);
                } else if (!vps.empty()) {
                    const uint8_t* ptrs[3] = {vps.data(), sps.data(), pps.data()};
                    const size_t szs[3] = {vps.size(), sps.size(), pps.size()};
                    fs = CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                        kCFAllocatorDefault, 3, ptrs, szs, 4, nullptr, &new_fmt);
                } else {
                    return LH_ERR_INVALID_ARG;
                }
                if (fs != noErr || new_fmt == NULL) return LH_ERR_INVALID_ARG;
                destroy();
                fmt_ = new_fmt;
                NSDictionary* attrs = @{
                    (__bridge NSString*)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_32BGRA)
                };
                VTDecompressionOutputCallbackRecord rec{};
                rec.decompressionOutputCallback = &MacVideoDecoder::output_cb;
                rec.decompressionOutputRefCon = this;
                const OSStatus ds = VTDecompressionSessionCreate(
                    kCFAllocatorDefault, fmt_, NULL, (__bridge CFDictionaryRef)attrs, &rec, &session_);
                if (ds != noErr || session_ == NULL) {
                    destroy();
                    return LH_ERR_IO;
                }
                active_codec_ = codec_;
                last_sps_ = sps;
                last_pps_ = pps;
                last_vps_ = vps;
            }
        }

        if (session_ == NULL || fmt_ == NULL || avcc_data.empty()) {
            return LH_ERR_INVALID_ARG;
        }

        CMBlockBufferRef block = NULL;
        OSStatus st = CMBlockBufferCreateWithMemoryBlock(
            kCFAllocatorDefault, avcc_data.data(), avcc_data.size(), kCFAllocatorNull,
            NULL, 0, avcc_data.size(), 0, &block);
        if (st != noErr || block == NULL) return LH_ERR_IO;

        CMSampleBufferRef sb = NULL;
        const size_t sample_sz = avcc_data.size();
        st = CMSampleBufferCreateReady(kCFAllocatorDefault, block, fmt_, 1, 0, NULL, 1, &sample_sz, &sb);
        CFRelease(block);
        if (st != noErr || sb == NULL) return LH_ERR_IO;

        {
            std::lock_guard<std::mutex> lock(mu_);
            last_frame_ = {};
            has_frame_ = false;
        }
        VTDecodeInfoFlags flags_out = 0;
        st = VTDecompressionSessionDecodeFrame(session_, sb, 0, NULL, &flags_out);
        CFRelease(sb);
        if (st != noErr) return LH_ERR_IO;
        (void)VTDecompressionSessionWaitForAsynchronousFrames(session_);

        std::lock_guard<std::mutex> lock(mu_);
        if (!has_frame_) return LH_ERR_IO;
        out_raw = std::move(last_frame_);
        out_raw.pts_us = encoded.pts_us;
        return LH_OK;
    }

private:
    static void output_cb(
        void* ref,
        void*,
        OSStatus status,
        VTDecodeInfoFlags,
        CVImageBufferRef img,
        CMTime,
        CMTime
    ) {
        if (status != noErr || img == NULL || ref == nullptr) return;
        auto* self = static_cast<MacVideoDecoder*>(ref);
        CVPixelBufferLockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
        const std::size_t w = CVPixelBufferGetWidth(img);
        const std::size_t h = CVPixelBufferGetHeight(img);
        const std::size_t bpr = CVPixelBufferGetBytesPerRow(img);
        const auto* base = static_cast<const std::uint8_t*>(CVPixelBufferGetBaseAddress(img));
        if (base != nullptr && w >= 16u && h >= 16u && w <= 3840u && h <= 2160u && bpr >= w * 4u) {
            VideoFrameRaw raw{};
            raw.width = static_cast<std::uint32_t>(w);
            raw.height = static_cast<std::uint32_t>(h);
            raw.bgra.resize(w * h * 4u);
            for (std::size_t y = 0; y < h; ++y) {
                std::memcpy(raw.bgra.data() + y * w * 4u, base + y * bpr, w * 4u);
            }
            std::lock_guard<std::mutex> lock(self->mu_);
            self->last_frame_ = std::move(raw);
            self->has_frame_ = true;
        }
        CVPixelBufferUnlockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
    }

    void destroy() noexcept {
        if (session_ != NULL) {
            VTDecompressionSessionInvalidate(session_);
            CFRelease(session_);
            session_ = NULL;
        }
        if (fmt_ != NULL) {
            CFRelease(fmt_);
            fmt_ = NULL;
        }
        last_sps_.clear();
        last_pps_.clear();
        last_vps_.clear();
    }

    av::VideoCodec codec_ = av::VideoCodec::H264_420;
    av::VideoCodec active_codec_ = av::VideoCodec::H264_420;
    std::vector<std::uint8_t> last_sps_;
    std::vector<std::uint8_t> last_pps_;
    std::vector<std::uint8_t> last_vps_;
    CMVideoFormatDescriptionRef fmt_ = NULL;
    VTDecompressionSessionRef session_ = NULL;
    std::mutex mu_;
    bool has_frame_ = false;
    VideoFrameRaw last_frame_;
};

}

std::unique_ptr<IVideoEncoder> create_platform_video_encoder() {
    return std::make_unique<MacVideoEncoder>();
}

std::unique_ptr<IVideoDecoder> create_platform_video_decoder() {
    return std::make_unique<MacVideoDecoder>();
}

}
