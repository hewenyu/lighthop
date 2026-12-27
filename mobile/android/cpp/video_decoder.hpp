#pragma once

#include <android/native_window.h>
#include <media/NdkMediaCodec.h>
#include <media/NdkMediaFormat.h>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace lighthop::android {

class VideoDecoder {
public:
    using SizeCallback = std::function<void(int, int)>;
    using NeedKeyframeCallback = std::function<void()>;

    VideoDecoder(ANativeWindow* window, SizeCallback callback, NeedKeyframeCallback need_keyframe = {})
        : window_(window, ANativeWindow_release),
          size_(std::move(callback)),
          request_keyframe_(std::move(need_keyframe)),
          worker_([this]() { run(); }) {}

    ~VideoDecoder() {
        {
            std::lock_guard lock(mu_);
            stopped_ = true;
        }
        ready_.notify_one();
        worker_.join();
    }

    static void receive(void* user, const std::uint8_t* data, std::uint32_t length,
                        std::uint32_t width, std::uint32_t height, std::uint64_t pts, std::uint32_t keyframe) {
        auto& self = *static_cast<VideoDecoder*>(user);
        bool notify_idr = false;
        {
            std::lock_guard lock(self.mu_);
            if (self.pending_.size() >= 4) {
                self.pending_.clear();
                self.need_keyframe_ = true;
                notify_idr = true;
            }
            if (keyframe) {
                self.need_keyframe_ = false;
                self.pending_.clear();
            }
            if (self.need_keyframe_) {
                if (!notify_idr) return;
            } else {
                self.pending_.push_back({{data, data + length}, static_cast<int>(width),
                                         static_cast<int>(height), pts, keyframe != 0});
                self.ready_.notify_one();
            }
        }
        if (notify_idr && self.request_keyframe_) self.request_keyframe_();
    }

private:
    struct Frame {
        std::vector<std::uint8_t> data;
        int width, height;
        std::uint64_t pts;
        bool keyframe;
    };

    static void destroy_codec(AMediaCodec* codec) {
        AMediaCodec_stop(codec);
        AMediaCodec_delete(codec);
    }

    static void extract_h264_csd(const std::vector<std::uint8_t>& data,
                                 std::vector<std::uint8_t>& sps,
                                 std::vector<std::uint8_t>& pps) {
        sps.clear();
        pps.clear();
        auto find_start = [&](std::size_t from, std::size_t& prefix_len) -> std::size_t {
            for (std::size_t i = from; i + 3 <= data.size(); ++i) {
                if (data[i] == 0u && data[i + 1] == 0u) {
                    if (data[i + 2] == 1u) {
                        prefix_len = 3;
                        return i;
                    }
                    if (i + 4 <= data.size() && data[i + 2] == 0u && data[i + 3] == 1u) {
                        prefix_len = 4;
                        return i;
                    }
                }
            }
            prefix_len = 0;
            return data.size();
        };
        std::size_t prefix = 0;
        std::size_t pos = find_start(0, prefix);
        while (pos < data.size()) {
            const std::size_t nal_start = pos + prefix;
            std::size_t next_prefix = 0;
            const std::size_t next = find_start(nal_start, next_prefix);
            if (nal_start < next) {
                const std::uint8_t nal_type = data[nal_start] & 0x1Fu;
                if (nal_type == 7u && sps.empty()) {
                    sps.assign(data.begin() + static_cast<std::ptrdiff_t>(pos),
                               data.begin() + static_cast<std::ptrdiff_t>(next));
                } else if (nal_type == 8u && pps.empty()) {
                    pps.assign(data.begin() + static_cast<std::ptrdiff_t>(pos),
                               data.begin() + static_cast<std::ptrdiff_t>(next));
                }
            }
            pos = next;
            prefix = next_prefix;
        }
    }

    bool configure(const Frame& frame) {
        codec_.reset(AMediaCodec_createDecoderByType("video/avc"));
        if (!codec_) return false;
        auto* format = AMediaFormat_new();
        if (!format) return false;
        AMediaFormat_setString(format, AMEDIAFORMAT_KEY_MIME, "video/avc");
        AMediaFormat_setInt32(format, AMEDIAFORMAT_KEY_WIDTH, frame.width);
        AMediaFormat_setInt32(format, AMEDIAFORMAT_KEY_HEIGHT, frame.height);
        AMediaFormat_setInt32(format, AMEDIAFORMAT_KEY_MAX_INPUT_SIZE, 1024 * 1024);
        AMediaFormat_setInt32(format, "low-latency", 1);
        std::vector<std::uint8_t> sps;
        std::vector<std::uint8_t> pps;
        extract_h264_csd(frame.data, sps, pps);
        if (!sps.empty()) AMediaFormat_setBuffer(format, "csd-0", sps.data(), sps.size());
        if (!pps.empty()) AMediaFormat_setBuffer(format, "csd-1", pps.data(), pps.size());
        const auto result = AMediaCodec_configure(codec_.get(), format, window_.get(), nullptr, 0);
        AMediaFormat_delete(format);
        if (result != AMEDIA_OK || AMediaCodec_start(codec_.get()) != AMEDIA_OK) return false;
        width_ = frame.width;
        height_ = frame.height;
        announced_ = false;
        return true;
    }

    void drain() {
        if (!codec_) return;
        AMediaCodecBufferInfo info{};
        for (;;) {
            auto index = AMediaCodec_dequeueOutputBuffer(codec_.get(), &info, 0);
            if (index == AMEDIACODEC_INFO_OUTPUT_FORMAT_CHANGED || index == AMEDIACODEC_INFO_OUTPUT_BUFFERS_CHANGED) continue;
            if (index < 0) break;
            if (AMediaCodec_releaseOutputBuffer(codec_.get(), static_cast<std::size_t>(index), true) == AMEDIA_OK && !announced_) {
                size_(width_, height_);
                announced_ = true;
            }
        }
    }

    bool decode(const Frame& frame) {
        if (!codec_ || frame.width != width_ || frame.height != height_) {
            if (!frame.keyframe) return true;
            codec_.reset();
            if (!configure(frame)) return false;
        }
        auto index = AMediaCodec_dequeueInputBuffer(codec_.get(), 10000);
        for (int retry = 0; retry < 9 && index == AMEDIACODEC_INFO_TRY_AGAIN_LATER; ++retry) {
            drain();
            index = AMediaCodec_dequeueInputBuffer(codec_.get(), 10000);
        }
        if (index == AMEDIACODEC_INFO_TRY_AGAIN_LATER) {
            bool notify_idr = false;
            {
                std::lock_guard lock(mu_);
                if (pending_.empty() || !pending_.front().keyframe) {
                    need_keyframe_ = true;
                    pending_.clear();
                    notify_idr = true;
                }
            }
            if (notify_idr && request_keyframe_) request_keyframe_();
            return true;
        }
        if (index < 0) return false;
        const auto slot = static_cast<std::size_t>(index);
        std::size_t capacity = 0;
        auto* buffer = AMediaCodec_getInputBuffer(codec_.get(), slot, &capacity);
        if (!buffer || capacity < frame.data.size()) return false;
        std::memcpy(buffer, frame.data.data(), frame.data.size());
        return AMediaCodec_queueInputBuffer(codec_.get(), slot, 0, frame.data.size(), frame.pts, 0) == AMEDIA_OK;
    }

    void run() {
        for (;;) {
            Frame frame{};
            {
                std::unique_lock lock(mu_);
                auto available = [this]() { return stopped_ || !pending_.empty(); };
                if (!codec_) ready_.wait(lock, available);
                else ready_.wait_for(lock, std::chrono::milliseconds(8), available);
                if (stopped_) break;
                if (!pending_.empty()) {
                    frame = std::move(pending_.front());
                    pending_.pop_front();
                }
            }
            drain();
            if (!frame.data.empty() && !decode(frame)) {
                codec_.reset();
                {
                    std::lock_guard lock(mu_);
                    need_keyframe_ = true;
                    pending_.clear();
                }
                size_(0, 0);
                if (request_keyframe_) request_keyframe_();
            }
            drain();
        }
        codec_.reset();
    }

    std::unique_ptr<ANativeWindow, decltype(&ANativeWindow_release)> window_;
    SizeCallback size_;
    NeedKeyframeCallback request_keyframe_;
    std::unique_ptr<AMediaCodec, decltype(&destroy_codec)> codec_{nullptr, destroy_codec};
    int width_ = 0, height_ = 0;
    bool announced_ = false;
    std::mutex mu_;
    std::condition_variable ready_;
    std::deque<Frame> pending_;
    bool need_keyframe_ = true;
    bool stopped_ = false;
    std::thread worker_;
};

}
