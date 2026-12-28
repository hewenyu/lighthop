#pragma once

#include <android/native_window.h>
#include <media/NdkMediaCodec.h>
#include <media/NdkMediaFormat.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <limits>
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
        if (!user || !data || length == 0u) return;
        auto& self = *static_cast<VideoDecoder*>(user);
        std::lock_guard lock(self.mu_);
        if (keyframe != 0u) {
            self.need_keyframe_ = false;
            self.pending_.clear();
        } else if (self.pending_.size() >= 4u) {
            // Defer PLI to worker_ so we never re-enter lh_engine from the on_video callback thread.
            self.pending_.clear();
            self.need_keyframe_ = true;
            self.pending_pli_.store(true, std::memory_order_release);
            self.ready_.notify_one();
            return;
        } else if (self.need_keyframe_) {
            return;
        }
        self.pending_.push_back({{data, data + length}, static_cast<int>(width),
                                 static_cast<int>(height), pts, keyframe != 0u});
        self.ready_.notify_one();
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

    static std::size_t compute_max_input_size(std::size_t frame_size) {
        constexpr std::size_t kMinInputSize = 2u * 1024u * 1024u;
        constexpr std::size_t kInt32Max = static_cast<std::size_t>(std::numeric_limits<std::int32_t>::max());
        if (frame_size > kInt32Max) return 0u;
        const std::size_t doubled = (frame_size > kInt32Max / 2u) ? kInt32Max : (frame_size * 2u);
        return std::max(kMinInputSize, doubled);
    }

    void reset_codec() {
        codec_.reset();
        width_ = 0;
        height_ = 0;
        max_input_size_ = 0;
        announced_ = false;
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
        if (frame.width <= 0 || frame.height <= 0) return false;
        const std::size_t max_input = compute_max_input_size(frame.data.size());
        if (max_input == 0u) return false;
        AMediaCodec* raw = AMediaCodec_createDecoderByType("video/avc");
        if (!raw) return false;
        auto* format = AMediaFormat_new();
        if (!format) {
            AMediaCodec_delete(raw);
            return false;
        }
        AMediaFormat_setString(format, AMEDIAFORMAT_KEY_MIME, "video/avc");
        AMediaFormat_setInt32(format, AMEDIAFORMAT_KEY_WIDTH, frame.width);
        AMediaFormat_setInt32(format, AMEDIAFORMAT_KEY_HEIGHT, frame.height);
        AMediaFormat_setInt32(format, AMEDIAFORMAT_KEY_MAX_INPUT_SIZE, static_cast<std::int32_t>(max_input));
        AMediaFormat_setInt32(format, "low-latency", 1);
        std::vector<std::uint8_t> sps;
        std::vector<std::uint8_t> pps;
        extract_h264_csd(frame.data, sps, pps);
        if (!sps.empty()) AMediaFormat_setBuffer(format, "csd-0", sps.data(), sps.size());
        if (!pps.empty()) AMediaFormat_setBuffer(format, "csd-1", pps.data(), pps.size());
        const auto result = AMediaCodec_configure(raw, format, window_.get(), nullptr, 0);
        AMediaFormat_delete(format);
        if (result != AMEDIA_OK || AMediaCodec_start(raw) != AMEDIA_OK) {
            AMediaCodec_delete(raw);
            return false;
        }
        codec_.reset(raw);
        width_ = frame.width;
        height_ = frame.height;
        max_input_size_ = max_input;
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
        const bool exceeds_limit = frame.data.size() > max_input_size_;
        if (!codec_ || frame.width != width_ || frame.height != height_ || exceeds_limit) {
            if (!frame.keyframe) {
                if (codec_ && exceeds_limit) {
                    std::lock_guard lock(mu_);
                    need_keyframe_ = true;
                    pending_.clear();
                    pending_pli_.store(true, std::memory_order_release);
                }
                return true;
            }
            reset_codec();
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
            bool send_pli = false;
            {
                std::unique_lock lock(mu_);
                auto available = [this]() {
                    return stopped_ || !pending_.empty() || pending_pli_.load(std::memory_order_acquire);
                };
                if (!codec_) ready_.wait(lock, available);
                else ready_.wait_for(lock, std::chrono::milliseconds(8), available);
                if (stopped_) break;
                send_pli = pending_pli_.exchange(false, std::memory_order_acq_rel);
                if (!pending_.empty()) {
                    frame = std::move(pending_.front());
                    pending_.pop_front();
                }
            }
            if (send_pli && request_keyframe_) request_keyframe_();
            drain();
            if (!frame.data.empty() && !decode(frame)) {
                reset_codec();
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
        reset_codec();
    }

    std::unique_ptr<ANativeWindow, decltype(&ANativeWindow_release)> window_;
    SizeCallback size_;
    NeedKeyframeCallback request_keyframe_;
    std::unique_ptr<AMediaCodec, decltype(&destroy_codec)> codec_{nullptr, destroy_codec};
    int width_ = 0, height_ = 0;
    std::size_t max_input_size_ = 0;
    bool announced_ = false;
    std::mutex mu_;
    std::condition_variable ready_;
    std::deque<Frame> pending_;
    std::atomic<bool> pending_pli_{false};
    bool need_keyframe_ = true;
    bool stopped_ = false;
    std::thread worker_;
};

}
