#pragma once

#include "lighthop/av_pipeline.hpp"
#include "lighthop/platform.hpp"
#include "lighthop/transport.hpp"

#include <atomic>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <utility>

namespace lighthop {

class VideoSink {
public:
    using Callback = std::function<void(const av::VideoFrame&, std::uint32_t, std::uint32_t)>;
    void set(Callback callback);
    bool attached() const;
    void deliver(const av::VideoFrame& frame, std::uint32_t width, std::uint32_t height);

private:
    mutable std::mutex mu_;
    std::condition_variable cv_;
    Callback callback_;
    std::size_t in_flight_ = 0;
};

class DesktopStream {
public:
    using ControlSendFn = std::function<lh_error_t(std::uint8_t inner_type, std::span<const std::uint8_t> payload)>;

    DesktopStream(
        transport::TransportSession& session,
        VideoSink& sink,
        bool host,
        bool desktop,
        ControlSendFn control_send = {}
    );
    ~DesktopStream();
    bool receive(const e2ee::DecryptedFrame& frame, std::uint64_t now_us);
    bool tick(std::uint64_t now_us, bool gaming, bool relative_mouse);
    void request_keyframe() noexcept;
    void measure(std::uint64_t now_us, std::uint32_t& fps, std::uint32_t& kbps);
    bool gaming_requested() const noexcept { return requested_gaming_; }
    bool receiving_requests() const noexcept { return last_request_ != 0; }
    bool take_mouse_unlock() noexcept { return std::exchange(unlock_, false); }

private:
    void record(std::size_t bytes);
    lh_error_t send_control(std::uint8_t inner_type, std::span<const std::uint8_t> payload);

    transport::TransportSession& session_;
    VideoSink& sink_;
    const bool host_;
    ControlSendFn control_send_;
    av::VideoReassembler receiver_;
    std::uint32_t last_frame_ = 0;
    std::atomic<bool> pli_requested_{true};
    std::atomic<bool> decoder_needs_keyframe_{true};
    std::atomic<std::uint64_t> last_pli_request_us_{0};
    bool requested_gaming_ = false;
    bool unlock_ = false;
    std::uint64_t last_request_ = 0;
    std::uint64_t last_measure_ = 0;
    std::atomic<std::uint32_t> frames_{0};
    std::atomic<std::uint64_t> bytes_{0};
#if LH_HAS_DESKTOP_HOST
    struct Sender;
    std::unique_ptr<Sender> sender_;
#endif
#if LH_HAS_DESKTOP_VIEWER
    struct Viewer;
    std::unique_ptr<Viewer> viewer_;
#endif
};

}
