#include "desktop_stream.hpp"

#include "lighthop/input_ledger.hpp"
#include "lighthop/platform.hpp"

#include <array>
#include <set>
#include <utility>

namespace lighthop {

void VideoSink::set(Callback callback) {
    std::lock_guard lock(mu_);
    callback_ = std::move(callback);
}

bool VideoSink::attached() const {
    std::lock_guard lock(mu_);
    return static_cast<bool>(callback_);
}

void VideoSink::deliver(const av::VideoFrame& frame, std::uint32_t width, std::uint32_t height) {
    std::lock_guard lock(mu_);
    if (callback_) callback_(frame, width, height);
}

#if LH_HAS_DESKTOP_HOST
struct DesktopStream::Sender {
    std::unique_ptr<platform::IScreenCapturer> screen = platform::create_platform_screen_capturer();
    std::unique_ptr<platform::IVideoEncoder> codec = platform::create_platform_video_encoder();
    av::VideoFragmenter fragmenter{1};
    std::atomic<bool> keyframe{true};
    std::vector<std::uint8_t> previous;
    std::uint64_t sent_at = 0, keyframe_at = 0;
    std::uint32_t width = 0, height = 0;
    bool gaming = false;
    bool running = false;

    ~Sender() { stop(); }

    void stop() {
        screen->stop();
        running = false;
        width = height = 0;
        previous.clear();
    }

    bool start(DesktopStream& stream, bool fast) {
        if (running && gaming == fast) return true;
        if (running) stop();
        gaming = fast;
        const unsigned fps = fast ? 30 : 15;
        keyframe.store(true);
        running = screen->start("", fps, [this, &stream, fps](const platform::VideoFrameRaw& raw) {
            if (raw.width != width || raw.height != height) {
                if (codec->configure(av::VideoCodec::H264_420, raw.width, raw.height,
                                     gaming ? 4000000 : 2000000, fps) != LH_OK) return;
                width = raw.width;
                height = raw.height;
                keyframe.store(true);
            }
            const bool force = keyframe.exchange(false) || raw.pts_us - keyframe_at >= 2000000u;
            if (!force && raw.pts_us - sent_at < 500000u && previous == raw.bgra) return;
            av::VideoFrame frame;
            if (codec->encode(raw, force, frame) != LH_OK || frame.bitstream.empty()) {
                if (force) keyframe.store(true);
                return;
            }
            previous = raw.bgra;
            sent_at = raw.pts_us;
            if (frame.keyframe) keyframe_at = sent_at;
            auto packets = fragmenter.fragment(frame);
            if (packets.empty()) {
                keyframe.store(true);
                return;
            }
            const std::array<std::uint8_t, 4> dimensions{
                static_cast<std::uint8_t>(width >> 8), static_cast<std::uint8_t>(width),
                static_cast<std::uint8_t>(height >> 8), static_cast<std::uint8_t>(height),
            };
            for (auto& packet : packets) {
                packet.insert(packet.begin(), dimensions.begin(), dimensions.end());
                if (stream.session_.send_app_data(e2ee::kInnerVideoFragment, packet) != LH_OK) {
                    keyframe.store(true);
                    return;
                }
            }
            stream.record(frame.bitstream.size());
        }) == LH_OK;
        return running;
    }
};
#endif

#if LH_HAS_DESKTOP_VIEWER
struct DesktopStream::Viewer {
    std::set<std::uint16_t> held_keys;
    std::uint8_t held_buttons = 0;
    std::uint64_t last_hold = 0;
    std::unique_ptr<platform::IVideoDecoder> codec = platform::create_platform_video_decoder();
    std::unique_ptr<platform::ViewerWindow> window = platform::create_viewer_window();
    platform::VideoFrameRaw raw;
    platform::ViewerInput input;
    bool opened = false;

    explicit Viewer(transport::TransportSession& session) {
        input.pointer = [this, &session](input::PointerEvent ev) {
            if (!ev.valid()) return;
            if (ev.action == LH_POINTER_BUTTON_DOWN) held_buttons |= static_cast<std::uint8_t>(ev.x);
            if (ev.action == LH_POINTER_BUTTON_UP) held_buttons &= static_cast<std::uint8_t>(~ev.x);
            (void)session.send_app_data(e2ee::kInnerPointer, input::encode_pointer(ev));
        };
        input.key = [this, &session](input::KeyEvent ev) {
            if (ev.pressed) held_keys.insert(ev.hid_usage);
            else held_keys.erase(ev.hid_usage);
            (void)session.send_app_data(e2ee::kInnerKeyEvent, input::encode_key_event(ev));
        };
        input.reset = [this, &session]() {
            held_buttons = 0;
            held_keys.clear();
            (void)session.send_app_data(e2ee::kInnerInputReset, {});
        };
        window->set_on_input_reset(input.reset);
    }

    void confirm_held(transport::TransportSession& session, std::uint64_t now_us) {
        if ((!held_buttons && held_keys.empty()) || now_us - last_hold < 250000u) return;
        last_hold = now_us;
        (void)session.send_app_data(e2ee::kInnerInputHold, input::encode_input_hold(held_buttons, held_keys));
    }

    bool show(const av::VideoFrame& frame) {
        if (!opened && codec->configure(frame.codec) != LH_OK) return false;
        if (codec->decode(frame, raw) != LH_OK) return false;
        if (!opened) {
            opened = window->open("Lighthop · Remote", raw.width, raw.height) == LH_OK;
            if (!opened) return false;
        }
        return window->present(raw) == LH_OK;
    }
};
#endif

DesktopStream::DesktopStream(transport::TransportSession& session, VideoSink& sink, bool host, bool desktop)
    : session_(session), sink_(sink), host_(host) {
#if LH_HAS_DESKTOP_HOST
    if (desktop && host) sender_ = std::make_unique<Sender>();
#endif
#if LH_HAS_DESKTOP_VIEWER
    if (desktop && !host) {
        viewer_ = std::make_unique<Viewer>(session);
        viewer_->input.unlock = [this]() { unlock_ = true; };
    }
#endif
    (void)desktop;
}

DesktopStream::~DesktopStream() = default;

bool DesktopStream::receive(const e2ee::DecryptedFrame& frame, std::uint64_t now_us) {
    const auto& data = frame.payload;
    if (frame.inner_type == e2ee::kInnerVideoRequest) {
#if LH_HAS_DESKTOP_HOST
        if (sender_ && data.size() == 2 && (data[0] == LH_PROFILE_OFFICE || data[0] == LH_PROFILE_GAMING)) {
            requested_gaming_ = data[0] == LH_PROFILE_GAMING;
            last_request_ = now_us;
            if (data[1]) sender_->keyframe.store(true);
        }
#endif
        return true;
    }
    if (frame.inner_type != e2ee::kInnerVideoFragment) return false;
    if (host_ || !last_request_ || data.size() < 4) return true;
    const auto width = (static_cast<unsigned>(data[0]) << 8) | data[1];
    const auto height = (static_cast<unsigned>(data[2]) << 8) | data[3];
    if (width < 16 || width > 1920 || height < 16 || height > 1080 || ((width | height) & 1u)) return true;
    av::VideoFrame video;
    std::vector<av::NackRequest> nacks;
    auto packet = std::span<const std::uint8_t>(data).subspan(4);
    if (receiver_.ingest(packet, now_us, video, nacks) != av::ReassemblyStatus::Complete ||
        video.codec != av::VideoCodec::H264_420 || video.frame_id <= last_frame_) return true;
    if (video.frame_id != last_frame_ + 1) need_keyframe_ = true;
    last_frame_ = video.frame_id;
    if (need_keyframe_ && !video.keyframe) return true;
    need_keyframe_ = false;
#if LH_HAS_DESKTOP_VIEWER
    if (viewer_ && !viewer_->show(video)) {
        need_keyframe_ = true;
        return true;
    }
#endif
    sink_.deliver(video, width, height);
    record(video.bitstream.size());
    return true;
}

bool DesktopStream::tick(std::uint64_t now_us, bool gaming, bool relative_mouse) {
    bool rendering = sink_.attached();
#if LH_HAS_DESKTOP_HOST
    if (sender_ && last_request_) {
        if (now_us - last_request_ > 3000000u) {
            sender_->stop();
            last_request_ = 0;
        } else if (!sender_->start(*this, requested_gaming_)) return false;
    }
#endif
#if LH_HAS_DESKTOP_VIEWER
    if (viewer_) {
        rendering = true;
        if (viewer_->opened) {
            (void)viewer_->window->set_relative_mouse_lock(relative_mouse);
            if (!viewer_->window->process_events(viewer_->input)) return false;
            viewer_->confirm_held(session_, now_us);
        }
    }
#else
    (void)relative_mouse;
#endif
    if (host_) return true;
    if (!rendering) {
        last_request_ = 0;
        need_keyframe_ = true;
        return true;
    }
    if (receiver_.poll_timeout_pli(now_us)) need_keyframe_ = true;
    if (!last_request_ || now_us - last_request_ >= 500000u || requested_gaming_ != gaming) {
        requested_gaming_ = gaming;
        last_request_ = now_us;
        const std::array<std::uint8_t, 2> request{
            static_cast<std::uint8_t>(gaming ? LH_PROFILE_GAMING : LH_PROFILE_OFFICE),
            static_cast<std::uint8_t>(need_keyframe_),
        };
        (void)session_.send_app_data(e2ee::kInnerVideoRequest, request);
    }
    return true;
}

void DesktopStream::record(std::size_t bytes) {
    bytes_.fetch_add(bytes);
    frames_.fetch_add(1);
}

void DesktopStream::measure(std::uint64_t now_us, std::uint32_t& fps, std::uint32_t& kbps) {
    if (!last_measure_) last_measure_ = now_us;
    const auto elapsed = now_us - last_measure_;
    if (elapsed < 1000000u) return;
    fps = static_cast<std::uint32_t>((frames_.exchange(0) * 1000000ull + elapsed / 2) / elapsed);
    kbps = static_cast<std::uint32_t>(bytes_.exchange(0) * 8000ull / elapsed);
    last_measure_ = now_us;
}

}
