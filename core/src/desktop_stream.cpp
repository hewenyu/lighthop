#include "desktop_stream.hpp"

#include "lighthop/input_ledger.hpp"
#include "lighthop/platform.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <map>
#include <thread>
#include <utility>

namespace lighthop {

namespace {

constexpr std::uint64_t kPliMinIntervalUs = 120000u;
constexpr std::uint64_t kKeepaliveRequestUs = 500000u;
constexpr std::size_t kMaxNackBatch = 64u;
#if LH_HAS_DESKTOP_HOST
constexpr std::size_t kMaxCachedFrameDims = 64u;
constexpr std::size_t kBurstPaceInterval = 24u;
constexpr auto kBurstPaceSleep = std::chrono::microseconds(150);

std::uint64_t hash_frame_strided(const platform::VideoFrameRaw& raw) noexcept {
    std::uint64_t h = 14695981039346656037ull;
    auto mix = [&h](std::uint64_t v) noexcept {
        h ^= v;
        h *= 1099511628211ull;
    };
    mix(raw.width);
    mix(raw.height);
    mix(raw.bgra.size());
    const std::size_t n = raw.bgra.size();
    const std::size_t stride = std::max<std::size_t>(32u, n / 4096u);
    for (std::size_t i = 0; i + 8u <= n; i += stride) {
        std::uint64_t word = 0;
        std::memcpy(&word, raw.bgra.data() + i, sizeof(word));
        mix(word);
    }
    if (n >= 8u) {
        std::uint64_t tail = 0;
        std::memcpy(&tail, raw.bgra.data() + n - 8u, sizeof(tail));
        mix(tail);
    }
    return h;
}
#endif

void write_u32_be(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_u16_be(std::uint8_t* dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>(v & 0xFFu);
}

#if LH_HAS_DESKTOP_HOST
std::uint32_t read_u32_be(const std::uint8_t* src) noexcept {
    return (static_cast<std::uint32_t>(src[0]) << 24)
        | (static_cast<std::uint32_t>(src[1]) << 16)
        | (static_cast<std::uint32_t>(src[2]) << 8)
        | static_cast<std::uint32_t>(src[3]);
}

std::uint16_t read_u16_be(const std::uint8_t* src) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(src[0]) << 8) | src[1]);
}
#endif

}

void VideoSink::set(Callback callback) {
    std::unique_lock lock(mu_);
    cv_.wait(lock, [this] { return in_flight_ == 0u; });
    callback_ = std::move(callback);
}

bool VideoSink::attached() const {
    std::lock_guard lock(mu_);
    return static_cast<bool>(callback_);
}

void VideoSink::deliver(const av::VideoFrame& frame, std::uint32_t width, std::uint32_t height) {
    Callback cb;
    {
        std::lock_guard lock(mu_);
        if (!callback_) return;
        cb = callback_;
        ++in_flight_;
    }
    struct Guard {
        std::mutex& mu;
        std::condition_variable& cv;
        std::size_t& count;
        ~Guard() {
            {
                std::lock_guard lock(mu);
                --count;
            }
            cv.notify_all();
        }
    } guard{mu_, cv_, in_flight_};
    cb(frame, width, height);
}

#if LH_HAS_DESKTOP_HOST
struct DesktopStream::Sender {
    std::unique_ptr<platform::IScreenCapturer> screen = platform::create_platform_screen_capturer();
    std::unique_ptr<platform::IVideoEncoder> codec = platform::create_platform_video_encoder();
    // Lock order: encode_mu_ is always released before acquiring fragment_mu or calling send_app_data.
    std::mutex encode_mu_;
    std::mutex fragment_mu;
    av::VideoFragmenter fragmenter{2048};
    std::map<std::uint32_t, std::array<std::uint8_t, 4>> frame_dims;
    std::atomic<bool> keyframe{true};
    bool has_prev = false;
    std::uint64_t prev_hash = 0;
    std::uint32_t prev_width = 0, prev_height = 0;
    std::uint64_t sent_at = 0, keyframe_at = 0;
    std::uint32_t width = 0, height = 0;
    bool gaming = false;
    bool running = false;

    ~Sender() { stop(); }

    void stop() {
        screen->stop();
        running = false;
        {
            std::lock_guard lock(encode_mu_);
            width = height = 0;
            has_prev = false;
            prev_hash = 0;
            prev_width = prev_height = 0;
        }
        std::lock_guard lock(fragment_mu);
        frame_dims.clear();
    }

    void handle_nacks(DesktopStream& stream, std::span<const std::uint8_t> payload) {
        if (payload.size() < 6u || (payload.size() % 6u) != 0u) return;
        const std::size_t count = std::min<std::size_t>(payload.size() / 6u, kMaxNackBatch);
        std::vector<std::vector<std::uint8_t>> resend;
        resend.reserve(count);
        {
            std::lock_guard lock(fragment_mu);
            for (std::size_t i = 0; i < count; ++i) {
                const std::uint8_t* entry = payload.data() + i * 6u;
                const av::NackRequest req{read_u32_be(entry), read_u16_be(entry + 4)};
                auto pkt = fragmenter.handle_nack(req);
                if (!pkt.has_value()) continue;
                auto dim_it = frame_dims.find(req.frame_id);
                if (dim_it == frame_dims.end()) continue;
                std::vector<std::uint8_t> wire(4u + pkt->size());
                std::memcpy(wire.data(), dim_it->second.data(), 4u);
                std::memcpy(wire.data() + 4u, pkt->data(), pkt->size());
                resend.push_back(std::move(wire));
            }
        }
        for (std::size_t i = 0; i < resend.size(); ++i) {
            if (stream.session_.send_app_data(e2ee::kInnerVideoFragment, resend[i]) != LH_OK) break;
            if ((i + 1u) % kBurstPaceInterval == 0u && i + 1u < resend.size()) {
                std::this_thread::sleep_for(kBurstPaceSleep);
            }
        }
    }

    bool start(DesktopStream& stream, bool fast) {
        if (running && gaming == fast) return true;
        if (running) stop();
        gaming = fast;
        const unsigned fps = fast ? 60u : 20u;
        const std::uint32_t bitrate_bps = fast ? 6000000u : 2500000u;
        keyframe.store(true);
        running = screen->start("", fps, [this, &stream, fps, bitrate_bps](const platform::VideoFrameRaw& raw) {
            av::VideoFrame frame;
            std::array<std::uint8_t, 4> dimensions{};
            {
                std::lock_guard enc_lock(encode_mu_);
                if (raw.width != width || raw.height != height) {
                    if (codec->configure(av::VideoCodec::H264_420, raw.width, raw.height, bitrate_bps, fps) != LH_OK) return;
                    width = raw.width;
                    height = raw.height;
                    has_prev = false;
                    keyframe.store(true);
                }
                const bool force = keyframe.exchange(false) || raw.pts_us - keyframe_at >= 2000000u;
                const std::uint64_t frame_hash = hash_frame_strided(raw);
                if (!force && has_prev && raw.pts_us - sent_at < 500000u &&
                    raw.width == prev_width && raw.height == prev_height && frame_hash == prev_hash) {
                    return;
                }
                if (codec->encode(raw, force, frame) != LH_OK || frame.bitstream.empty()) {
                    if (force) keyframe.store(true);
                    return;
                }
                has_prev = true;
                prev_hash = frame_hash;
                prev_width = raw.width;
                prev_height = raw.height;
                sent_at = raw.pts_us;
                if (frame.keyframe) keyframe_at = sent_at;
                dimensions = {
                    static_cast<std::uint8_t>(width >> 8), static_cast<std::uint8_t>(width),
                    static_cast<std::uint8_t>(height >> 8), static_cast<std::uint8_t>(height),
                };
            }
            std::vector<std::vector<std::uint8_t>> packets;
            {
                std::lock_guard lock(fragment_mu);
                packets = fragmenter.fragment(frame);
                if (!packets.empty()) {
                    frame_dims[frame.frame_id] = dimensions;
                    while (frame_dims.size() > kMaxCachedFrameDims) {
                        frame_dims.erase(frame_dims.begin());
                    }
                }
            }
            if (packets.empty()) {
                return;
            }
            std::vector<std::uint8_t> wire_pkt;
            for (std::size_t i = 0; i < packets.size(); ++i) {
                const auto& packet = packets[i];
                wire_pkt.resize(4u + packet.size());
                std::memcpy(wire_pkt.data(), dimensions.data(), 4u);
                std::memcpy(wire_pkt.data() + 4u, packet.data(), packet.size());
                if (stream.session_.send_app_data(e2ee::kInnerVideoFragment, wire_pkt) != LH_OK) {
                    keyframe.store(true);
                    return;
                }
                if ((i + 1u) % kBurstPaceInterval == 0u && i + 1u < packets.size()) {
                    std::this_thread::sleep_for(kBurstPaceSleep);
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
    std::unique_ptr<platform::IVideoDecoder> codec = platform::create_platform_video_decoder();
    std::unique_ptr<platform::ViewerWindow> window = platform::create_viewer_window();
    platform::VideoFrameRaw raw;
    platform::ViewerInput input;
    bool opened = false;

    explicit Viewer(DesktopStream& owner) {
        input.pointer = [&owner](input::PointerEvent ev) {
            if (!ev.valid()) return;
            (void)owner.send_control(e2ee::kInnerPointer, input::encode_pointer(ev));
        };
        input.key = [&owner](input::KeyEvent ev) {
            (void)owner.send_control(e2ee::kInnerKeyEvent, input::encode_key_event(ev));
        };
        input.reset = [&owner]() {
            (void)owner.send_control(e2ee::kInnerInputReset, {});
        };
        window->set_on_input_reset(input.reset);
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

DesktopStream::DesktopStream(
    transport::TransportSession& session,
    VideoSink& sink,
    bool host,
    bool desktop,
    ControlSendFn control_send
) : session_(session), sink_(sink), host_(host), control_send_(std::move(control_send)) {
#if LH_HAS_DESKTOP_HOST
    if (desktop && host) sender_ = std::make_unique<Sender>();
#endif
#if LH_HAS_DESKTOP_VIEWER
    if (desktop && !host) {
        viewer_ = std::make_unique<Viewer>(*this);
        viewer_->input.unlock = [this]() { unlock_ = true; };
    }
#endif
    (void)desktop;
}

DesktopStream::~DesktopStream() = default;

lh_error_t DesktopStream::send_control(std::uint8_t inner_type, std::span<const std::uint8_t> payload) {
    if (control_send_) return control_send_(inner_type, payload);
    return session_.send_app_data(inner_type, payload);
}

void DesktopStream::request_keyframe() noexcept {
    pli_requested_.store(true, std::memory_order_release);
    last_pli_request_us_.store(0u, std::memory_order_release);
}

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
    if (frame.inner_type == e2ee::kInnerVideoNack) {
#if LH_HAS_DESKTOP_HOST
        if (sender_) sender_->handle_nacks(*this, data);
#endif
        return true;
    }
    if (frame.inner_type != e2ee::kInnerVideoFragment) return false;
    if (host_ || !last_request_ || data.size() < 4) return true;
    const auto width = (static_cast<unsigned>(data[0]) << 8) | data[1];
    const auto height = (static_cast<unsigned>(data[2]) << 8) | data[3];
    if (width < 16 || width > 3840 || height < 16 || height > 2160 || ((width | height) & 1u)) return true;
    av::VideoFrame video;
    std::vector<av::NackRequest> nacks;
    auto packet = std::span<const std::uint8_t>(data).subspan(4);
    const auto status = receiver_.ingest(packet, now_us, video, nacks);
    if (!nacks.empty()) {
        const std::size_t count = std::min<std::size_t>(nacks.size(), kMaxNackBatch);
        std::vector<std::uint8_t> nack_payload(count * 6u);
        for (std::size_t i = 0; i < count; ++i) {
            write_u32_be(nack_payload.data() + i * 6u, nacks[i].frame_id);
            write_u16_be(nack_payload.data() + i * 6u + 4u, nacks[i].frag_idx);
        }
        (void)session_.send_app_data(e2ee::kInnerVideoNack, nack_payload);
    }
    if (status != av::ReassemblyStatus::Complete ||
        video.codec != av::VideoCodec::H264_420 || video.frame_id <= last_frame_) return true;
    if (video.frame_id != last_frame_ + 1) {
        decoder_needs_keyframe_.store(true, std::memory_order_release);
        pli_requested_.store(true, std::memory_order_release);
    }
    last_frame_ = video.frame_id;
    if (decoder_needs_keyframe_.load(std::memory_order_acquire) && !video.keyframe) return true;
    decoder_needs_keyframe_.store(false, std::memory_order_release);
    if (video.keyframe) pli_requested_.store(false, std::memory_order_release);
#if LH_HAS_DESKTOP_VIEWER
    if (viewer_ && !viewer_->show(video)) {
        decoder_needs_keyframe_.store(true, std::memory_order_release);
        request_keyframe();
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
        }
    }
#else
    (void)relative_mouse;
#endif
    if (host_) return true;
    if (!rendering) {
        last_request_ = 0;
        decoder_needs_keyframe_.store(true, std::memory_order_release);
        pli_requested_.store(true, std::memory_order_release);
        return true;
    }
    if (receiver_.poll_timeout_pli(now_us)) request_keyframe();
    const bool need_kf = pli_requested_.load(std::memory_order_acquire)
        || decoder_needs_keyframe_.load(std::memory_order_acquire);
    const std::uint64_t last_pli = last_pli_request_us_.load(std::memory_order_acquire);
    const bool immediate_pli = need_kf && (last_pli == 0u || now_us >= last_pli + kPliMinIntervalUs);
    if (!last_request_ || immediate_pli || now_us - last_request_ >= kKeepaliveRequestUs || requested_gaming_ != gaming) {
        requested_gaming_ = gaming;
        last_request_ = now_us;
        if (need_kf) last_pli_request_us_.store(now_us, std::memory_order_release);
        const std::array<std::uint8_t, 2> request{
            static_cast<std::uint8_t>(gaming ? LH_PROFILE_GAMING : LH_PROFILE_OFFICE),
            static_cast<std::uint8_t>(need_kf ? 1u : 0u),
        };
        (void)send_control(e2ee::kInnerVideoRequest, request);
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
