#include "lighthop/platform.hpp"
#include "lighthop/crypto.hpp"

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>

namespace lighthop::platform {

namespace {

std::string to_lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

struct MacKeyPair {
    std::uint16_t hid;
    std::uint16_t keycode;
};

constexpr std::array<MacKeyPair, 65> kMacKeyMap = {{
    {0x04, 0x00}, {0x05, 0x0B}, {0x06, 0x08}, {0x07, 0x02}, {0x08, 0x0E}, {0x09, 0x03},
    {0x0A, 0x05}, {0x0B, 0x04}, {0x0C, 0x22}, {0x0D, 0x26}, {0x0E, 0x28}, {0x0F, 0x25},
    {0x10, 0x2E}, {0x11, 0x2D}, {0x12, 0x1F}, {0x13, 0x23}, {0x14, 0x0C}, {0x15, 0x0F},
    {0x16, 0x01}, {0x17, 0x11}, {0x18, 0x20}, {0x19, 0x09}, {0x1A, 0x0D}, {0x1B, 0x07},
    {0x1C, 0x10}, {0x1D, 0x06}, {0x1E, 0x12}, {0x1F, 0x13}, {0x20, 0x14}, {0x21, 0x15},
    {0x22, 0x17}, {0x23, 0x16}, {0x24, 0x1A}, {0x25, 0x1C}, {0x26, 0x19}, {0x27, 0x1D},
    {0x28, 0x24}, {0x29, 0x35}, {0x2A, 0x33}, {0x2B, 0x30}, {0x2C, 0x31},
    {0x3A, 0x7A}, {0x3B, 0x78}, {0x3C, 0x63}, {0x3D, 0x76}, {0x3E, 0x60}, {0x3F, 0x61},
    {0x40, 0x62}, {0x41, 0x64}, {0x42, 0x65}, {0x43, 0x6D}, {0x44, 0x67}, {0x45, 0x6F},
    {0x4C, 0x75},
    {0x4F, 0x7C}, {0x50, 0x7B}, {0x51, 0x7D}, {0x52, 0x7E},
    {0xE0, 0x3B}, {0xE1, 0x38}, {0xE2, 0x3A}, {0xE3, 0x37},
    {0xE4, 0x3E}, {0xE5, 0x3C}, {0xE6, 0x3D},
}};

struct WinKeyPair {
    std::uint16_t hid;
    std::uint16_t scancode;
    bool extended;
};

constexpr std::array<WinKeyPair, 66> kWinKeyMap = {{
    {0x04, 0x1E, false}, {0x05, 0x30, false}, {0x06, 0x2E, false}, {0x07, 0x20, false},
    {0x08, 0x12, false}, {0x09, 0x21, false}, {0x0A, 0x22, false}, {0x0B, 0x23, false},
    {0x0C, 0x17, false}, {0x0D, 0x24, false}, {0x0E, 0x25, false}, {0x0F, 0x26, false},
    {0x10, 0x32, false}, {0x11, 0x31, false}, {0x12, 0x18, false}, {0x13, 0x19, false},
    {0x14, 0x10, false}, {0x15, 0x13, false}, {0x16, 0x1F, false}, {0x17, 0x14, false},
    {0x18, 0x16, false}, {0x19, 0x2F, false}, {0x1A, 0x11, false}, {0x1B, 0x2D, false},
    {0x1C, 0x15, false}, {0x1D, 0x2C, false}, {0x1E, 0x02, false}, {0x1F, 0x03, false},
    {0x20, 0x04, false}, {0x21, 0x05, false}, {0x22, 0x06, false}, {0x23, 0x07, false},
    {0x24, 0x08, false}, {0x25, 0x09, false}, {0x26, 0x0A, false}, {0x27, 0x0B, false},
    {0x28, 0x1C, false}, {0x29, 0x01, false}, {0x2A, 0x0E, false}, {0x2B, 0x0F, false},
    {0x2C, 0x39, false},
    {0x3A, 0x3B, false}, {0x3B, 0x3C, false}, {0x3C, 0x3D, false}, {0x3D, 0x3E, false},
    {0x3E, 0x3F, false}, {0x3F, 0x40, false}, {0x40, 0x41, false}, {0x41, 0x42, false},
    {0x42, 0x43, false}, {0x43, 0x44, false}, {0x44, 0x57, false}, {0x45, 0x58, false},
    {0x4C, 0x53, true},
    {0x4F, 0x4D, true}, {0x50, 0x4B, true}, {0x51, 0x50, true}, {0x52, 0x48, true},
    {0xE0, 0x1D, false}, {0xE1, 0x2A, false}, {0xE2, 0x38, false}, {0xE3, 0x5B, true},
    {0xE4, 0x1D, true},  {0xE5, 0x36, false}, {0xE6, 0x38, true},  {0xE7, 0x5C, true},
}};

}

ViewportRect compute_aspect_fit_rect(
    double view_width,
    double view_height,
    double video_width,
    double video_height
) noexcept {
    ViewportRect out{};
    if (view_width <= 0.0 || view_height <= 0.0 || video_width <= 0.0 || video_height <= 0.0) {
        return out;
    }
    const double view_aspect = view_width / view_height;
    const double vid_aspect = video_width / video_height;
    if (vid_aspect > view_aspect) {
        out.width = view_width;
        out.height = view_width / vid_aspect;
        out.x = 0.0;
        out.y = (view_height - out.height) * 0.5;
    } else {
        out.height = view_height;
        out.width = view_height * vid_aspect;
        out.x = (view_width - out.width) * 0.5;
        out.y = 0.0;
    }
    return out;
}

MappedPoint map_view_point_to_remote(
    double px,
    double py,
    double view_width,
    double view_height,
    double video_width,
    double video_height
) noexcept {
    MappedPoint out{};
    const ViewportRect rect = compute_aspect_fit_rect(view_width, view_height, video_width, video_height);
    if (rect.width <= 0.0 || rect.height <= 0.0) return out;
    if (px < rect.x || px >= rect.x + rect.width || py < rect.y || py >= rect.y + rect.height) {
        return out;
    }
    out.inside_video = true;
    out.norm_x = std::clamp((px - rect.x) / rect.width, 0.0, 1.0);
    out.norm_y = std::clamp((py - rect.y) / rect.height, 0.0, 1.0);
    out.abs_x = static_cast<std::uint16_t>(std::lround(out.norm_x * 65535.0));
    out.abs_y = static_cast<std::uint16_t>(std::lround(out.norm_y * 65535.0));
    return out;
}

std::optional<std::uint16_t> hid_to_macos_keycode(std::uint16_t hid_usage) noexcept {
    if (hid_usage == 0xE7) return static_cast<std::uint16_t>(0x36);
    for (const auto& p : kMacKeyMap) {
        if (p.hid == hid_usage) return p.keycode;
    }
    return std::nullopt;
}

std::uint16_t macos_keycode_to_hid(std::uint16_t mac_keycode) noexcept {
    if (mac_keycode == 0x36u) return 0xE7u;
    for (const auto& p : kMacKeyMap) {
        if (p.keycode == mac_keycode) return p.hid;
    }
    return 0u;
}

std::optional<std::uint16_t> hid_to_win_scancode(std::uint16_t hid_usage, bool& out_extended) noexcept {
    for (const auto& p : kWinKeyMap) {
        if (p.hid == hid_usage) {
            out_extended = p.extended;
            return p.scancode;
        }
    }
    out_extended = false;
    return std::nullopt;
}

std::optional<std::uint16_t> win_scancode_to_hid(std::uint16_t scancode, bool extended) noexcept {
    for (const auto& p : kWinKeyMap) {
        if (p.scancode == scancode && p.extended == extended) {
            return p.hid;
        }
    }
    return std::nullopt;
}

bool is_concealed_clipboard_type(std::string_view uti_or_format) noexcept {
    const std::string lower = to_lower_ascii(uti_or_format);
    return lower == "org.nspasteboard.concealedtype"
        || lower == "org.nspasteboard.transienttype"
        || lower == "org.nspasteboard.autogeneratedtype"
        || lower == "com.agilebits.onepassword"
        || lower == "excludeclipboardcontentfrommonitorprocessing"
        || lower == "clipboard viewer ignore";
}

bool build_unattended_auth_frame(
    std::span<const std::uint8_t, 32> token,
    std::string_view command,
    std::vector<std::uint8_t>& out_frame
) {
    out_frame.clear();
    if (command.size() > 65535u) return false;
    out_frame.reserve(34u + command.size());
    out_frame.insert(out_frame.end(), token.begin(), token.end());
    out_frame.push_back(static_cast<std::uint8_t>((command.size() >> 8) & 0xFFu));
    out_frame.push_back(static_cast<std::uint8_t>(command.size() & 0xFFu));
    out_frame.insert(out_frame.end(), command.begin(), command.end());
    return true;
}

bool verify_unattended_auth_frame(
    std::span<const std::uint8_t> frame,
    std::span<const std::uint8_t, 32> expected_token,
    std::string& out_command
) noexcept {
    out_command.clear();
    if (frame.size() < 34u) return false;
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < 32u; ++i) {
        diff |= static_cast<std::uint8_t>(frame[i] ^ expected_token[i]);
    }
    if (diff != 0u) return false;
    const std::size_t len = (static_cast<std::size_t>(frame[32]) << 8) | frame[33];
    if (34u + len != frame.size()) return false;
    out_command.assign(reinterpret_cast<const char*>(frame.data() + 34u), len);
    return true;
}

lh_error_t check_role_supported(std::uint32_t role) noexcept {
    if constexpr (kControllerOnlyBuild) {
        if (role == LH_ROLE_HOST) {
            return LH_ERR_UNSUPPORTED_ROLE;
        }
    }
    if (role != LH_ROLE_CONTROLLER && role != LH_ROLE_HOST) {
        return LH_ERR_INVALID_ARG;
    }
    return LH_OK;
}

#if (!defined(__APPLE__) || (defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE)) && !defined(_WIN32)
namespace {

#ifndef LH_X11
class SyntheticEncoder final : public IVideoEncoder {
public:
    av::CodecCapabilities capabilities() const noexcept override { return {true, true, true}; }
    lh_error_t configure(av::VideoCodec codec, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) override {
        codec_ = codec;
        return LH_OK;
    }
    lh_error_t update_bitrate(std::uint32_t) override { return LH_OK; }
    lh_error_t encode(const VideoFrameRaw& raw, bool force_keyframe, av::VideoFrame& out_frame) override {
        const std::uint32_t id = ++frame_id_;
        out_frame = av::SyntheticAvBackend::encode_synthetic_frame(
            id, raw.pts_us, codec_, raw.width, raw.height, raw.bgra, force_keyframe || id == 1u, false);
        return LH_OK;
    }
private:
    av::VideoCodec codec_ = av::VideoCodec::H264_420;
    std::uint32_t frame_id_ = 0;
};

class SyntheticDecoder final : public IVideoDecoder {
public:
    av::CodecCapabilities capabilities() const noexcept override { return {true, true, true}; }
    lh_error_t configure(av::VideoCodec) override { return LH_OK; }
    lh_error_t decode(const av::VideoFrame& encoded, VideoFrameRaw& out_raw) override {
        std::uint64_t hash = 0;
        if (!av::SyntheticAvBackend::decode_synthetic_frame(encoded, out_raw.width, out_raw.height, hash)) {
            return LH_ERR_INVALID_ARG;
        }
        out_raw.pts_us = encoded.pts_us;
        return LH_OK;
    }
};

#endif

#ifndef LH_X11
class NullSessionWindow final : public ViewerWindow {
public:
    lh_error_t open(const std::string&, std::uint32_t, std::uint32_t) override { return LH_OK; }
    lh_error_t present(const VideoFrameRaw&) override { return LH_OK; }
    lh_error_t set_relative_mouse_lock(bool) override { return LH_OK; }
    void set_on_input_reset(std::function<void()> cb) override { on_reset_ = std::move(cb); }
    bool process_events(const ViewerInput&) override { return true; }
    void close() noexcept override { if (on_reset_) on_reset_(); }
private:
    std::function<void()> on_reset_;
};

#endif
class InMemoryClipboard final : public IClipboardProvider {
public:
    lh_error_t read_text(std::string& out_utf8, std::uint64_t& out_seq, bool& out_sensitive) override {
        out_utf8 = text_; out_seq = seq_; out_sensitive = false; return LH_OK;
    }
    lh_error_t write_text(std::string_view utf8, std::uint64_t& out_seq) override {
        text_.assign(utf8); out_seq = ++seq_; return LH_OK;
    }
private:
    std::string text_;
    std::uint64_t seq_ = 0;
};

#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
#ifndef LH_X11
class SyntheticScreenCapturer final : public IScreenCapturer {
public:
    PermissionDiagnostic check_permissions() const override { return {true, true, false, "synthetic"}; }
    std::vector<DisplayInfo> list_displays() const override { return {{"0", "Synthetic", 1280, 720, 1.0, true}}; }
    lh_error_t start(const std::string&, std::uint32_t, std::function<void(const VideoFrameRaw&)>) override { return LH_OK; }
    void stop() noexcept override {}
};

#endif
class SyntheticAudioCapturer final : public IAudioCapturer {
public:
    lh_error_t start(std::function<void(const AudioChunkPcm&)>) override { return LH_OK; }
    void stop() noexcept override {}
};

#ifndef LH_X11
class NullInputInjector final : public IInputInjector {
public:
    PermissionDiagnostic check_permissions() const override { return {true, true, false, "synthetic"}; }
    lh_error_t inject_key(std::uint16_t, bool) override { return LH_OK; }
    lh_error_t inject_mouse_button(std::uint8_t, bool) override { return LH_OK; }
    lh_error_t inject_mouse_motion(std::int32_t, std::int32_t, bool, std::uint16_t, std::uint16_t) override { return LH_OK; }
    lh_error_t inject_scroll(std::int32_t, std::int32_t) override { return LH_OK; }
};

#endif
class NullUnattendedCoordinator final : public IUnattendedCoordinator {
public:
    bool is_secure_desktop() const noexcept override { return false; }
    std::uint32_t desktop_generation() const noexcept override { return 1u; }
    PermissionDiagnostic diagnostics() const override { return {true, true, false, "synthetic"}; }
    lh_error_t prevent_idle_sleep(bool) override { return LH_OK; }
};
#endif

}

#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
#ifndef LH_X11
std::unique_ptr<IScreenCapturer> create_platform_screen_capturer() { return std::make_unique<SyntheticScreenCapturer>(); }
std::unique_ptr<IInputInjector> create_platform_input_injector() { return std::make_unique<NullInputInjector>(); }
#endif
std::unique_ptr<IAudioCapturer> create_platform_audio_capturer() { return std::make_unique<SyntheticAudioCapturer>(); }
std::unique_ptr<IUnattendedCoordinator> create_platform_unattended_coordinator() { return std::make_unique<NullUnattendedCoordinator>(); }
#endif

#ifndef LH_X11
std::unique_ptr<IVideoEncoder> create_platform_video_encoder() { return std::make_unique<SyntheticEncoder>(); }
std::unique_ptr<IVideoDecoder> create_platform_video_decoder() { return std::make_unique<SyntheticDecoder>(); }
#endif
#ifndef LH_X11
std::unique_ptr<ViewerWindow> create_viewer_window() { return std::make_unique<NullSessionWindow>(); }
std::unique_ptr<ISessionWindow> create_platform_session_window() { return create_viewer_window(); }
#endif
std::unique_ptr<IClipboardProvider> create_platform_clipboard_provider() { return std::make_unique<InMemoryClipboard>(); }
#endif

}
