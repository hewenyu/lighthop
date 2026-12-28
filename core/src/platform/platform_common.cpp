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

constexpr auto kMacKeyMap = std::to_array<MacKeyPair>({
    {0x04, 0x00}, {0x05, 0x0B}, {0x06, 0x08}, {0x07, 0x02}, {0x08, 0x0E}, {0x09, 0x03},
    {0x0A, 0x05}, {0x0B, 0x04}, {0x0C, 0x22}, {0x0D, 0x26}, {0x0E, 0x28}, {0x0F, 0x25},
    {0x10, 0x2E}, {0x11, 0x2D}, {0x12, 0x1F}, {0x13, 0x23}, {0x14, 0x0C}, {0x15, 0x0F},
    {0x16, 0x01}, {0x17, 0x11}, {0x18, 0x20}, {0x19, 0x09}, {0x1A, 0x0D}, {0x1B, 0x07},
    {0x1C, 0x10}, {0x1D, 0x06}, {0x1E, 0x12}, {0x1F, 0x13}, {0x20, 0x14}, {0x21, 0x15},
    {0x22, 0x17}, {0x23, 0x16}, {0x24, 0x1A}, {0x25, 0x1C}, {0x26, 0x19}, {0x27, 0x1D},
    {0x28, 0x24}, {0x29, 0x35}, {0x2A, 0x33}, {0x2B, 0x30}, {0x2C, 0x31},
    {0x2D, 0x1B}, {0x2E, 0x18}, {0x2F, 0x21}, {0x30, 0x1E}, {0x31, 0x2A},
    {0x33, 0x29}, {0x34, 0x27}, {0x35, 0x32}, {0x36, 0x2B}, {0x37, 0x2F}, {0x38, 0x2C},
    {0x39, 0x39},
    {0x3A, 0x7A}, {0x3B, 0x78}, {0x3C, 0x63}, {0x3D, 0x76}, {0x3E, 0x60}, {0x3F, 0x61},
    {0x40, 0x62}, {0x41, 0x64}, {0x42, 0x65}, {0x43, 0x6D}, {0x44, 0x67}, {0x45, 0x6F},
    {0x46, 0x69}, {0x47, 0x6B}, {0x48, 0x71}, {0x49, 0x72}, {0x4A, 0x73}, {0x4B, 0x74},
    {0x4C, 0x75}, {0x4D, 0x77}, {0x4E, 0x79},
    {0x4F, 0x7C}, {0x50, 0x7B}, {0x51, 0x7D}, {0x52, 0x7E},
    {0x53, 0x47}, {0x54, 0x4B}, {0x55, 0x43}, {0x56, 0x4E}, {0x57, 0x45}, {0x58, 0x4C},
    {0x59, 0x53}, {0x5A, 0x54}, {0x5B, 0x55}, {0x5C, 0x56}, {0x5D, 0x57}, {0x5E, 0x58},
    {0x5F, 0x59}, {0x60, 0x5B}, {0x61, 0x5C}, {0x62, 0x52}, {0x63, 0x41}, {0x64, 0x0A},
    {0xE0, 0x3B}, {0xE1, 0x38}, {0xE2, 0x3A}, {0xE3, 0x37},
    {0xE4, 0x3E}, {0xE5, 0x3C}, {0xE6, 0x3D},
});

struct WinKeyPair {
    std::uint16_t hid;
    std::uint16_t scancode;
    bool extended;
};

constexpr auto kWinKeyMap = std::to_array<WinKeyPair>({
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
    {0x2D, 0x0C, false}, {0x2E, 0x0D, false}, {0x2F, 0x1A, false}, {0x30, 0x1B, false},
    {0x31, 0x2B, false}, {0x33, 0x27, false}, {0x34, 0x28, false}, {0x35, 0x29, false},
    {0x36, 0x33, false}, {0x37, 0x34, false}, {0x38, 0x35, false}, {0x39, 0x3A, false},
    {0x3A, 0x3B, false}, {0x3B, 0x3C, false}, {0x3C, 0x3D, false}, {0x3D, 0x3E, false},
    {0x3E, 0x3F, false}, {0x3F, 0x40, false}, {0x40, 0x41, false}, {0x41, 0x42, false},
    {0x42, 0x43, false}, {0x43, 0x44, false}, {0x44, 0x57, false}, {0x45, 0x58, false},
    {0x46, 0x37, true},  {0x47, 0x46, false}, {0x48, 0x45, false}, {0x49, 0x52, true},
    {0x4A, 0x47, true},  {0x4B, 0x49, true},  {0x4C, 0x53, true},  {0x4D, 0x4F, true},
    {0x4E, 0x51, true},
    {0x4F, 0x4D, true},  {0x50, 0x4B, true},  {0x51, 0x50, true},  {0x52, 0x48, true},
    {0x53, 0x45, true},  {0x54, 0x35, true},  {0x55, 0x37, false}, {0x56, 0x4A, false},
    {0x57, 0x4E, false}, {0x58, 0x1C, true},  {0x59, 0x4F, false}, {0x5A, 0x50, false},
    {0x5B, 0x51, false}, {0x5C, 0x4B, false}, {0x5D, 0x4C, false}, {0x5E, 0x4D, false},
    {0x5F, 0x47, false}, {0x60, 0x48, false}, {0x61, 0x49, false}, {0x62, 0x52, false},
    {0x63, 0x53, false}, {0x64, 0x56, false},
    {0xE0, 0x1D, false}, {0xE1, 0x2A, false}, {0xE2, 0x38, false}, {0xE3, 0x5B, true},
    {0xE4, 0x1D, true},  {0xE5, 0x36, false}, {0xE6, 0x38, true},  {0xE7, 0x5C, true},
});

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

namespace h264 {

namespace {

bool find_start_code(
    std::span<const std::uint8_t> data,
    std::size_t from,
    std::size_t& out_pos,
    std::size_t& out_len
) noexcept {
    if (from + 3u > data.size()) return false;
    for (std::size_t i = from; i + 3u <= data.size(); ++i) {
        if (data[i] == 0u && data[i + 1u] == 0u) {
            if (data[i + 2u] == 1u) {
                out_pos = i;
                out_len = 3u;
                return true;
            }
            if (i + 4u <= data.size() && data[i + 2u] == 0u && data[i + 3u] == 1u) {
                out_pos = i;
                out_len = 4u;
                return true;
            }
        }
    }
    return false;
}

void append_u32_be(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
}

}

AnnexBExtracted extract_annexb_avcc(std::span<const std::uint8_t> annexb) {
    AnnexBExtracted out{};
    std::size_t pos = 0;
    std::size_t sc_len = 0;
    if (!find_start_code(annexb, 0u, pos, sc_len)) return out;
    while (pos < annexb.size()) {
        const std::size_t nal_start = pos + sc_len;
        std::size_t next_pos = annexb.size();
        std::size_t next_sc_len = 0;
        const bool has_next = find_start_code(annexb, nal_start, next_pos, next_sc_len);
        std::size_t nal_end = has_next ? next_pos : annexb.size();
        while (nal_end > nal_start && annexb[nal_end - 1u] == 0u) --nal_end;
        if (nal_end > nal_start) {
            const std::uint8_t nal_type = static_cast<std::uint8_t>(annexb[nal_start] & 0x1Fu);
            const auto nal = annexb.subspan(nal_start, nal_end - nal_start);
            if (nal_type == 7u) {
                out.sps.emplace_back(nal.begin(), nal.end());
            } else if (nal_type == 8u) {
                out.pps.emplace_back(nal.begin(), nal.end());
            } else if (nal_type != 9u) {
                if (nal_type == 5u) out.has_idr = true;
                append_u32_be(out.avcc, static_cast<std::uint32_t>(nal.size()));
                out.avcc.insert(out.avcc.end(), nal.begin(), nal.end());
            }
        }
        if (!has_next) break;
        pos = next_pos;
        sc_len = next_sc_len;
    }
    return out;
}

}

void ViewerInputTracker::accumulate_scroll(
    double dx,
    double dy,
    double step,
    std::int32_t& out_x,
    std::int32_t& out_y
) noexcept {
    out_x = 0;
    out_y = 0;
    if (step <= 0.0 || !std::isfinite(dx) || !std::isfinite(dy)) return;
    scroll_rem_x_ += dx;
    scroll_rem_y_ += dy;
    const double wx = std::trunc(scroll_rem_x_ / step);
    const double wy = std::trunc(scroll_rem_y_ / step);
    if (wx != 0.0) {
        out_x = static_cast<std::int32_t>(std::clamp(wx, -120.0, 120.0));
        scroll_rem_x_ -= wx * step;
    }
    if (wy != 0.0) {
        out_y = static_cast<std::int32_t>(std::clamp(wy, -120.0, 120.0));
        scroll_rem_y_ -= wy * step;
    }
}

std::optional<std::uint16_t> hid_to_macos_keycode(std::uint16_t hid_usage) noexcept {
    if (hid_usage == 0xE7u) return static_cast<std::uint16_t>(0x36u);
    if (hid_usage == 0x32u) return static_cast<std::uint16_t>(0x2Au);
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
    if (hid_usage == 0x32u) {
        out_extended = false;
        return static_cast<std::uint16_t>(0x2Bu);
    }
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
#ifndef LH_X11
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
#endif

#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
#ifndef LH_X11
class SyntheticScreenCapturer final : public IScreenCapturer {
public:
    PermissionDiagnostic check_permissions() const override { return {true, true, false, "synthetic"}; }
    std::vector<DisplayInfo> list_displays() const override { return {{"0", "Synthetic", 1280, 720, 1.0, true}}; }
    lh_error_t start(const std::string&, std::uint32_t, std::function<void(const VideoFrameRaw&)>) override { return LH_OK; }
    void stop() noexcept override {}
};

class NullInputInjector final : public IInputInjector {
public:
    PermissionDiagnostic check_permissions() const override { return {true, true, false, "synthetic"}; }
    lh_error_t inject_key(std::uint16_t, bool) override { return LH_OK; }
    lh_error_t inject_mouse_button(std::uint8_t, bool) override { return LH_OK; }
    lh_error_t inject_mouse_motion(std::int32_t, std::int32_t, bool, std::uint16_t, std::uint16_t) override { return LH_OK; }
    lh_error_t inject_scroll(std::int32_t, std::int32_t) override { return LH_OK; }
};
#endif
#endif

}

#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
#ifndef LH_X11
std::unique_ptr<IScreenCapturer> create_platform_screen_capturer() { return std::make_unique<SyntheticScreenCapturer>(); }
std::unique_ptr<IInputInjector> create_platform_input_injector() { return std::make_unique<NullInputInjector>(); }
#endif
#endif

#ifndef LH_X11
std::unique_ptr<IVideoEncoder> create_platform_video_encoder() { return std::make_unique<SyntheticEncoder>(); }
std::unique_ptr<IVideoDecoder> create_platform_video_decoder() { return std::make_unique<SyntheticDecoder>(); }
#endif
#ifndef LH_X11
std::unique_ptr<ViewerWindow> create_viewer_window() { return std::make_unique<NullSessionWindow>(); }
#endif
#ifndef LH_X11
std::unique_ptr<IClipboardProvider> create_platform_clipboard_provider() { return std::make_unique<InMemoryClipboard>(); }
#endif
#endif

}
