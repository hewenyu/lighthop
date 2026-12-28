#pragma once

#include "lighthop/av_pipeline.hpp"
#include "lighthop/input_ledger.hpp"
#include "lighthop_core.h"

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

namespace lighthop::platform {

struct DisplayInfo {
    std::string id;
    std::string name;
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    double scale_factor = 1.0;
    bool primary = false;
};

struct PermissionDiagnostic {
    bool screen_capture_ok = true;
    bool accessibility_ok = true;
    bool filevault_prelogin_blocked = false;
    std::string message;
};

struct VideoFrameRaw {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    std::uint64_t pts_us = 0;
    std::vector<std::uint8_t> bgra;
};

struct ViewportRect {
    double x = 0.0;
    double y = 0.0;
    double width = 0.0;
    double height = 0.0;
};

struct MappedPoint {
    bool inside_video = false;
    double norm_x = 0.0;
    double norm_y = 0.0;
    std::uint16_t abs_x = 0;
    std::uint16_t abs_y = 0;
};

ViewportRect compute_aspect_fit_rect(
    double view_width,
    double view_height,
    double video_width,
    double video_height
) noexcept;

MappedPoint map_view_point_to_remote(
    double px,
    double py,
    double view_width,
    double view_height,
    double video_width,
    double video_height
) noexcept;

namespace h264 {

struct AnnexBExtracted {
    std::vector<std::vector<std::uint8_t>> sps;
    std::vector<std::vector<std::uint8_t>> pps;
    std::vector<std::uint8_t> avcc;
    bool has_idr = false;
};

// Parses 3-byte and 4-byte Annex-B start codes into parameter sets and 4-byte BE AVCC slices.
AnnexBExtracted extract_annexb_avcc(std::span<const std::uint8_t> annexb);

}

class ViewerInputTracker {
public:
    void set_unlocking(bool active) noexcept { unlocking_ = active; }
    bool unlocking() const noexcept { return unlocking_; }
    void on_focus_loss() noexcept {
        unlocking_ = false;
        scroll_rem_x_ = 0.0;
        scroll_rem_y_ = 0.0;
    }
    void accumulate_scroll(double dx, double dy, double step, std::int32_t& out_x, std::int32_t& out_y) noexcept;

private:
    bool unlocking_ = false;
    double scroll_rem_x_ = 0.0;
    double scroll_rem_y_ = 0.0;
};

std::optional<std::uint16_t> hid_to_macos_keycode(std::uint16_t hid_usage) noexcept;
std::uint16_t macos_keycode_to_hid(std::uint16_t mac_keycode) noexcept;
std::optional<std::uint16_t> hid_to_win_scancode(std::uint16_t hid_usage, bool& out_extended) noexcept;
std::optional<std::uint16_t> win_scancode_to_hid(std::uint16_t scancode, bool extended) noexcept;
bool is_concealed_clipboard_type(std::string_view uti_or_format) noexcept;

class IScreenCapturer {
public:
    virtual ~IScreenCapturer() = default;
    virtual PermissionDiagnostic check_permissions() const = 0;
    virtual std::vector<DisplayInfo> list_displays() const = 0;
    virtual lh_error_t start(const std::string& display_id, std::uint32_t fps, std::function<void(const VideoFrameRaw&)> on_frame) = 0;
    virtual void stop() noexcept = 0;
};

class IVideoEncoder {
public:
    virtual ~IVideoEncoder() = default;
    virtual av::CodecCapabilities capabilities() const noexcept = 0;
    virtual lh_error_t configure(av::VideoCodec codec, std::uint32_t width, std::uint32_t height, std::uint32_t bitrate_bps, std::uint32_t fps) = 0;
    virtual lh_error_t update_bitrate(std::uint32_t bitrate_bps) = 0;
    virtual lh_error_t encode(const VideoFrameRaw& raw, bool force_keyframe, av::VideoFrame& out_frame) = 0;
};

class IVideoDecoder {
public:
    virtual ~IVideoDecoder() = default;
    virtual av::CodecCapabilities capabilities() const noexcept = 0;
    virtual lh_error_t configure(av::VideoCodec codec) = 0;
    virtual lh_error_t decode(const av::VideoFrame& encoded, VideoFrameRaw& out_raw) = 0;
};

struct ViewerInput {
    std::function<void(input::PointerEvent)> pointer;
    std::function<void(input::KeyEvent)> key;
    std::function<void()> reset;
    std::function<void()> unlock;
};

class ViewerWindow {
public:
    virtual ~ViewerWindow() = default;
    virtual lh_error_t open(const std::string& title, std::uint32_t width, std::uint32_t height) = 0;
    virtual lh_error_t present(const VideoFrameRaw& frame) = 0;
    virtual lh_error_t set_relative_mouse_lock(bool locked) = 0;
    virtual void set_on_input_reset(std::function<void()> cb) = 0;
    virtual bool process_events(const ViewerInput& input) = 0;
    virtual void close() noexcept = 0;
};

class IInputInjector {
public:
    virtual ~IInputInjector() = default;
    virtual PermissionDiagnostic check_permissions() const = 0;
    virtual lh_error_t inject_key(std::uint16_t hid_usage, bool pressed) = 0;
    virtual lh_error_t inject_mouse_button(std::uint8_t button_bit, bool pressed) = 0;
    virtual lh_error_t inject_mouse_motion(std::int32_t dx, std::int32_t dy, bool is_absolute, std::uint16_t abs_x, std::uint16_t abs_y) = 0;
    virtual lh_error_t inject_scroll(std::int32_t wheel_x, std::int32_t wheel_y) = 0;
};

class IClipboardProvider {
public:
    virtual ~IClipboardProvider() = default;
    virtual lh_error_t read_text(std::string& out_utf8, std::uint64_t& out_seq, bool& out_sensitive) = 0;
    virtual lh_error_t write_text(std::string_view utf8, std::uint64_t& out_seq) = 0;
};

#if defined(LH_CONTROLLER_ONLY) && LH_CONTROLLER_ONLY
inline constexpr bool kControllerOnlyBuild = true;
#else
inline constexpr bool kControllerOnlyBuild = false;
#endif

#if defined(LH_X11) || defined(_WIN32) || (defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE))
#define LH_HAS_DESKTOP_VIEWER 1
#else
#define LH_HAS_DESKTOP_VIEWER 0
#endif

#if (!defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY) && (defined(LH_X11) || defined(_WIN32) || (defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)))
#define LH_HAS_DESKTOP_HOST 1
#else
#define LH_HAS_DESKTOP_HOST 0
#endif

#if defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
void macos_init_daemon_app_loop() noexcept;
void macos_pump_daemon_app_loop(int timeout_ms) noexcept;
#endif

#if LH_HAS_DESKTOP_HOST
lh_error_t open_host_permission_settings(std::string_view target);
#endif

lh_error_t check_role_supported(std::uint32_t role) noexcept;

#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
std::unique_ptr<IScreenCapturer> create_platform_screen_capturer();
std::unique_ptr<IInputInjector> create_platform_input_injector();
#endif

std::unique_ptr<IVideoEncoder> create_platform_video_encoder();
std::unique_ptr<IVideoDecoder> create_platform_video_decoder();
std::unique_ptr<ViewerWindow> create_viewer_window();
std::unique_ptr<IClipboardProvider> create_platform_clipboard_provider();

}
