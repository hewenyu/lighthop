#pragma once

#include "lighthop/input_ledger.hpp"
#include "lighthop/platform.hpp"

#include <cstdint>

namespace lighthop::mobile {

enum class TouchMode : std::uint8_t {
    Trackpad = 0,
    DirectTouch = 1,
};

struct ViewportTransform {
    double scale = 1.0;
    double pan_x = 0.0;
    double pan_y = 0.0;
};

struct RemotePointerAction {
    bool has_motion = false;
    bool is_absolute = false;
    std::int32_t dx = 0;
    std::int32_t dy = 0;
    std::uint16_t abs_x = 0;
    std::uint16_t abs_y = 0;
    std::int32_t wheel_x = 0;
    std::int32_t wheel_y = 0;
};

inline constexpr std::uint16_t kHidEsc    = 0x29;
inline constexpr std::uint16_t kHidTab    = 0x2B;
inline constexpr std::uint16_t kHidDelete = 0x4C;
inline constexpr std::uint16_t kHidRight  = 0x4F;
inline constexpr std::uint16_t kHidLeft   = 0x50;
inline constexpr std::uint16_t kHidDown   = 0x51;
inline constexpr std::uint16_t kHidUp     = 0x52;
inline constexpr std::uint16_t kHidF1     = 0x3A;
inline constexpr std::uint16_t kHidF12    = 0x45;

class MobileTouchEngine {
public:
    MobileTouchEngine() = default;

    TouchMode mode() const noexcept { return mode_; }
    ViewportTransform transform() const noexcept { return transform_; }
    std::uint8_t sticky_modifiers() const noexcept { return sticky_modifiers_; }
    bool dragging() const noexcept { return dragging_; }
    const input::AntiStuckKeyLedger& ledger() const noexcept { return ledger_; }

    void set_viewport(double view_w, double view_h, double video_w, double video_h) noexcept;
    void set_sensitivity(double sensitivity) noexcept;
    void set_mode(TouchMode mode, input::IInputSink& sink);

    void apply_pinch_pan(double scale_factor, double pan_dx, double pan_dy) noexcept;
    void reset_zoom() noexcept;

    RemotePointerAction on_one_finger_move(double dx, double dy, std::uint64_t now_us, input::IInputSink& sink);
    RemotePointerAction on_one_finger_tap(double px, double py, std::uint64_t now_us, input::IInputSink& sink);
    RemotePointerAction on_two_finger_tap(std::uint64_t now_us, input::IInputSink& sink);
    RemotePointerAction on_two_finger_pan(double dx, double dy) noexcept;
    void on_long_press_drag_start(std::uint64_t now_us, input::IInputSink& sink);
    void on_touch_end(std::uint64_t now_us, input::IInputSink& sink);

    bool toggle_sticky_modifier(std::uint8_t mod_bit, std::uint64_t now_us, input::IInputSink& sink);
    void tap_key(std::uint16_t hid_usage, std::uint64_t now_us, input::IInputSink& sink);
    void send_ctrl_alt_del(std::uint64_t now_us, input::IInputSink& sink);

    void on_app_backgrounded(input::IInputSink& sink);
    void on_disconnect(input::IInputSink& sink);

private:
    static std::uint16_t mod_bit_to_hid(std::uint8_t mod_bit) noexcept;
    static bool is_supported_sticky_mod(std::uint8_t mod_bit) noexcept;
    platform::MappedPoint unproject_and_map(double px, double py) const noexcept;
    void release_sticky_modifiers(std::uint64_t now_us, input::IInputSink& sink);
    void reset_all(input::IInputSink& sink);

    TouchMode mode_ = TouchMode::Trackpad;
    double view_w_ = 0.0;
    double view_h_ = 0.0;
    double video_w_ = 0.0;
    double video_h_ = 0.0;
    double sensitivity_ = 1.0;
    ViewportTransform transform_{};
    std::uint8_t sticky_modifiers_ = 0;
    bool dragging_ = false;
    input::AntiStuckKeyLedger ledger_{};
};

}
