#include "lighthop/mobile_touch.hpp"

#include <algorithm>
#include <cmath>

namespace lighthop::mobile {

namespace {

double compute_acceleration_factor(double speed) noexcept {
    if (speed < 4.0) return 1.0;
    if (speed < 16.0) return 1.35;
    return 1.85;
}

}

std::uint16_t MobileTouchEngine::mod_bit_to_hid(std::uint8_t mod_bit) noexcept {
    switch (mod_bit) {
        case input::kModLCtrl:  return input::kHidLCtrl;
        case input::kModLShift: return input::kHidLShift;
        case input::kModLAlt:   return input::kHidLAlt;
        case input::kModLGui:   return input::kHidLGui;
        default:                return 0u;
    }
}

bool MobileTouchEngine::is_supported_sticky_mod(std::uint8_t mod_bit) noexcept {
    return mod_bit == input::kModLCtrl
        || mod_bit == input::kModLShift
        || mod_bit == input::kModLAlt
        || mod_bit == input::kModLGui;
}

void MobileTouchEngine::set_viewport(double view_w, double view_h, double video_w, double video_h) noexcept {
    view_w_ = std::max(0.0, view_w);
    view_h_ = std::max(0.0, view_h);
    video_w_ = std::max(0.0, video_w);
    video_h_ = std::max(0.0, video_h);
}

void MobileTouchEngine::set_sensitivity(double sensitivity) noexcept {
    sensitivity_ = std::clamp(sensitivity, 0.25, 4.0);
}

void MobileTouchEngine::set_mode(TouchMode mode, input::IInputSink& sink) {
    if (mode_ == mode) return;
    reset_all(sink);
    mode_ = mode;
}

void MobileTouchEngine::apply_pinch_pan(double scale_factor, double pan_dx, double pan_dy) noexcept {
    if (scale_factor <= 0.0) return;
    transform_.scale = std::clamp(transform_.scale * scale_factor, 1.0, 5.0);
    if (transform_.scale <= 1.0) {
        transform_.pan_x = 0.0;
        transform_.pan_y = 0.0;
        return;
    }
    const double max_pan_x = view_w_ * (transform_.scale - 1.0) * 0.5;
    const double max_pan_y = view_h_ * (transform_.scale - 1.0) * 0.5;
    transform_.pan_x = std::clamp(transform_.pan_x + pan_dx, -max_pan_x, max_pan_x);
    transform_.pan_y = std::clamp(transform_.pan_y + pan_dy, -max_pan_y, max_pan_y);
}

void MobileTouchEngine::reset_zoom() noexcept {
    transform_ = ViewportTransform{};
}

platform::MappedPoint MobileTouchEngine::unproject_and_map(double px, double py) const noexcept {
    if (view_w_ <= 0.0 || view_h_ <= 0.0 || video_w_ <= 0.0 || video_h_ <= 0.0) {
        return {};
    }
    const double cx = view_w_ * 0.5;
    const double cy = view_h_ * 0.5;
    const double ux = (px - cx - transform_.pan_x) / transform_.scale + cx;
    const double uy = (py - cy - transform_.pan_y) / transform_.scale + cy;
    return platform::map_view_point_to_remote(ux, uy, view_w_, view_h_, video_w_, video_h_);
}

RemotePointerAction MobileTouchEngine::on_one_finger_move(double dx, double dy, std::uint64_t, input::IInputSink&) {
    RemotePointerAction out{};
    if (mode_ != TouchMode::Trackpad) return out;
    const double dist = std::hypot(dx, dy);
    const double gain = sensitivity_ * compute_acceleration_factor(dist);
    out.has_motion = true;
    out.is_absolute = false;
    out.dx = static_cast<std::int32_t>(std::lround(dx * gain));
    out.dy = static_cast<std::int32_t>(std::lround(dy * gain));
    return out;
}

RemotePointerAction MobileTouchEngine::on_one_finger_tap(double px, double py, std::uint64_t now_us, input::IInputSink& sink) {
    RemotePointerAction out{};
    const std::uint32_t gen = ledger_.desktop_generation();
    if (mode_ == TouchMode::DirectTouch) {
        const auto mapped = unproject_and_map(px, py);
        if (!mapped.inside_video) return out;
        out.has_motion = true;
        out.is_absolute = true;
        out.abs_x = mapped.abs_x;
        out.abs_y = mapped.abs_y;
    }
    (void)ledger_.apply_mouse_button({input::kMouseLeft, true, gen}, now_us, sink);
    (void)ledger_.apply_mouse_button({input::kMouseLeft, false, gen}, now_us, sink);
    return out;
}

RemotePointerAction MobileTouchEngine::on_two_finger_tap(std::uint64_t now_us, input::IInputSink& sink) {
    RemotePointerAction out{};
    const std::uint32_t gen = ledger_.desktop_generation();
    (void)ledger_.apply_mouse_button({input::kMouseRight, true, gen}, now_us, sink);
    (void)ledger_.apply_mouse_button({input::kMouseRight, false, gen}, now_us, sink);
    return out;
}

RemotePointerAction MobileTouchEngine::on_two_finger_pan(double dx, double dy) noexcept {
    RemotePointerAction out{};
    out.wheel_x = static_cast<std::int32_t>(std::lround(dx));
    out.wheel_y = static_cast<std::int32_t>(std::lround(dy));
    return out;
}

void MobileTouchEngine::on_long_press_drag_start(std::uint64_t now_us, input::IInputSink& sink) {
    if (dragging_) return;
    dragging_ = true;
    (void)ledger_.apply_mouse_button({input::kMouseLeft, true, ledger_.desktop_generation()}, now_us, sink);
}

void MobileTouchEngine::on_touch_end(std::uint64_t now_us, input::IInputSink& sink) {
    if (!dragging_) return;
    dragging_ = false;
    (void)ledger_.apply_mouse_button({input::kMouseLeft, false, ledger_.desktop_generation()}, now_us, sink);
}

bool MobileTouchEngine::toggle_sticky_modifier(std::uint8_t mod_bit, std::uint64_t now_us, input::IInputSink& sink) {
    if (!is_supported_sticky_mod(mod_bit)) return false;
    const std::uint16_t hid = mod_bit_to_hid(mod_bit);
    const std::uint32_t gen = ledger_.desktop_generation();
    const bool currently_on = (sticky_modifiers_ & mod_bit) != 0u;
    if (currently_on) {
        sticky_modifiers_ = static_cast<std::uint8_t>(sticky_modifiers_ & ~mod_bit);
        (void)ledger_.apply_key({hid, false, sticky_modifiers_, gen}, now_us, sink);
        return false;
    }
    sticky_modifiers_ = static_cast<std::uint8_t>(sticky_modifiers_ | mod_bit);
    (void)ledger_.apply_key({hid, true, sticky_modifiers_, gen}, now_us, sink);
    return true;
}

void MobileTouchEngine::tap_key(std::uint16_t hid_usage, std::uint64_t now_us, input::IInputSink& sink) {
    if (hid_usage == 0u) return;
    const std::uint32_t gen = ledger_.desktop_generation();
    const std::uint8_t active_mods = sticky_modifiers_;
    (void)ledger_.apply_key({hid_usage, true, active_mods, gen}, now_us, sink);
    (void)ledger_.apply_key({hid_usage, false, active_mods, gen}, now_us, sink);
    release_sticky_modifiers(now_us, sink);
}

void MobileTouchEngine::send_ctrl_alt_del(std::uint64_t now_us, input::IInputSink& sink) {
    release_sticky_modifiers(now_us, sink);
    const std::uint32_t gen = ledger_.desktop_generation();
    const std::uint8_t combo = static_cast<std::uint8_t>(input::kModLCtrl | input::kModLAlt);
    (void)ledger_.apply_key({input::kHidLCtrl, true, input::kModLCtrl, gen}, now_us, sink);
    (void)ledger_.apply_key({input::kHidLAlt, true, combo, gen}, now_us, sink);
    (void)ledger_.apply_key({kHidDelete, true, combo, gen}, now_us, sink);
    (void)ledger_.apply_key({kHidDelete, false, combo, gen}, now_us, sink);
    (void)ledger_.apply_key({input::kHidLAlt, false, input::kModLCtrl, gen}, now_us, sink);
    (void)ledger_.apply_key({input::kHidLCtrl, false, 0u, gen}, now_us, sink);
}

void MobileTouchEngine::release_sticky_modifiers(std::uint64_t now_us, input::IInputSink& sink) {
    if (sticky_modifiers_ == 0u) return;
    sticky_modifiers_ = 0u;
    const std::uint32_t gen = ledger_.desktop_generation();
    for (std::uint16_t hid : {input::kHidLCtrl, input::kHidLShift, input::kHidLAlt, input::kHidLGui}) {
        (void)ledger_.apply_key({hid, false, 0u, gen}, now_us, sink);
    }
}

void MobileTouchEngine::reset_all(input::IInputSink& sink) {
    sticky_modifiers_ = 0u;
    dragging_ = false;
    ledger_.on_input_reset(sink);
}

void MobileTouchEngine::on_app_backgrounded(input::IInputSink& sink) {
    reset_all(sink);
}

void MobileTouchEngine::on_disconnect(input::IInputSink& sink) {
    reset_all(sink);
}

}
