#pragma once

#include <cstdint>
#include <set>
#include <vector>

namespace lighthop::input {

inline constexpr std::uint8_t kModLCtrl  = 1u << 0;
inline constexpr std::uint8_t kModLShift = 1u << 1;
inline constexpr std::uint8_t kModLAlt   = 1u << 2;
inline constexpr std::uint8_t kModLGui   = 1u << 3;
inline constexpr std::uint8_t kModRCtrl  = 1u << 4;
inline constexpr std::uint8_t kModRShift = 1u << 5;
inline constexpr std::uint8_t kModRAlt   = 1u << 6;
inline constexpr std::uint8_t kModRGui   = 1u << 7;

inline constexpr std::uint16_t kHidLCtrl  = 0xE0;
inline constexpr std::uint16_t kHidLShift = 0xE1;
inline constexpr std::uint16_t kHidLAlt   = 0xE2;
inline constexpr std::uint16_t kHidLGui   = 0xE3;
inline constexpr std::uint16_t kHidRCtrl  = 0xE4;
inline constexpr std::uint16_t kHidRShift = 0xE5;
inline constexpr std::uint16_t kHidRAlt   = 0xE6;
inline constexpr std::uint16_t kHidRGui   = 0xE7;

inline constexpr std::uint8_t kMouseLeft   = 1u << 0;
inline constexpr std::uint8_t kMouseRight  = 1u << 1;
inline constexpr std::uint8_t kMouseMiddle = 1u << 2;
inline constexpr std::uint8_t kMouseBack   = 1u << 3;
inline constexpr std::uint8_t kMouseFwd    = 1u << 4;

inline constexpr std::uint64_t kDefaultInputHeartbeatTimeoutUs = 1500000u;

struct KeyEvent {
    std::uint16_t hid_usage = 0;
    bool pressed = false;
    std::uint8_t modifier_mask = 0;
    std::uint32_t desktop_generation = 0;
};

struct MouseButtonEvent {
    std::uint8_t button_bit = 0;
    bool pressed = false;
    std::uint32_t desktop_generation = 0;
};

struct PointerEvent {
    std::uint32_t action = 0;
    std::int32_t x = 0;
    std::int32_t y = 0;
    bool valid() const noexcept;
};

std::vector<std::uint8_t> encode_pointer(const PointerEvent& event);
bool decode_pointer(const std::uint8_t* data, std::size_t len, PointerEvent& out) noexcept;

class IInputSink {
public:
    virtual ~IInputSink() = default;
    virtual void on_key(std::uint16_t hid_usage, bool pressed) = 0;
    virtual void on_mouse_button(std::uint8_t button_bit, bool pressed) = 0;
};

class AntiStuckKeyLedger {
public:
    explicit AntiStuckKeyLedger(std::uint64_t heartbeat_timeout_us = kDefaultInputHeartbeatTimeoutUs);

    std::uint32_t desktop_generation() const noexcept { return desktop_generation_; }
    bool empty() const noexcept { return held_keys_.empty() && held_mouse_buttons_ == 0u; }
    std::size_t held_key_count() const noexcept { return held_keys_.size(); }
    std::uint8_t held_mouse_mask() const noexcept { return held_mouse_buttons_; }

    bool apply_key(const KeyEvent& ev, std::uint64_t now_us, IInputSink& sink);
    bool apply_mouse_button(const MouseButtonEvent& ev, std::uint64_t now_us, IInputSink& sink);
    void heartbeat(std::uint64_t now_us) noexcept;
    void confirm_held(const std::vector<std::uint8_t>& state, std::uint64_t now_us, IInputSink& sink);
    void check_timeout(std::uint64_t now_us, IInputSink& sink);
    void on_input_reset(IInputSink& sink);
    void on_disconnect(IInputSink& sink);
    void on_desktop_switch(IInputSink& sink);

private:
    void reconcile_modifiers(std::uint8_t desired_mask, IInputSink& sink);
    void release_all(IInputSink& sink);

    std::uint64_t heartbeat_timeout_us_;
    std::uint64_t last_heartbeat_us_ = 0;
    std::uint32_t desktop_generation_ = 1;
    std::set<std::uint16_t> held_keys_;
    std::uint8_t explicit_modifiers_ = 0;
    std::uint8_t held_mouse_buttons_ = 0;
};

std::vector<std::uint8_t> encode_input_hold(std::uint8_t buttons, const std::set<std::uint16_t>& keys);
std::vector<std::uint8_t> encode_key_event(const KeyEvent& ev);
bool decode_key_event(const std::uint8_t* data, std::size_t len, KeyEvent& out);
std::vector<std::uint8_t> encode_mouse_button_event(const MouseButtonEvent& ev);
bool decode_mouse_button_event(const std::uint8_t* data, std::size_t len, MouseButtonEvent& out);

}
