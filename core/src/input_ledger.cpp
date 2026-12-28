#include "lighthop/input_ledger.hpp"
#include "lighthop_core.h"

#include <array>

namespace lighthop::input {

namespace {

struct ModPair {
    std::uint8_t bit;
    std::uint16_t hid;
};

constexpr std::array<ModPair, 8> kModPairs = {{
    {kModLCtrl, kHidLCtrl},
    {kModLShift, kHidLShift},
    {kModLAlt, kHidLAlt},
    {kModLGui, kHidLGui},
    {kModRCtrl, kHidRCtrl},
    {kModRShift, kHidRShift},
    {kModRAlt, kHidRAlt},
    {kModRGui, kHidRGui},
}};

void write_u16_be(std::uint8_t* dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_u32_be(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

std::uint16_t read_u16_be(const std::uint8_t* src) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(src[0]) << 8) | src[1]);
}

std::uint32_t read_u32_be(const std::uint8_t* src) noexcept {
    return (static_cast<std::uint32_t>(src[0]) << 24)
        | (static_cast<std::uint32_t>(src[1]) << 16)
        | (static_cast<std::uint32_t>(src[2]) << 8)
        | static_cast<std::uint32_t>(src[3]);
}

std::uint8_t modifier_bit_for(std::uint16_t hid) noexcept {
    for (const auto& pair : kModPairs) {
        if (pair.hid == hid) return pair.bit;
    }
    return 0u;
}

}

bool PointerEvent::valid() const noexcept {
    switch (action) {
        case LH_POINTER_ABSOLUTE:
        case LH_POINTER_TAP:
            return x >= 0 && y >= 0 && x <= 65535 && y <= 65535;
        case LH_POINTER_RELATIVE:
        case LH_POINTER_SCROLL:
            return x >= -32768 && y >= -32768 && x <= 32767 && y <= 32767;
        case LH_POINTER_BUTTON_DOWN:
        case LH_POINTER_BUTTON_UP:
        case LH_POINTER_CLICK:
            return y == 0 && (x == kMouseLeft || x == kMouseRight || x == kMouseMiddle
                || x == kMouseBack || x == kMouseFwd);
        default:
            return false;
    }
}

std::vector<std::uint8_t> encode_pointer(const PointerEvent& event) {
    if (!event.valid()) return {};
    std::vector<std::uint8_t> out(5);
    out[0] = static_cast<std::uint8_t>(event.action);
    write_u16_be(out.data() + 1, static_cast<std::uint16_t>(event.x));
    write_u16_be(out.data() + 3, static_cast<std::uint16_t>(event.y));
    return out;
}

bool decode_pointer(const std::uint8_t* data, std::size_t len, PointerEvent& out) noexcept {
    if (!data || len != 5) return false;
    out = {data[0], read_u16_be(data + 1), read_u16_be(data + 3)};
    if (out.action == LH_POINTER_RELATIVE || out.action == LH_POINTER_SCROLL) {
        out.x = static_cast<std::int16_t>(out.x);
        out.y = static_cast<std::int16_t>(out.y);
    }
    return out.valid();
}

AntiStuckKeyLedger::AntiStuckKeyLedger(std::uint64_t heartbeat_timeout_us)
    : heartbeat_timeout_us_(heartbeat_timeout_us) {}

void AntiStuckKeyLedger::reconcile_modifiers(std::uint8_t desired_mask, IInputSink& sink) {
    for (const auto& pair : kModPairs) {
        const bool want_down = (desired_mask & pair.bit) != 0u;
        const bool is_down = held_keys_.count(pair.hid) > 0u;
        if (want_down && !is_down) {
            held_keys_.insert(pair.hid);
            sink.on_key(pair.hid, true);
        } else if (!want_down && is_down) {
            held_keys_.erase(pair.hid);
            explicit_modifiers_ &= static_cast<std::uint8_t>(~pair.bit);
            sink.on_key(pair.hid, false);
        }
    }
}

bool AntiStuckKeyLedger::apply_key(const KeyEvent& ev, std::uint64_t now_us, IInputSink& sink) {
    if (ev.desktop_generation != 0u && ev.desktop_generation != desktop_generation_) {
        return false;
    }
    last_heartbeat_us_ = now_us;
    const std::uint8_t self_mod = modifier_bit_for(ev.hid_usage);
    if (self_mod != 0u) {
        const auto other_desired = static_cast<std::uint8_t>(
            (ev.modifier_mask | explicit_modifiers_) & ~self_mod);
        if (ev.pressed) {
            reconcile_modifiers(static_cast<std::uint8_t>(
                other_desired | (held_keys_.count(ev.hid_usage) > 0u ? self_mod : 0u)), sink);
            explicit_modifiers_ |= self_mod;
            held_keys_.insert(ev.hid_usage);
            sink.on_key(ev.hid_usage, true);
        } else {
            explicit_modifiers_ &= static_cast<std::uint8_t>(~self_mod);
            held_keys_.erase(ev.hid_usage);
            sink.on_key(ev.hid_usage, false);
            reconcile_modifiers(other_desired, sink);
        }
        return true;
    }
    if (ev.pressed) {
        reconcile_modifiers(ev.modifier_mask, sink);
        held_keys_.insert(ev.hid_usage);
        sink.on_key(ev.hid_usage, true);
    } else {
        held_keys_.erase(ev.hid_usage);
        sink.on_key(ev.hid_usage, false);
        // Preserve explicitly held modifiers when a KeyUp (e.g. kInnerKeyTap) sends modifier_mask == 0.
        reconcile_modifiers(static_cast<std::uint8_t>(ev.modifier_mask | explicit_modifiers_), sink);
    }
    return true;
}

bool AntiStuckKeyLedger::apply_mouse_button(const MouseButtonEvent& ev, std::uint64_t now_us, IInputSink& sink) {
    if (ev.desktop_generation != 0u && ev.desktop_generation != desktop_generation_) {
        return false;
    }
    if (ev.button_bit == 0u) return false;
    last_heartbeat_us_ = now_us;
    if (ev.pressed) {
        held_mouse_buttons_ |= ev.button_bit;
        sink.on_mouse_button(ev.button_bit, true);
    } else {
        held_mouse_buttons_ &= static_cast<std::uint8_t>(~ev.button_bit);
        sink.on_mouse_button(ev.button_bit, false);
    }
    return true;
}

void AntiStuckKeyLedger::heartbeat(std::uint64_t now_us) noexcept {
    last_heartbeat_us_ = now_us;
}

std::vector<std::uint8_t> encode_input_hold(std::uint8_t buttons, const std::set<std::uint16_t>& keys) {
    std::vector<std::uint8_t> state(1 + keys.size() * 2);
    state[0] = buttons;
    std::size_t offset = 1;
    for (const auto key : keys) {
        write_u16_be(state.data() + offset, key);
        offset += 2;
    }
    return state;
}

void AntiStuckKeyLedger::confirm_held(const std::vector<std::uint8_t>& state, std::uint64_t now_us, IInputSink& sink) {
    if (state.empty()) {
        release_all(sink);
        return;
    }
    if (((state.size() - 1u) % 2u) != 0u) return;
    const std::uint8_t remote_buttons = state[0];
    std::set<std::uint16_t> remote_keys;
    for (std::size_t off = 1u; off < state.size(); off += 2u) {
        remote_keys.insert(read_u16_be(state.data() + off));
    }
    std::vector<std::uint16_t> to_release_keys;
    for (std::uint16_t hid : held_keys_) {
        if (remote_keys.find(hid) == remote_keys.end()) {
            to_release_keys.push_back(hid);
        }
    }
    for (std::uint16_t hid : to_release_keys) {
        held_keys_.erase(hid);
        explicit_modifiers_ &= static_cast<std::uint8_t>(~modifier_bit_for(hid));
        sink.on_key(hid, false);
    }
    const std::uint8_t missing_buttons = static_cast<std::uint8_t>(held_mouse_buttons_ & ~remote_buttons);
    held_mouse_buttons_ = static_cast<std::uint8_t>(held_mouse_buttons_ & remote_buttons);
    for (std::uint8_t bit = 0; bit < 8u; ++bit) {
        const std::uint8_t mask = static_cast<std::uint8_t>(1u << bit);
        if ((missing_buttons & mask) != 0u) {
            sink.on_mouse_button(mask, false);
        }
    }
    if (!empty()) {
        heartbeat(now_us);
    }
}

void AntiStuckKeyLedger::check_timeout(std::uint64_t now_us, IInputSink& sink) {
    if (last_heartbeat_us_ == 0u || empty()) return;
    if (now_us >= last_heartbeat_us_ + heartbeat_timeout_us_) {
        release_all(sink);
    }
}

void AntiStuckKeyLedger::on_input_reset(IInputSink& sink) {
    release_all(sink);
}

void AntiStuckKeyLedger::on_disconnect(IInputSink& sink) {
    release_all(sink);
}

void AntiStuckKeyLedger::on_desktop_switch(IInputSink& sink) {
    release_all(sink);
    ++desktop_generation_;
}

void AntiStuckKeyLedger::release_all(IInputSink& sink) {
    const std::vector<std::uint16_t> keys(held_keys_.begin(), held_keys_.end());
    held_keys_.clear();
    explicit_modifiers_ = 0u;
    for (std::uint16_t hid : keys) {
        sink.on_key(hid, false);
    }
    const std::uint8_t btns = held_mouse_buttons_;
    held_mouse_buttons_ = 0u;
    for (std::uint8_t bit = 0; bit < 8u; ++bit) {
        const std::uint8_t mask = static_cast<std::uint8_t>(1u << bit);
        if ((btns & mask) != 0u) {
            sink.on_mouse_button(mask, false);
        }
    }
}

std::vector<std::uint8_t> encode_key_event(const KeyEvent& ev) {
    std::vector<std::uint8_t> out(9u);
    out[0] = 0x01u;
    write_u16_be(out.data() + 1, ev.hid_usage);
    out[3] = ev.pressed ? 1u : 0u;
    out[4] = ev.modifier_mask;
    write_u32_be(out.data() + 5, ev.desktop_generation);
    return out;
}

bool decode_key_event(const std::uint8_t* data, std::size_t len, KeyEvent& out) {
    if (data == nullptr || len != 9u || data[0] != 0x01u) return false;
    out.hid_usage = read_u16_be(data + 1);
    out.pressed = (data[3] != 0u);
    out.modifier_mask = data[4];
    out.desktop_generation = read_u32_be(data + 5);
    return true;
}

std::vector<std::uint8_t> encode_mouse_button_event(const MouseButtonEvent& ev) {
    std::vector<std::uint8_t> out(7u);
    out[0] = 0x02u;
    out[1] = ev.button_bit;
    out[2] = ev.pressed ? 1u : 0u;
    write_u32_be(out.data() + 3, ev.desktop_generation);
    return out;
}

bool decode_mouse_button_event(const std::uint8_t* data, std::size_t len, MouseButtonEvent& out) {
    if (data == nullptr || len != 7u || data[0] != 0x02u) return false;
    out.button_bit = data[1];
    out.pressed = (data[2] != 0u);
    out.desktop_generation = read_u32_be(data + 3);
    return true;
}

}
