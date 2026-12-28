#pragma once

#include <X11/XKBlib.h>
#include <X11/Xlib.h>
#include <X11/keysym.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>

namespace lighthop::platform::x11 {

using Connection = std::unique_ptr<Display, decltype(&XCloseDisplay)>;

inline std::atomic<unsigned long>& error_count_state() noexcept {
    static std::atomic<unsigned long> count{0u};
    return count;
}

inline std::atomic<int>& last_error_code_state() noexcept {
    static std::atomic<int> code{0};
    return code;
}

inline int handle_x11_error(Display*, XErrorEvent* ev) noexcept {
    if (ev != nullptr) {
        last_error_code_state().store(ev->error_code, std::memory_order_release);
    }
    error_count_state().fetch_add(1u, std::memory_order_acq_rel);
    return 0;
}

inline unsigned long error_count() noexcept {
    return error_count_state().load(std::memory_order_acquire);
}

inline int last_error_code() noexcept {
    return last_error_code_state().load(std::memory_order_acquire);
}

inline void init_xlib_once() noexcept {
    static std::once_flag once;
    std::call_once(once, []() {
        (void)XInitThreads();
        (void)XSetErrorHandler(&handle_x11_error);
    });
}

inline Connection connect() {
    init_xlib_once();
    return Connection(XOpenDisplay(nullptr), XCloseDisplay);
}

inline bool is_xwayland(Display* d) noexcept {
    if (d == nullptr) return false;
    int op = 0, ev = 0, err = 0;
    return XQueryExtension(d, "XWAYLAND", &op, &ev, &err) != 0;
}

inline KeySym keysym(std::uint16_t hid) noexcept {
    if (hid >= 4u && hid <= 29u) {
        return static_cast<KeySym>(XK_a) + static_cast<KeySym>(hid - 4u);
    }
    if (hid >= 30u && hid <= 38u) {
        return static_cast<KeySym>(XK_1) + static_cast<KeySym>(hid - 30u);
    }
    if (hid >= 58u && hid <= 69u) {
        return static_cast<KeySym>(XK_F1) + static_cast<KeySym>(hid - 58u);
    }
    constexpr KeySym editing[] = {
        XK_0, XK_Return, XK_Escape, XK_BackSpace, XK_Tab, XK_space, XK_minus, XK_equal,
        XK_bracketleft, XK_bracketright, XK_backslash, XK_numbersign, XK_semicolon,
        XK_apostrophe, XK_grave, XK_comma, XK_period, XK_slash, XK_Caps_Lock,
    };
    constexpr KeySym navigation[] = {
        XK_Print, XK_Scroll_Lock, XK_Pause, XK_Insert, XK_Home, XK_Page_Up, XK_Delete,
        XK_End, XK_Page_Down, XK_Right, XK_Left, XK_Down, XK_Up,
    };
    constexpr KeySym keypad[] = {
        XK_Num_Lock, XK_KP_Divide, XK_KP_Multiply, XK_KP_Subtract, XK_KP_Add, XK_KP_Enter,
        XK_KP_1, XK_KP_2, XK_KP_3, XK_KP_4, XK_KP_5, XK_KP_6, XK_KP_7, XK_KP_8, XK_KP_9,
        XK_KP_0, XK_KP_Decimal, XK_less,
    };
    constexpr KeySym modifiers[] = {
        XK_Control_L, XK_Shift_L, XK_Alt_L, XK_Super_L,
        XK_Control_R, XK_Shift_R, XK_Alt_R, XK_Super_R,
    };
    if (hid >= 39u && hid <= 57u) return editing[hid - 39u];
    if (hid >= 70u && hid <= 82u) return navigation[hid - 70u];
    if (hid >= 83u && hid <= 100u) return keypad[hid - 83u];
    if (hid >= 224u && hid <= 231u) return modifiers[hid - 224u];
    return NoSymbol;
}

inline bool is_evdev_keymap(Display* d) noexcept {
    if (d == nullptr) return false;
    XkbDescPtr desc = XkbGetKeyboard(d, XkbKeycodesNameMask, XkbUseCoreKbd);
    if (desc == nullptr) return false;
    bool evdev = false;
    if (desc->names != nullptr && desc->names->keycodes != None) {
        char* name = XGetAtomName(d, desc->names->keycodes);
        if (name != nullptr) {
            evdev = (std::strncmp(name, "evdev", 5u) == 0);
            XFree(name);
        }
    }
    XkbFreeKeyboard(desc, 0u, True);
    return evdev;
}

// Maps Linux evdev KEY_* codes (X11 keycode - 8) to USB HID keyboard usages.
inline std::uint16_t evdev_to_hid(unsigned int evdev_code) noexcept {
    switch (evdev_code) {
        case 1: return 0x29;   // KEY_ESC
        case 2: return 0x1E;   // KEY_1
        case 3: return 0x1F;
        case 4: return 0x20;
        case 5: return 0x21;
        case 6: return 0x22;
        case 7: return 0x23;
        case 8: return 0x24;
        case 9: return 0x25;
        case 10: return 0x26;  // KEY_9
        case 11: return 0x27;  // KEY_0
        case 12: return 0x2D;  // KEY_MINUS
        case 13: return 0x2E;  // KEY_EQUAL
        case 14: return 0x2A;  // KEY_BACKSPACE
        case 15: return 0x2B;  // KEY_TAB
        case 16: return 0x14;  // KEY_Q
        case 17: return 0x1A;  // KEY_W
        case 18: return 0x08;  // KEY_E
        case 19: return 0x15;  // KEY_R
        case 20: return 0x17;  // KEY_T
        case 21: return 0x1C;  // KEY_Y
        case 22: return 0x18;  // KEY_U
        case 23: return 0x0C;  // KEY_I
        case 24: return 0x12;  // KEY_O
        case 25: return 0x13;  // KEY_P
        case 26: return 0x2F;  // KEY_LEFTBRACE
        case 27: return 0x30;  // KEY_RIGHTBRACE
        case 28: return 0x28;  // KEY_ENTER
        case 29: return 0xE0;  // KEY_LEFTCTRL
        case 30: return 0x04;  // KEY_A
        case 31: return 0x16;  // KEY_S
        case 32: return 0x07;  // KEY_D
        case 33: return 0x09;  // KEY_F
        case 34: return 0x0A;  // KEY_G
        case 35: return 0x0B;  // KEY_H
        case 36: return 0x0D;  // KEY_J
        case 37: return 0x0E;  // KEY_K
        case 38: return 0x0F;  // KEY_L
        case 39: return 0x33;  // KEY_SEMICOLON
        case 40: return 0x34;  // KEY_APOSTROPHE
        case 41: return 0x35;  // KEY_GRAVE
        case 42: return 0xE1;  // KEY_LEFTSHIFT
        case 43: return 0x31;  // KEY_BACKSLASH
        case 44: return 0x1D;  // KEY_Z
        case 45: return 0x1B;  // KEY_X
        case 46: return 0x06;  // KEY_C
        case 47: return 0x19;  // KEY_V
        case 48: return 0x05;  // KEY_B
        case 49: return 0x11;  // KEY_N
        case 50: return 0x10;  // KEY_M
        case 51: return 0x36;  // KEY_COMMA
        case 52: return 0x37;  // KEY_DOT
        case 53: return 0x38;  // KEY_SLASH
        case 54: return 0xE5;  // KEY_RIGHTSHIFT
        case 55: return 0x55;  // KEY_KPASTERISK
        case 56: return 0xE2;  // KEY_LEFTALT
        case 57: return 0x2C;  // KEY_SPACE
        case 58: return 0x39;  // KEY_CAPSLOCK
        case 59: return 0x3A;  // KEY_F1
        case 60: return 0x3B;
        case 61: return 0x3C;
        case 62: return 0x3D;
        case 63: return 0x3E;
        case 64: return 0x3F;
        case 65: return 0x40;
        case 66: return 0x41;
        case 67: return 0x42;
        case 68: return 0x43;  // KEY_F10
        case 69: return 0x53;  // KEY_NUMLOCK
        case 70: return 0x47;  // KEY_SCROLLLOCK
        case 71: return 0x5F;  // KEY_KP7
        case 72: return 0x60;  // KEY_KP8
        case 73: return 0x61;  // KEY_KP9
        case 74: return 0x56;  // KEY_KPMINUS
        case 75: return 0x5C;  // KEY_KP4
        case 76: return 0x5D;  // KEY_KP5
        case 77: return 0x5E;  // KEY_KP6
        case 78: return 0x57;  // KEY_KPPLUS
        case 79: return 0x59;  // KEY_KP1
        case 80: return 0x5A;  // KEY_KP2
        case 81: return 0x5B;  // KEY_KP3
        case 82: return 0x62;  // KEY_KP0
        case 83: return 0x63;  // KEY_KPDOT
        case 86: return 0x64;  // KEY_102ND
        case 87: return 0x44;  // KEY_F11
        case 88: return 0x45;  // KEY_F12
        case 96: return 0x58;  // KEY_KPENTER
        case 97: return 0xE4;  // KEY_RIGHTCTRL
        case 98: return 0x54;  // KEY_KPSLASH
        case 99: return 0x46;  // KEY_SYSRQ
        case 100: return 0xE6; // KEY_RIGHTALT
        case 102: return 0x4A; // KEY_HOME
        case 103: return 0x52; // KEY_UP
        case 104: return 0x4B; // KEY_PAGEUP
        case 105: return 0x50; // KEY_LEFT
        case 106: return 0x4F; // KEY_RIGHT
        case 107: return 0x4D; // KEY_END
        case 108: return 0x51; // KEY_DOWN
        case 109: return 0x4E; // KEY_PAGEDOWN
        case 110: return 0x49; // KEY_INSERT
        case 111: return 0x4C; // KEY_DELETE
        case 119: return 0x48; // KEY_PAUSE
        case 125: return 0xE3; // KEY_LEFTMETA
        case 126: return 0xE7; // KEY_RIGHTMETA
        default: return 0u;
    }
}

}

