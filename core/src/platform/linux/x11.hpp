#pragma once

#include <X11/XKBlib.h>
#include <X11/Xlib.h>
#include <X11/keysym.h>

#include <cstdint>
#include <memory>

namespace lighthop::platform::x11 {

using Connection = std::unique_ptr<Display, decltype(&XCloseDisplay)>;

inline Connection connect() {
    return Connection(XOpenDisplay(nullptr), XCloseDisplay);
}

inline KeySym keysym(std::uint16_t hid) noexcept {
    if (hid >= 4 && hid <= 29) return XK_a + hid - 4;
    if (hid >= 30 && hid <= 38) return XK_1 + hid - 30;
    if (hid >= 58 && hid <= 69) return XK_F1 + hid - 58;
    constexpr KeySym editing[] = {
        XK_0, XK_Return, XK_Escape, XK_BackSpace, XK_Tab, XK_space, XK_minus, XK_equal,
        XK_bracketleft, XK_bracketright, XK_backslash, XK_numbersign, XK_semicolon,
        XK_apostrophe, XK_grave, XK_comma, XK_period, XK_slash, XK_Caps_Lock,
    };
    constexpr KeySym navigation[] = {
        XK_Print, XK_Scroll_Lock, XK_Pause, XK_Insert, XK_Home, XK_Page_Up, XK_Delete,
        XK_End, XK_Page_Down, XK_Right, XK_Left, XK_Down, XK_Up,
    };
    constexpr KeySym modifiers[] = {
        XK_Control_L, XK_Shift_L, XK_Alt_L, XK_Super_L,
        XK_Control_R, XK_Shift_R, XK_Alt_R, XK_Super_R,
    };
    if (hid >= 39 && hid <= 57) return editing[hid - 39];
    if (hid >= 70 && hid <= 82) return navigation[hid - 70];
    if (hid >= 224 && hid <= 231) return modifiers[hid - 224];
    return NoSymbol;
}

}
