#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <climits>
#include <cstring>
#include <cwchar>
#include <string>

namespace lighthop::platform {

namespace {

bool is_secure_desktop_active() noexcept {
    HDESK desk = ::OpenInputDesktop(0u, FALSE, DESKTOP_READOBJECTS);
    if (!desk) {
        return ::GetLastError() == ERROR_ACCESS_DENIED;
    }
    wchar_t name[128]{};
    DWORD needed = 0u;
    bool secure = false;
    if (::GetUserObjectInformationW(desk, UOI_NAME, name, sizeof(name) - sizeof(wchar_t), &needed)) {
        secure = (::_wcsicmp(name, L"Winlogon") == 0);
    }
    (void)::CloseDesktop(desk);
    return secure;
}

bool open_clipboard_retry() noexcept {
    for (int attempt = 0; attempt < 5; ++attempt) {
        if (::OpenClipboard(nullptr)) return true;
        if (::GetLastError() != ERROR_ACCESS_DENIED) return false;
        ::Sleep(5u);
    }
    return false;
}

std::wstring utf8_to_wide(std::string_view s) {
    if (s.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<std::size_t>(n), L'\0');
    (void)::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string wide_to_utf8_bounded(const wchar_t* s, std::size_t max_chars) {
    if (!s || max_chars == 0u || s[0] == L'\0') return {};
    const std::size_t len = ::wcsnlen(s, max_chars);
    if (len == 0u || len > static_cast<std::size_t>(INT_MAX)) return {};
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, s, static_cast<int>(len), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<std::size_t>(n), '\0');
    (void)::WideCharToMultiByte(CP_UTF8, 0, s, static_cast<int>(len), out.data(), n, nullptr, nullptr);
    return out;
}

#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
class WinInputInjector final : public IInputInjector {
public:
    PermissionDiagnostic check_permissions() const override {
        HWINSTA winsta = ::GetProcessWindowStation();
        USEROBJECTFLAGS flags{};
        DWORD needed = 0u;
        const bool interactive = winsta != nullptr
            && ::GetUserObjectInformationW(winsta, UOI_FLAGS, &flags, sizeof(flags), &needed) != FALSE
            && (flags.dwFlags & WSF_VISIBLE) != 0u
            && !is_secure_desktop_active();
        return {true, interactive, false, interactive ? "windows sendinput" : "Interactive Windows desktop session is required for input injection"};
    }

    lh_error_t inject_key(std::uint16_t hid_usage, bool pressed) override {
        bool ext = false;
        const auto sc = hid_to_win_scancode(hid_usage, ext);
        if (!sc.has_value()) return LH_ERR_INVALID_ARG;
        INPUT in{};
        in.type = INPUT_KEYBOARD;
        in.ki.wScan = *sc;
        in.ki.dwFlags = KEYEVENTF_SCANCODE | (ext ? KEYEVENTF_EXTENDEDKEY : 0u) | (pressed ? 0u : KEYEVENTF_KEYUP);
        return (::SendInput(1, &in, sizeof(in)) == 1u) ? LH_OK : LH_ERR_PERMISSION_DENIED;
    }

    lh_error_t inject_mouse_button(std::uint8_t button_bit, bool pressed) override {
        INPUT in{};
        in.type = INPUT_MOUSE;
        if (button_bit == input::kMouseRight) {
            in.mi.dwFlags = pressed ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
        } else if (button_bit == input::kMouseMiddle) {
            in.mi.dwFlags = pressed ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
        } else if (button_bit == input::kMouseBack) {
            in.mi.dwFlags = pressed ? MOUSEEVENTF_XDOWN : MOUSEEVENTF_XUP;
            in.mi.mouseData = XBUTTON1;
        } else if (button_bit == input::kMouseFwd) {
            in.mi.dwFlags = pressed ? MOUSEEVENTF_XDOWN : MOUSEEVENTF_XUP;
            in.mi.mouseData = XBUTTON2;
        } else {
            in.mi.dwFlags = pressed ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
        }
        return (::SendInput(1, &in, sizeof(in)) == 1u) ? LH_OK : LH_ERR_PERMISSION_DENIED;
    }

    lh_error_t inject_mouse_motion(std::int32_t dx, std::int32_t dy, bool is_absolute, std::uint16_t abs_x, std::uint16_t abs_y) override {
        INPUT in{};
        in.type = INPUT_MOUSE;
        if (is_absolute) {
            in.mi.dx = static_cast<LONG>(abs_x);
            in.mi.dy = static_cast<LONG>(abs_y);
            in.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
        } else {
            in.mi.dx = static_cast<LONG>(dx);
            in.mi.dy = static_cast<LONG>(dy);
            in.mi.dwFlags = MOUSEEVENTF_MOVE;
        }
        return (::SendInput(1, &in, sizeof(in)) == 1u) ? LH_OK : LH_ERR_PERMISSION_DENIED;
    }

    lh_error_t inject_scroll(std::int32_t wheel_x, std::int32_t wheel_y) override {
        if (wheel_y != 0) {
            INPUT in{};
            in.type = INPUT_MOUSE;
            in.mi.dwFlags = MOUSEEVENTF_WHEEL;
            in.mi.mouseData = static_cast<DWORD>(static_cast<std::int64_t>(wheel_y) * WHEEL_DELTA);
            if (::SendInput(1, &in, sizeof(in)) != 1u) return LH_ERR_PERMISSION_DENIED;
        }
        if (wheel_x != 0) {
            INPUT in{};
            in.type = INPUT_MOUSE;
            in.mi.dwFlags = MOUSEEVENTF_HWHEEL;
            in.mi.mouseData = static_cast<DWORD>(static_cast<std::int64_t>(wheel_x) * WHEEL_DELTA);
            if (::SendInput(1, &in, sizeof(in)) != 1u) return LH_ERR_PERMISSION_DENIED;
        }
        return LH_OK;
    }
};
#endif

class WinClipboardProvider final : public IClipboardProvider {
public:
    lh_error_t read_text(std::string& out_utf8, std::uint64_t& out_seq, bool& out_sensitive) override {
        out_utf8.clear();
        out_sensitive = false;
        out_seq = static_cast<std::uint64_t>(::GetClipboardSequenceNumber());
        if (is_secure_desktop_active()) {
            out_sensitive = true;
            return LH_OK;
        }
        if (!open_clipboard_retry()) return LH_ERR_IO;

        const UINT excl_fmt = ::RegisterClipboardFormatA("ExcludeClipboardContentFromMonitorProcessing");
        const UINT ignore_fmt = ::RegisterClipboardFormatA("Clipboard Viewer Ignore");
        const UINT hist_fmt = ::RegisterClipboardFormatA("CanIncludeInClipboardHistory");
        if ((excl_fmt != 0u && ::IsClipboardFormatAvailable(excl_fmt)) ||
            (ignore_fmt != 0u && ::IsClipboardFormatAvailable(ignore_fmt))) {
            out_sensitive = true;
            (void)::CloseClipboard();
            return LH_OK;
        }
        if (hist_fmt != 0u && ::IsClipboardFormatAvailable(hist_fmt)) {
            HANDLE hh = ::GetClipboardData(hist_fmt);
            if (hh != nullptr && ::GlobalSize(hh) >= sizeof(DWORD)) {
                const auto* val = static_cast<const DWORD*>(::GlobalLock(hh));
                if (val != nullptr && *val == 0u) {
                    out_sensitive = true;
                }
                (void)::GlobalUnlock(hh);
                if (out_sensitive) {
                    (void)::CloseClipboard();
                    return LH_OK;
                }
            }
        }
        HANDLE h = ::GetClipboardData(CF_UNICODETEXT);
        if (h != nullptr) {
            constexpr SIZE_T kMaxClipboardWideBytes = 4u * 1024u * 1024u;
            const SIZE_T bytes = ::GlobalSize(h);
            if (bytes >= sizeof(wchar_t) && bytes <= kMaxClipboardWideBytes) {
                const auto* ws = static_cast<const wchar_t*>(::GlobalLock(h));
                if (ws != nullptr) {
                    out_utf8 = wide_to_utf8_bounded(ws, bytes / sizeof(wchar_t));
                }
                (void)::GlobalUnlock(h);
            }
        }
        (void)::CloseClipboard();
        return LH_OK;
    }

    lh_error_t write_text(std::string_view utf8, std::uint64_t& out_seq) override {
        if (!open_clipboard_retry()) return LH_ERR_IO;
        (void)::EmptyClipboard();
        const std::wstring w = utf8_to_wide(utf8);
        const std::size_t bytes = (w.size() + 1u) * sizeof(wchar_t);
        lh_error_t rc = LH_OK;
        HGLOBAL hg = ::GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (hg == nullptr) {
            rc = LH_ERR_OUT_OF_MEMORY;
        } else {
            void* dst = ::GlobalLock(hg);
            if (dst != nullptr) {
                std::memcpy(dst, w.c_str(), bytes);
                (void)::GlobalUnlock(hg);
                if (::SetClipboardData(CF_UNICODETEXT, hg) == nullptr) {
                    (void)::GlobalFree(hg);
                    rc = LH_ERR_IO;
                }
            } else {
                (void)::GlobalFree(hg);
                rc = LH_ERR_IO;
            }
        }
        (void)::CloseClipboard();
        out_seq = static_cast<std::uint64_t>(::GetClipboardSequenceNumber());
        return rc;
    }
};

}

#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
std::unique_ptr<IInputInjector> create_platform_input_injector() {
    return std::make_unique<WinInputInjector>();
}
#endif

std::unique_ptr<IClipboardProvider> create_platform_clipboard_provider() {
    return std::make_unique<WinClipboardProvider>();
}

}
