#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <windowsx.h>

#include <algorithm>
#include <cmath>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace lighthop::platform {

namespace {

constexpr COLORREF kBackgroundColor = RGB(8, 15, 29);

std::wstring utf8_to_wide_title(std::string_view utf8) {
    if (utf8.empty()) return L"Lighthop Remote";
    const int needed = ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return L"Lighthop Remote";
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    (void)::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

class WinSessionWindow final : public ViewerWindow {
public:
    ~WinSessionWindow() override { close(); }

    lh_error_t open(const std::string& title, std::uint32_t width, std::uint32_t height) override {
        close();
        if (width == 0u || height == 0u) return LH_ERR_INVALID_ARG;

        using SetThreadDpiFn = DPI_AWARENESS_CONTEXT(WINAPI*)(DPI_AWARENESS_CONTEXT);
        if (HMODULE user32 = ::GetModuleHandleW(L"user32.dll")) {
            auto fn = reinterpret_cast<SetThreadDpiFn>(::GetProcAddress(user32, "SetThreadDpiAwarenessContext"));
            if (fn != nullptr) (void)fn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }

        HINSTANCE inst = ::GetModuleHandleW(nullptr);
        WNDCLASSW wc{};
        wc.lpfnWndProc = &WinSessionWindow::wnd_proc;
        wc.hInstance = inst;
        wc.hCursor = ::LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
        wc.lpszClassName = L"LighthopSessionWindow";
        (void)::RegisterClassW(&wc);

        RECT work{};
        int max_w = 1280;
        int max_h = 720;
        if (::SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0) && work.right > work.left && work.bottom > work.top) {
            max_w = static_cast<int>((work.right - work.left) * 0.85);
            max_h = static_cast<int>((work.bottom - work.top) * 0.85);
        }
        const auto fitted = compute_aspect_fit_rect(max_w, max_h, width, height);
        const int client_w = std::max(64, static_cast<int>(std::min(fitted.width, static_cast<double>(width))));
        const int client_h = std::max(64, static_cast<int>(std::min(fitted.height, static_cast<double>(height))));
        RECT adj{0, 0, client_w, client_h};
        const DWORD style = WS_OVERLAPPEDWINDOW | WS_VISIBLE;
        (void)::AdjustWindowRectEx(&adj, style, FALSE, 0u);

        const std::wstring wtitle = utf8_to_wide_title(title);
        closed_ = false;
        focused_ = false;
        unlocking_ = false;
        modifiers_ = 0u;
        view_w_ = client_w;
        view_h_ = client_h;

        hwnd_ = ::CreateWindowExW(
            0u,
            wc.lpszClassName,
            wtitle.c_str(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            adj.right - adj.left,
            adj.bottom - adj.top,
            nullptr,
            nullptr,
            inst,
            this);
        if (!hwnd_) return LH_ERR_IO;

        RECT crc{};
        if (::GetClientRect(hwnd_, &crc)) {
            view_w_ = std::max(1, static_cast<int>(crc.right - crc.left));
            view_h_ = std::max(1, static_cast<int>(crc.bottom - crc.top));
        }

        RAWINPUTDEVICE rid{};
        rid.usUsagePage = 0x01;
        rid.usUsage = 0x02;
        rid.hwndTarget = hwnd_;
        (void)::RegisterRawInputDevices(&rid, 1u, sizeof(rid));
        return LH_OK;
    }

    lh_error_t present(const VideoFrameRaw& frame) override {
        if (hwnd_ == nullptr) return LH_ERR_INVALID_STATE;
        const std::size_t expected = static_cast<std::size_t>(frame.width) * static_cast<std::size_t>(frame.height) * 4u;
        if (frame.width == 0u || frame.height == 0u || frame.bgra.size() != expected) {
            return LH_ERR_INVALID_ARG;
        }
        {
            std::lock_guard<std::mutex> lock(frame_mu_);
            frame_w_ = frame.width;
            frame_h_ = frame.height;
            frame_bgra_ = frame.bgra;
        }
        HDC dc = ::GetDC(hwnd_);
        if (dc != nullptr) {
            blit_locked_frame(dc);
            (void)::ReleaseDC(hwnd_, dc);
        }
        return LH_OK;
    }

    bool process_events(const ViewerInput& input) override {
        if (hwnd_ == nullptr || closed_) return false;
        active_input_ = &input;
        MSG msg{};
        for (int i = 0; i < 128 && ::PeekMessageW(&msg, nullptr, 0u, 0u, PM_REMOVE); ++i) {
            if (msg.message == WM_QUIT) {
                closed_ = true;
                break;
            }
            (void)::TranslateMessage(&msg);
            (void)::DispatchMessageW(&msg);
            if (closed_) break;
        }
        active_input_ = nullptr;
        return !closed_ && hwnd_ != nullptr;
    }

    lh_error_t set_relative_mouse_lock(bool locked) override {
        if (hwnd_ == nullptr) return LH_ERR_INVALID_STATE;
        locked = locked && focused_;
        if (locked_ == locked) return LH_OK;
        locked_ = locked;
        if (locked) {
            RECT rc{};
            if (::GetClientRect(hwnd_, &rc)) {
                POINT tl{rc.left, rc.top};
                POINT br{rc.right, rc.bottom};
                (void)::ClientToScreen(hwnd_, &tl);
                (void)::ClientToScreen(hwnd_, &br);
                RECT screen_rc{tl.x, tl.y, br.x, br.y};
                (void)::ClipCursor(&screen_rc);
                center_cursor();
            }
            (void)::ShowCursor(FALSE);
        } else {
            (void)::ClipCursor(nullptr);
            (void)::ShowCursor(TRUE);
        }
        return LH_OK;
    }

    void set_on_input_reset(std::function<void()> cb) override {
        std::lock_guard<std::mutex> lock(mu_);
        on_reset_ = std::move(cb);
    }

    void close() noexcept override {
        if (locked_) {
            (void)::ClipCursor(nullptr);
            (void)::ShowCursor(TRUE);
            locked_ = false;
        }
        if (hwnd_ != nullptr) {
            trigger_input_reset();
            HWND h = hwnd_;
            hwnd_ = nullptr;
            (void)::DestroyWindow(h);
        }
        closed_ = true;
        std::lock_guard<std::mutex> lock(frame_mu_);
        frame_bgra_.clear();
        frame_w_ = 0u;
        frame_h_ = 0u;
    }

private:
    void center_cursor() noexcept {
        if (!hwnd_) return;
        POINT c{view_w_ / 2, view_h_ / 2};
        if (::ClientToScreen(hwnd_, &c)) {
            (void)::SetCursorPos(c.x, c.y);
        }
    }

    void blit_locked_frame(HDC dc) {
        if (hwnd_ == nullptr) return;
        RECT rc{};
        if (!::GetClientRect(hwnd_, &rc)) return;
        const int dst_w = rc.right - rc.left;
        const int dst_h = rc.bottom - rc.top;
        if (dst_w <= 0 || dst_h <= 0) return;

        HDC target = dc;
        HDC mem_dc = ::CreateCompatibleDC(dc);
        HBITMAP mem_bmp = mem_dc ? ::CreateCompatibleBitmap(dc, dst_w, dst_h) : nullptr;
        HGDIOBJ old_obj = nullptr;
        if (mem_dc && mem_bmp) {
            old_obj = ::SelectObject(mem_dc, mem_bmp);
            target = mem_dc;
        }

        HBRUSH bg = ::CreateSolidBrush(kBackgroundColor);
        if (bg) {
            (void)::FillRect(target, &rc, bg);
            (void)::DeleteObject(bg);
        }

        {
            std::lock_guard<std::mutex> lock(frame_mu_);
            if (frame_w_ != 0u && frame_h_ != 0u && !frame_bgra_.empty()) {
                const auto fit = compute_aspect_fit_rect(dst_w, dst_h, frame_w_, frame_h_);
                const int fit_x = static_cast<int>(std::lround(fit.x));
                const int fit_y = static_cast<int>(std::lround(fit.y));
                const int fit_w = std::max(1, static_cast<int>(std::lround(fit.width)));
                const int fit_h = std::max(1, static_cast<int>(std::lround(fit.height)));

                BITMAPINFO bmi{};
                bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                bmi.bmiHeader.biWidth = static_cast<LONG>(frame_w_);
                bmi.bmiHeader.biHeight = -static_cast<LONG>(frame_h_);
                bmi.bmiHeader.biPlanes = 1;
                bmi.bmiHeader.biBitCount = 32;
                bmi.bmiHeader.biCompression = BI_RGB;
                (void)::SetStretchBltMode(target, HALFTONE);
                (void)::StretchDIBits(
                    target,
                    fit_x, fit_y, fit_w, fit_h,
                    0, 0, static_cast<int>(frame_w_), static_cast<int>(frame_h_),
                    frame_bgra_.data(),
                    &bmi,
                    DIB_RGB_COLORS,
                    SRCCOPY);
            }
        }

        if (target == mem_dc) {
            (void)::BitBlt(dc, 0, 0, dst_w, dst_h, mem_dc, 0, 0, SRCCOPY);
            (void)::SelectObject(mem_dc, old_obj);
        }
        if (mem_bmp) (void)::DeleteObject(mem_bmp);
        if (mem_dc) (void)::DeleteDC(mem_dc);
    }

    void trigger_input_reset() noexcept {
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lock(mu_);
            cb = on_reset_;
        }
        if (cb) cb();
    }

    bool emit_absolute_point(int x, int y) {
        std::uint32_t fw = 0u;
        std::uint32_t fh = 0u;
        {
            std::lock_guard<std::mutex> lock(frame_mu_);
            fw = frame_w_;
            fh = frame_h_;
        }
        const auto p = map_view_point_to_remote(x, y, view_w_, view_h_, fw, fh);
        if (p.inside_video && active_input_ && active_input_->pointer) {
            active_input_->pointer({LH_POINTER_ABSOLUTE, p.abs_x, p.abs_y});
        }
        return p.inside_video;
    }

    void handle_mouse_button(int x, int y, std::uint8_t bit, bool down) {
        if (!active_input_ || !active_input_->pointer) return;
        if (!locked_ && down && !emit_absolute_point(x, y)) return;
        active_input_->pointer({down ? LH_POINTER_BUTTON_DOWN : LH_POINTER_BUTTON_UP, bit, 0});
    }

    void handle_key(LPARAM lp, bool down) {
        if (!active_input_ || !active_input_->key) return;
        const auto scancode = static_cast<std::uint16_t>((static_cast<std::uint32_t>(lp) >> 16) & 0xFFu);
        const bool extended = ((static_cast<std::uint32_t>(lp) >> 24) & 1u) != 0u;
        const auto hid = win_scancode_to_hid(scancode, extended);
        if (!hid.has_value()) return;

        if (*hid == 41u && ((down && locked_) || (!down && unlocking_))) {
            unlocking_ = down;
            if (down) {
                (void)set_relative_mouse_lock(false);
                if (active_input_->unlock) active_input_->unlock();
                if (active_input_->reset) active_input_->reset();
            }
            return;
        }
        if (*hid >= input::kHidLCtrl && *hid <= input::kHidRGui) {
            const auto mask = static_cast<std::uint8_t>(1u << (*hid - input::kHidLCtrl));
            if (down) modifiers_ |= mask;
            else modifiers_ &= static_cast<std::uint8_t>(~mask);
        }
        active_input_->key({*hid, down, modifiers_, 1u});
    }

    static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        }
        auto* self = reinterpret_cast<WinSessionWindow*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (self != nullptr) {
            switch (msg) {
                case WM_CLOSE:
                    self->closed_ = true;
                    return 0;
                case WM_DESTROY:
                    self->closed_ = true;
                    self->hwnd_ = nullptr;
                    return 0;
                case WM_SIZE:
                    self->view_w_ = std::max(1, static_cast<int>(LOWORD(lp)));
                    self->view_h_ = std::max(1, static_cast<int>(HIWORD(lp)));
                    return 0;
                case WM_ERASEBKGND:
                    return 1;
                case WM_PAINT: {
                    PAINTSTRUCT ps{};
                    HDC dc = ::BeginPaint(hwnd, &ps);
                    if (dc != nullptr) self->blit_locked_frame(dc);
                    (void)::EndPaint(hwnd, &ps);
                    return 0;
                }
                case WM_PRINTCLIENT: {
                    HDC dc = reinterpret_cast<HDC>(wp);
                    if (dc != nullptr) self->blit_locked_frame(dc);
                    return 0;
                }
                case WM_SETFOCUS:
                    self->focused_ = true;
                    return 0;
                case WM_KILLFOCUS:
                case WM_ACTIVATE:
                    if (msg == WM_KILLFOCUS || LOWORD(wp) == WA_INACTIVE) {
                        self->modifiers_ = 0u;
                        self->focused_ = false;
                        if (self->locked_) {
                            (void)self->set_relative_mouse_lock(false);
                            if (self->active_input_ && self->active_input_->unlock) self->active_input_->unlock();
                        }
                        if (self->active_input_ && self->active_input_->reset) self->active_input_->reset();
                        else self->trigger_input_reset();
                    } else if (LOWORD(wp) != WA_INACTIVE) {
                        self->focused_ = true;
                    }
                    return 0;
                case WM_INPUT: {
                    if (self->locked_ && self->active_input_ && self->active_input_->pointer) {
                        RAWINPUT raw{};
                        UINT size = sizeof(raw);
                        if (::GetRawInputData(reinterpret_cast<HRAWINPUT>(lp), RID_INPUT, &raw, &size, sizeof(RAWINPUTHEADER)) != static_cast<UINT>(-1)
                            && raw.header.dwType == RIM_TYPEMOUSE
                            && (raw.data.mouse.usFlags & MOUSE_MOVE_ABSOLUTE) == 0u) {
                            const int dx = static_cast<int>(raw.data.mouse.lLastX);
                            const int dy = static_cast<int>(raw.data.mouse.lLastY);
                            if (dx != 0 || dy != 0) {
                                self->active_input_->pointer({LH_POINTER_RELATIVE, dx, dy});
                            }
                        }
                    }
                    break;
                }
                case WM_MOUSEMOVE:
                    if (!self->locked_ && self->active_input_ && self->active_input_->pointer) {
                        (void)self->emit_absolute_point(GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
                    }
                    return 0;
                case WM_LBUTTONDOWN:
                    self->handle_mouse_button(GET_X_LPARAM(lp), GET_Y_LPARAM(lp), input::kMouseLeft, true);
                    return 0;
                case WM_LBUTTONUP:
                    self->handle_mouse_button(GET_X_LPARAM(lp), GET_Y_LPARAM(lp), input::kMouseLeft, false);
                    return 0;
                case WM_RBUTTONDOWN:
                    self->handle_mouse_button(GET_X_LPARAM(lp), GET_Y_LPARAM(lp), input::kMouseRight, true);
                    return 0;
                case WM_RBUTTONUP:
                    self->handle_mouse_button(GET_X_LPARAM(lp), GET_Y_LPARAM(lp), input::kMouseRight, false);
                    return 0;
                case WM_MBUTTONDOWN:
                    self->handle_mouse_button(GET_X_LPARAM(lp), GET_Y_LPARAM(lp), input::kMouseMiddle, true);
                    return 0;
                case WM_MBUTTONUP:
                    self->handle_mouse_button(GET_X_LPARAM(lp), GET_Y_LPARAM(lp), input::kMouseMiddle, false);
                    return 0;
                case WM_MOUSEWHEEL:
                    if (self->active_input_ && self->active_input_->pointer) {
                        const int delta = GET_WHEEL_DELTA_WPARAM(wp);
                        const int steps = delta >= 0 ? std::max(1, delta / WHEEL_DELTA) : std::min(-1, delta / WHEEL_DELTA);
                        self->active_input_->pointer({LH_POINTER_SCROLL, 0, steps});
                    }
                    return 0;
                case WM_MOUSEHWHEEL:
                    if (self->active_input_ && self->active_input_->pointer) {
                        const int delta = GET_WHEEL_DELTA_WPARAM(wp);
                        const int steps = delta >= 0 ? std::max(1, delta / WHEEL_DELTA) : std::min(-1, delta / WHEEL_DELTA);
                        self->active_input_->pointer({LH_POINTER_SCROLL, steps, 0});
                    }
                    return 0;
                case WM_KEYDOWN:
                case WM_SYSKEYDOWN:
                    if ((static_cast<std::uint64_t>(lp) & (1ull << 30)) != 0u) return 0;
                    self->handle_key(lp, true);
                    return 0;
                case WM_KEYUP:
                case WM_SYSKEYUP:
                    self->handle_key(lp, false);
                    return 0;
                default:
                    break;
            }
        }
        return ::DefWindowProcW(hwnd, msg, wp, lp);
    }

    HWND hwnd_ = nullptr;
    int view_w_ = 0;
    int view_h_ = 0;
    bool locked_ = false;
    bool focused_ = false;
    bool unlocking_ = false;
    bool closed_ = false;
    std::uint8_t modifiers_ = 0u;
    const ViewerInput* active_input_ = nullptr;
    std::mutex mu_;
    std::function<void()> on_reset_;
    std::mutex frame_mu_;
    std::uint32_t frame_w_ = 0u;
    std::uint32_t frame_h_ = 0u;
    std::vector<std::uint8_t> frame_bgra_;
};

}

std::unique_ptr<ViewerWindow> create_viewer_window() {
    return std::make_unique<WinSessionWindow>();
}

std::unique_ptr<ISessionWindow> create_platform_session_window() {
    return create_viewer_window();
}

}
