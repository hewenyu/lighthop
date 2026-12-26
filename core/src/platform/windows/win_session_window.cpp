#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <functional>
#include <mutex>
#include <vector>

namespace lighthop::platform {

namespace {

class WinSessionWindow final : public ISessionWindow {
public:
    ~WinSessionWindow() override { close(); }

    lh_error_t open(const std::string& title, std::uint32_t width, std::uint32_t height) override {
        close();
        WNDCLASSA wc{};
        wc.lpfnWndProc = &WinSessionWindow::wnd_proc;
        wc.hInstance = ::GetModuleHandleA(nullptr);
        wc.lpszClassName = "LighthopSessionWindow";
        (void)::RegisterClassA(&wc);

        hwnd_ = ::CreateWindowExA(
            0,
            wc.lpszClassName,
            title.c_str(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            static_cast<int>(width > 0 ? width : 1280u),
            static_cast<int>(height > 0 ? height : 720u),
            nullptr,
            nullptr,
            wc.hInstance,
            this);
        if (!hwnd_) return LH_ERR_IO;
        RAWINPUTDEVICE rid{};
        rid.usUsagePage = 0x01;
        rid.usUsage = 0x02;
        rid.hwndTarget = hwnd_;
        (void)::RegisterRawInputDevices(&rid, 1, sizeof(rid));
        return LH_OK;
    }

    lh_error_t present(const VideoFrameRaw& frame) override {
        if (hwnd_ == nullptr) return LH_ERR_INVALID_STATE;
        const std::size_t expected = static_cast<std::size_t>(frame.width) * static_cast<std::size_t>(frame.height) * 4u;
        if (frame.width == 0u || frame.height == 0u || frame.bgra.size() < expected) {
            return LH_OK;
        }
        {
            std::lock_guard<std::mutex> lock(frame_mu_);
            frame_w_ = frame.width;
            frame_h_ = frame.height;
            frame_bgra_.assign(frame.bgra.begin(), frame.bgra.begin() + static_cast<std::ptrdiff_t>(expected));
        }
        HDC dc = ::GetDC(hwnd_);
        if (dc != nullptr) {
            blit_locked_frame(dc);
            (void)::ReleaseDC(hwnd_, dc);
        }
        return LH_OK;
    }

    lh_error_t set_relative_mouse_lock(bool locked) override {
        if (locked_ == locked) return LH_OK;
        locked_ = locked;
        if (locked && hwnd_ != nullptr) {
            RECT rc{};
            if (::GetWindowRect(hwnd_, &rc)) {
                (void)::ClipCursor(&rc);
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
        trigger_input_reset();
        if (hwnd_ != nullptr) {
            (void)::DestroyWindow(hwnd_);
            hwnd_ = nullptr;
        }
        std::lock_guard<std::mutex> lock(frame_mu_);
        frame_bgra_.clear();
        frame_w_ = 0u;
        frame_h_ = 0u;
    }

private:
    void blit_locked_frame(HDC dc) {
        if (hwnd_ == nullptr) return;
        RECT rc{};
        if (!::GetClientRect(hwnd_, &rc)) return;
        const int dst_w = rc.right - rc.left;
        const int dst_h = rc.bottom - rc.top;
        if (dst_w <= 0 || dst_h <= 0) return;

        std::lock_guard<std::mutex> lock(frame_mu_);
        if (frame_w_ == 0u || frame_h_ == 0u || frame_bgra_.empty()) return;
        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = static_cast<LONG>(frame_w_);
        bmi.bmiHeader.biHeight = -static_cast<LONG>(frame_h_);
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        (void)::StretchDIBits(
            dc,
            0, 0, dst_w, dst_h,
            0, 0, static_cast<int>(frame_w_), static_cast<int>(frame_h_),
            frame_bgra_.data(),
            &bmi,
            DIB_RGB_COLORS,
            SRCCOPY);
    }

    void trigger_input_reset() noexcept {
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lock(mu_);
            cb = on_reset_;
        }
        if (cb) cb();
    }

    static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        if (msg == WM_NCCREATE) {
            auto* cs = reinterpret_cast<CREATESTRUCTA*>(lp);
            ::SetWindowLongPtrA(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        }
        auto* self = reinterpret_cast<WinSessionWindow*>(::GetWindowLongPtrA(hwnd, GWLP_USERDATA));
        if (self != nullptr) {
            if (msg == WM_PAINT) {
                PAINTSTRUCT ps{};
                HDC dc = ::BeginPaint(hwnd, &ps);
                if (dc != nullptr) self->blit_locked_frame(dc);
                (void)::EndPaint(hwnd, &ps);
                return 0;
            }
            if (msg == WM_KILLFOCUS || (msg == WM_ACTIVATE && LOWORD(wp) == WA_INACTIVE)) {
                self->trigger_input_reset();
            }
        }
        return ::DefWindowProcA(hwnd, msg, wp, lp);
    }

    HWND hwnd_ = nullptr;
    bool locked_ = false;
    std::mutex mu_;
    std::function<void()> on_reset_;
    std::mutex frame_mu_;
    std::uint32_t frame_w_ = 0u;
    std::uint32_t frame_h_ = 0u;
    std::vector<std::uint8_t> frame_bgra_;
};

}

std::unique_ptr<ISessionWindow> create_platform_session_window() {
    return std::make_unique<WinSessionWindow>();
}

}
