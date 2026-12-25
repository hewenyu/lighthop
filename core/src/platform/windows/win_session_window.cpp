#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <functional>
#include <mutex>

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

    lh_error_t present(const VideoFrameRaw&) override {
        return hwnd_ != nullptr ? LH_OK : LH_ERR_INVALID_STATE;
    }

    lh_error_t set_relative_mouse_lock(bool locked) override {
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
    }

private:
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
};

}

std::unique_ptr<ISessionWindow> create_platform_session_window() {
    return std::make_unique<WinSessionWindow>();
}

}
