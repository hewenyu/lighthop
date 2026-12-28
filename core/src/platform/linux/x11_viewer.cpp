#include "lighthop/platform.hpp"
#include "x11.hpp"

#include <X11/Xatom.h>
#include <X11/Xutil.h>
#include <libyuv/scale_argb.h>

#include <algorithm>
#include <cmath>
#include <vector>

namespace lighthop::platform {
namespace {

std::uint16_t key_usage(Display* display, const XKeyEvent& event) {
    const auto key = XkbKeycodeToKeysym(display, static_cast<KeyCode>(event.keycode), 0, 0);
    if (!key) return 0;
    for (std::uint16_t id = 4; id <= 231; ++id) {
        if (x11::keysym(id) == key) return id;
    }
    return 0;
}

class WindowViewer final : public ViewerWindow {
public:
    ~WindowViewer() override { close(); }

    lh_error_t open(const std::string& title, std::uint32_t width, std::uint32_t height) override {
        if (window_) return LH_ERR_INVALID_STATE;
        if (!width || !height) return LH_ERR_INVALID_ARG;
        display_ = x11::connect();
        auto* d = display_.get();
        if (!d || DefaultDepth(d, DefaultScreen(d)) != 24) return LH_ERR_PERMISSION_DENIED;
        const auto size = compute_aspect_fit_rect(DisplayWidth(d, DefaultScreen(d)) * 0.85,
            DisplayHeight(d, DefaultScreen(d)) * 0.85, width, height);
        view_w_ = static_cast<int>(std::min(size.width, static_cast<double>(width)));
        view_h_ = static_cast<int>(std::min(size.height, static_cast<double>(height)));
        window_ = XCreateSimpleWindow(d, DefaultRootWindow(d), 0, 0, static_cast<unsigned>(view_w_),
                                      static_cast<unsigned>(view_h_), 0, 0, 0x080f1d);
        XStoreName(d, window_, title.c_str());
        XChangeProperty(d, window_, XInternAtom(d, "_NET_WM_NAME", False), XInternAtom(d, "UTF8_STRING", False),
                        8, PropModeReplace, reinterpret_cast<const unsigned char*>(title.data()), static_cast<int>(title.size()));
        quit_ = XInternAtom(d, "WM_DELETE_WINDOW", False);
        XSetWMProtocols(d, window_, &quit_, 1);
        XSelectInput(d, window_, KeyPressMask | KeyReleaseMask | PointerMotionMask | ButtonPressMask |
                     ButtonReleaseMask | StructureNotifyMask | FocusChangeMask | ExposureMask);
        XMapRaised(d, window_);
        Bool detectable = False;
        (void)XkbSetDetectableAutoRepeat(d, True, &detectable);
        XFlush(d);
        return LH_OK;
    }

    lh_error_t present(const VideoFrameRaw& frame) override {
        if (!window_) return LH_ERR_INVALID_STATE;
        if (!frame.width || !frame.height || frame.bgra.size() != 4ull * frame.width * frame.height) {
            return LH_ERR_INVALID_ARG;
        }
        width_ = frame.width;
        height_ = frame.height;
        const auto rect = compute_aspect_fit_rect(view_w_, view_h_, width_, height_);
        const int w = std::max(1, static_cast<int>(std::round(rect.width)));
        const int h = std::max(1, static_cast<int>(std::round(rect.height)));
        if (w > 8192 || h > 8192) return LH_ERR_INVALID_ARG;
        pixels_.resize(static_cast<std::size_t>(w) * static_cast<unsigned>(h) * 4);
        if (libyuv::ARGBScale(frame.bgra.data(), static_cast<int>(frame.width) * 4,
            static_cast<int>(width_), static_cast<int>(height_), pixels_.data(), w * 4, w, h,
            libyuv::kFilterBilinear) != 0) return LH_ERR_CODEC;
        scaled_w_ = w;
        scaled_h_ = h;
        return blit_cached();
    }

    bool process_events(const ViewerInput& input) override {
        auto* d = display_.get();
        bool need_warp = false;
        for (int i = 0; i < 128 && XPending(d); ++i) {
            XEvent ev{};
            XNextEvent(d, &ev);
            if (ev.type == ClientMessage && static_cast<Atom>(ev.xclient.data.l[0]) == quit_) return false;
            if (ev.type == DestroyNotify) {
                window_ = 0;
                return false;
            }
            if (ev.type == ConfigureNotify) {
                view_w_ = ev.xconfigure.width;
                view_h_ = ev.xconfigure.height;
                XClearWindow(d, window_);
            } else if (ev.type == Expose) {
                if (ev.xexpose.count == 0) (void)blit_cached();
            } else if (ev.type == FocusOut) {
                modifiers_ = 0;
                focused_ = false;
                if (locked_) input.unlock();
                set_relative_mouse_lock(false);
                input.reset();
            } else if (ev.type == FocusIn) {
                focused_ = true;
            } else if (ev.type == MotionNotify) {
                if (locked_) {
                    const int cx = view_w_ / 2;
                    const int cy = view_h_ / 2;
                    if (ev.xmotion.x == cx && ev.xmotion.y == cy) {
                        last_x_ = cx;
                        last_y_ = cy;
                    } else {
                        const int dx = ev.xmotion.x - last_x_;
                        const int dy = ev.xmotion.y - last_y_;
                        last_x_ = ev.xmotion.x;
                        last_y_ = ev.xmotion.y;
                        if (dx || dy) {
                            input.pointer({LH_POINTER_RELATIVE, dx, dy});
                            need_warp = true;
                        }
                    }
                } else {
                    point(input, ev.xmotion.x, ev.xmotion.y);
                }
            } else if (ev.type == KeyPress || ev.type == KeyRelease) {
                const auto hid = key_usage(d, ev.xkey);
                if (!hid) continue;
                const bool down = ev.type == KeyPress;
                if (hid == 41 && ((down && locked_) || (!down && unlocking_))) {
                    unlocking_ = down;
                    if (down) {
                        set_relative_mouse_lock(false);
                        input.unlock();
                        input.reset();
                    }
                    continue;
                }
                if (hid >= input::kHidLCtrl && hid <= input::kHidRGui) {
                    const auto mask = static_cast<std::uint8_t>(1u << (hid - input::kHidLCtrl));
                    if (down) modifiers_ |= mask;
                    else modifiers_ &= static_cast<std::uint8_t>(~mask);
                }
                input.key({hid, down, modifiers_, 1});
            } else if (ev.type == ButtonPress || ev.type == ButtonRelease) {
                const bool down = ev.type == ButtonPress;
                const auto button = ev.xbutton.button;
                if (!locked_ && down && !point(input, ev.xbutton.x, ev.xbutton.y)) continue;
                if (button >= 4 && button <= 7) {
                    if (down) input.pointer({LH_POINTER_SCROLL, (button == 7) - (button == 6), (button == 4) - (button == 5)});
                } else if (button >= 1 && button <= 3) {
                    int bit = button == 1 ? input::kMouseLeft : button == 2 ? input::kMouseMiddle : input::kMouseRight;
                    input.pointer({down ? LH_POINTER_BUTTON_DOWN : LH_POINTER_BUTTON_UP, bit, 0});
                }
            }
        }
        if (locked_ && need_warp) {
            center();
            XFlush(d);
        }
        return true;
    }

    lh_error_t set_relative_mouse_lock(bool lock) override {
        if (!window_) return LH_ERR_INVALID_STATE;
        lock = lock && focused_;
        if (lock == locked_) return LH_OK;
        if (lock) {
            if (XGrabPointer(display_.get(), window_, True, PointerMotionMask | ButtonPressMask | ButtonReleaseMask,
                GrabModeAsync, GrabModeAsync, window_, None, CurrentTime) != GrabSuccess) return LH_ERR_PERMISSION_DENIED;
            last_x_ = view_w_ / 2;
            last_y_ = view_h_ / 2;
            center();
        } else {
            XUngrabPointer(display_.get(), CurrentTime);
        }
        locked_ = lock;
        XFlush(display_.get());
        return LH_OK;
    }

    void set_on_input_reset(std::function<void()> cb) override { reset_ = std::move(cb); }

    void close() noexcept override {
        if (!display_) return;
        if (reset_) reset_();
        if (window_) XDestroyWindow(display_.get(), window_);
        window_ = 0;
        scaled_w_ = 0;
        scaled_h_ = 0;
        pixels_.clear();
        display_.reset();
    }

private:
    lh_error_t blit_cached() {
        if (!window_ || pixels_.empty() || scaled_w_ <= 0 || scaled_h_ <= 0) return LH_OK;
        auto* d = display_.get();
        const int screen = DefaultScreen(d);
        auto* image = XCreateImage(d, DefaultVisual(d, screen), 24, ZPixmap, 0,
            reinterpret_cast<char*>(pixels_.data()), static_cast<unsigned>(scaled_w_),
            static_cast<unsigned>(scaled_h_), 32, scaled_w_ * 4);
        if (!image) return LH_ERR_IO;
        XPutImage(d, window_, DefaultGC(d, screen), image, 0, 0, (view_w_ - scaled_w_) / 2,
                  (view_h_ - scaled_h_) / 2, static_cast<unsigned>(scaled_w_), static_cast<unsigned>(scaled_h_));
        image->data = nullptr;
        XDestroyImage(image);
        XFlush(d);
        return LH_OK;
    }
    bool point(const ViewerInput& input, int x, int y) const {
        const auto p = map_view_point_to_remote(x, y, view_w_, view_h_, width_, height_);
        if (p.inside_video) input.pointer({LH_POINTER_ABSOLUTE, p.abs_x, p.abs_y});
        return p.inside_video;
    }
    void center() { XWarpPointer(display_.get(), None, window_, 0, 0, 0, 0, view_w_ / 2, view_h_ / 2); }

    x11::Connection display_{nullptr, XCloseDisplay};
    Window window_ = 0;
    Atom quit_ = 0;
    int view_w_ = 0, view_h_ = 0;
    int scaled_w_ = 0, scaled_h_ = 0;
    int last_x_ = 0, last_y_ = 0;
    std::uint32_t width_ = 0, height_ = 0;
    std::uint8_t modifiers_ = 0;
    bool locked_ = false, focused_ = false, unlocking_ = false;
    std::vector<std::uint8_t> pixels_;
    std::function<void()> reset_;
};

}

std::unique_ptr<ViewerWindow> create_viewer_window() { return std::make_unique<WindowViewer>(); }
std::unique_ptr<ISessionWindow> create_platform_session_window() { return create_viewer_window(); }

}
