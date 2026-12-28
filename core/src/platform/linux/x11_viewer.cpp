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

std::uint16_t key_usage(Display* display, bool use_evdev, XKeyEvent& event) {
    if (use_evdev && event.keycode >= 8u) {
        const std::uint16_t hid = x11::evdev_to_hid(event.keycode - 8u);
        if (hid != 0u) return hid;
    }
    KeySym sym = XLookupKeysym(&event, 0);
    if (sym == NoSymbol) {
        sym = XkbKeycodeToKeysym(display, static_cast<KeyCode>(event.keycode), 0, 0);
    }
    if (sym == NoSymbol) {
        sym = XkbKeycodeToKeysym(display, static_cast<KeyCode>(event.keycode), 1, 0);
    }
    if (sym == NoSymbol) return 0u;
    if (sym == XK_ISO_Level3_Shift) return input::kHidRAlt;
    for (std::uint16_t id = 4u; id <= 231u; ++id) {
        if (x11::keysym(id) == sym) return id;
    }
    return 0u;
}

class WindowViewer final : public ViewerWindow {
public:
    ~WindowViewer() override { close(); }

    lh_error_t open(const std::string& title, std::uint32_t width, std::uint32_t height) override {
        if (window_) return LH_ERR_INVALID_STATE;
        if (!width || !height) return LH_ERR_INVALID_ARG;
        display_ = x11::connect();
        auto* d = display_.get();
        if (!d || DefaultDepth(d, DefaultScreen(d)) != 24) {
            display_.reset();
            return LH_ERR_PERMISSION_DENIED;
        }
        const auto size = compute_aspect_fit_rect(DisplayWidth(d, DefaultScreen(d)) * 0.85,
            DisplayHeight(d, DefaultScreen(d)) * 0.85, width, height);
        view_w_ = std::max(1, static_cast<int>(std::min(size.width, static_cast<double>(width))));
        view_h_ = std::max(1, static_cast<int>(std::min(size.height, static_cast<double>(height))));
        window_ = XCreateSimpleWindow(d, DefaultRootWindow(d), 0, 0, static_cast<unsigned>(view_w_),
                                      static_cast<unsigned>(view_h_), 0, 0, 0x080f1d);
        if (!window_) {
            display_.reset();
            return LH_ERR_IO;
        }
        use_evdev_ = x11::is_evdev_keymap(d);
        input_tracker_.on_focus_loss();
        Pixmap blank_pm = XCreatePixmap(d, window_, 1u, 1u, 1u);
        if (blank_pm != 0) {
            XColor black{};
            blank_cursor_ = XCreatePixmapCursor(d, blank_pm, blank_pm, &black, &black, 0u, 0u);
            XFreePixmap(d, blank_pm);
        }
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
        if (!display_ || !window_) return LH_ERR_INVALID_STATE;
        if (!frame.width || !frame.height || frame.bgra.size() != 4ull * frame.width * frame.height) {
            return LH_ERR_INVALID_ARG;
        }
        raw_frame_ = frame;
        width_ = frame.width;
        height_ = frame.height;
        const lh_error_t rc = rescale_cached();
        if (rc != LH_OK) return rc;
        return blit_cached();
    }

    bool process_events(const ViewerInput& input) override {
        auto* d = display_.get();
        if (!d || !window_) return false;
        bool need_warp = false;
        bool need_rescale = false;
        bool need_blit = false;
        for (int i = 0; i < 128 && XPending(d); ++i) {
            XEvent ev{};
            XNextEvent(d, &ev);
            if (ev.type == ClientMessage && static_cast<Atom>(ev.xclient.data.l[0]) == quit_) return false;
            if (ev.type == DestroyNotify) {
                window_ = 0;
                return false;
            }
            if (ev.type == ConfigureNotify) {
                const int nw = std::max(1, ev.xconfigure.width);
                const int nh = std::max(1, ev.xconfigure.height);
                if (nw != view_w_ || nh != view_h_) {
                    view_w_ = nw;
                    view_h_ = nh;
                    need_rescale = true;
                }
                need_blit = true;
            } else if (ev.type == Expose) {
                if (ev.xexpose.count == 0) need_blit = true;
            } else if (ev.type == FocusOut) {
                modifiers_ = 0;
                focused_ = false;
                input_tracker_.on_focus_loss();
                if (locked_ && input.unlock) input.unlock();
                (void)set_relative_mouse_lock(false);
                if (input.reset) input.reset();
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
                            if (input.pointer) input.pointer({LH_POINTER_RELATIVE, dx, dy});
                            need_warp = true;
                        }
                    }
                } else {
                    (void)point(input, ev.xmotion.x, ev.xmotion.y);
                }
            } else if (ev.type == KeyPress || ev.type == KeyRelease) {
                const auto hid = key_usage(d, use_evdev_, ev.xkey);
                if (!hid) continue;
                const bool down = ev.type == KeyPress;
                if (hid == 41u && ((down && locked_) || (!down && input_tracker_.unlocking()))) {
                    input_tracker_.set_unlocking(down);
                    if (down) {
                        (void)set_relative_mouse_lock(false);
                        if (input.unlock) input.unlock();
                        if (input.reset) input.reset();
                    }
                    continue;
                }
                if (hid >= input::kHidLCtrl && hid <= input::kHidRGui) {
                    const auto mask = static_cast<std::uint8_t>(1u << (hid - input::kHidLCtrl));
                    if (down) modifiers_ |= mask;
                    else modifiers_ &= static_cast<std::uint8_t>(~mask);
                }
                if (input.key) input.key({hid, down, modifiers_, 1});
            } else if (ev.type == ButtonPress || ev.type == ButtonRelease) {
                const bool down = ev.type == ButtonPress;
                const auto button = ev.xbutton.button;
                if (!locked_ && down && !point(input, ev.xbutton.x, ev.xbutton.y)) continue;
                if (button >= 4 && button <= 7) {
                    if (down && input.pointer) {
                        input.pointer({LH_POINTER_SCROLL, (button == 7) - (button == 6), (button == 4) - (button == 5)});
                    }
                } else if ((button >= 1 && button <= 3) || button == 8 || button == 9) {
                    const std::uint8_t bit = button == 1 ? input::kMouseLeft
                        : button == 2 ? input::kMouseMiddle
                        : button == 3 ? input::kMouseRight
                        : button == 8 ? input::kMouseBack
                        : input::kMouseFwd;
                    if (input.pointer) input.pointer({down ? LH_POINTER_BUTTON_DOWN : LH_POINTER_BUTTON_UP, bit, 0});
                }
            }
        }
        if (need_rescale) {
            XClearWindow(d, window_);
            (void)rescale_cached();
            need_blit = true;
        }
        if (need_blit) {
            (void)blit_cached();
        }
        if (locked_ && need_warp) {
            center();
            XFlush(d);
        }
        return true;
    }

    lh_error_t set_relative_mouse_lock(bool lock) override {
        if (!display_ || !window_) return LH_ERR_INVALID_STATE;
        lock = lock && focused_;
        if (lock == locked_) return LH_OK;
        if (lock) {
            const Cursor cursor = blank_cursor_ ? blank_cursor_ : None;
            if (XGrabPointer(display_.get(), window_, True, PointerMotionMask | ButtonPressMask | ButtonReleaseMask,
                GrabModeAsync, GrabModeAsync, window_, cursor, CurrentTime) != GrabSuccess) {
                return LH_ERR_PERMISSION_DENIED;
            }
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
        if (locked_) {
            XUngrabPointer(display_.get(), CurrentTime);
            locked_ = false;
        }
        if (reset_) reset_();
        if (blank_cursor_) {
            XFreeCursor(display_.get(), blank_cursor_);
            blank_cursor_ = 0;
        }
        if (window_) XDestroyWindow(display_.get(), window_);
        window_ = 0;
        scaled_w_ = 0;
        scaled_h_ = 0;
        pixels_.clear();
        raw_frame_ = {};
        input_tracker_.on_focus_loss();
        display_.reset();
    }

private:
    lh_error_t rescale_cached() {
        if (raw_frame_.width == 0u || raw_frame_.height == 0u || raw_frame_.bgra.empty()) return LH_OK;
        const auto rect = compute_aspect_fit_rect(view_w_, view_h_, raw_frame_.width, raw_frame_.height);
        const int w = std::max(1, static_cast<int>(std::round(rect.width)));
        const int h = std::max(1, static_cast<int>(std::round(rect.height)));
        if (w > 8192 || h > 8192) return LH_ERR_INVALID_ARG;
        pixels_.resize(static_cast<std::size_t>(w) * static_cast<unsigned>(h) * 4u);
        if (libyuv::ARGBScale(raw_frame_.bgra.data(), static_cast<int>(raw_frame_.width) * 4,
            static_cast<int>(raw_frame_.width), static_cast<int>(raw_frame_.height),
            pixels_.data(), w * 4, w, h, libyuv::kFilterBilinear) != 0) {
            return LH_ERR_CODEC;
        }
        scaled_w_ = w;
        scaled_h_ = h;
        return LH_OK;
    }

    lh_error_t blit_cached() {
        if (!display_ || !window_ || pixels_.empty() || scaled_w_ <= 0 || scaled_h_ <= 0) return LH_OK;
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
        if (p.inside_video && input.pointer) input.pointer({LH_POINTER_ABSOLUTE, p.abs_x, p.abs_y});
        return p.inside_video;
    }

    void center() { XWarpPointer(display_.get(), None, window_, 0, 0, 0, 0, view_w_ / 2, view_h_ / 2); }

    x11::Connection display_{nullptr, XCloseDisplay};
    Window window_ = 0;
    Cursor blank_cursor_ = 0;
    Atom quit_ = 0;
    int view_w_ = 0, view_h_ = 0;
    int scaled_w_ = 0, scaled_h_ = 0;
    int last_x_ = 0, last_y_ = 0;
    std::uint32_t width_ = 0, height_ = 0;
    std::uint8_t modifiers_ = 0;
    bool locked_ = false, focused_ = false, use_evdev_ = false;
    ViewerInputTracker input_tracker_;
    VideoFrameRaw raw_frame_;
    std::vector<std::uint8_t> pixels_;
    std::function<void()> reset_;
};

}

std::unique_ptr<ViewerWindow> create_viewer_window() { return std::make_unique<WindowViewer>(); }

}
