#include "lighthop/platform.hpp"
#include "x11.hpp"

#include <X11/Xutil.h>
#include <X11/extensions/XTest.h>
#include <X11/extensions/Xfixes.h>
#include <libyuv/scale_argb.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <thread>

namespace lighthop::platform {
namespace {

using Clock = std::chrono::steady_clock;

bool native_x11() {
    const char* type = std::getenv("XDG_SESSION_TYPE");
    if (type && std::string_view(type) == "wayland") return false;
    return (type && std::string_view(type) == "x11") || !std::getenv("WAYLAND_DISPLAY");
}

bool valid_screen(Display* d) {
    return d && native_x11() && DefaultDepth(d, DefaultScreen(d)) == 24;
}

void overlay_cursor(Display* d, XImage& image) {
    std::unique_ptr<XFixesCursorImage, decltype(&XFree)> cursor(XFixesGetCursorImage(d), XFree);
    if (!cursor) return;
    const int left = cursor->x - cursor->xhot;
    const int top = cursor->y - cursor->yhot;
    for (int y = 0; y < cursor->height; ++y) {
        if (top + y < 0 || top + y >= image.height) continue;
        for (int x = 0; x < cursor->width; ++x) {
            if (left + x < 0 || left + x >= image.width) continue;
            const auto color = cursor->pixels[y * cursor->width + x];
            auto* pixel = reinterpret_cast<unsigned char*>(image.data)
                + (top + y) * image.bytes_per_line + (left + x) * 4;
            const auto inverse_alpha = 255ul - ((color >> 24u) & 255u);
            for (int c = 0; c < 3; ++c) {
                const auto blended = ((color >> (8 * c)) & 255ul) + pixel[c] * inverse_alpha / 255ul;
                pixel[c] = static_cast<unsigned char>(std::min<unsigned long>(255ul, blended));
            }
        }
    }
}

class Screen final : public IScreenCapturer {
public:
    PermissionDiagnostic check_permissions() const override {
        auto d = x11::connect();
        const bool available = valid_screen(d.get());
        return {available, true, false, available ? "" : "An X11 session with 24-bit color is required"};
    }

    std::vector<DisplayInfo> list_displays() const override {
        auto d = x11::connect();
        if (!valid_screen(d.get())) return {};
        const auto* screen = DefaultScreenOfDisplay(d.get());
        return {{"root", "X11", static_cast<std::uint32_t>(screen->width),
                 static_cast<std::uint32_t>(screen->height), 1.0, true}};
    }

    lh_error_t start(const std::string& id, std::uint32_t fps, std::function<void(const VideoFrameRaw&)> callback) override {
        if (worker_.joinable()) return LH_ERR_INVALID_STATE;
        if (!callback || fps == 0 || fps > 60 || (!id.empty() && id != "root")) return LH_ERR_INVALID_ARG;
        auto display = x11::connect();
        if (!valid_screen(display.get())) return LH_ERR_PERMISSION_DENIED;
        worker_ = std::jthread([conn = std::move(display), fps, callback = std::move(callback)](std::stop_token stop) {
            Display* d = conn.get();
            const auto root = DefaultRootWindow(d);
            int event = 0, error = 0;
            const bool cursor = XFixesQueryExtension(d, &event, &error);
            VideoFrameRaw raw{};
            const auto interval = std::chrono::microseconds(1000000 / fps);
            while (!stop.stop_requested()) {
                const auto now = Clock::now();
                XWindowAttributes attrs{};
                if (!XGetWindowAttributes(d, root, &attrs) || attrs.width < 16 || attrs.height < 16) break;
                const auto w = static_cast<unsigned>(attrs.width);
                const auto h = static_cast<unsigned>(attrs.height);
                const auto scale = std::min({1.0, 1920.0 / w, 1080.0 / h});
                raw.width = static_cast<unsigned>(w * scale) & ~1u;
                raw.height = static_cast<unsigned>(h * scale) & ~1u;
                if (raw.width < 16 || raw.height < 16) break;
                raw.pts_us = static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count());
                auto destroy = [](XImage* image) { XDestroyImage(image); };
                std::unique_ptr<XImage, decltype(destroy)> image(XGetImage(d, root, 0, 0, w, h, AllPlanes, ZPixmap), destroy);
                if (!image || image->bits_per_pixel != 32 || image->byte_order != LSBFirst ||
                    image->red_mask != 0xff0000 || image->blue_mask != 0xff) break;
                if (cursor) overlay_cursor(d, *image);
                raw.bgra.resize(raw.width * raw.height * 4u);
                const int width = static_cast<int>(raw.width);
                if (libyuv::ARGBScale(reinterpret_cast<const std::uint8_t*>(image->data), image->bytes_per_line,
                    image->width, image->height, raw.bgra.data(), width * 4, width, static_cast<int>(raw.height),
                    libyuv::kFilterBilinear) != 0) break;
                image.reset();
                if (!stop.stop_requested()) callback(raw);
                std::this_thread::sleep_until(now + interval);
            }
        });
        return LH_OK;
    }

    void stop() noexcept override {
        worker_.request_stop();
        if (worker_.joinable()) worker_.join();
    }

private:
    std::jthread worker_;
};

class Injector final : public IInputInjector {
public:
    Injector() {
        int event = 0, error = 0, major = 0, minor = 0;
        if (!valid_screen(display_.get()) || !XTestQueryExtension(display_.get(), &event, &error, &major, &minor)) {
            display_.reset();
        }
    }

    PermissionDiagnostic check_permissions() const override {
        return {true, !!display_, false, display_ ? "" : "XTEST is unavailable"};
    }

    lh_error_t inject_key(std::uint16_t hid, bool down) override {
        if (!display_) return LH_ERR_PERMISSION_DENIED;
        KeySym sym = x11::keysym(hid);
        if (sym == NoSymbol) return LH_ERR_INVALID_ARG;
        const auto key = XKeysymToKeycode(display_.get(), sym);
        if (key == 0) return LH_ERR_INVALID_ARG;
        return flush(XTestFakeKeyEvent(display_.get(), key, down, CurrentTime));
    }

    lh_error_t inject_mouse_button(std::uint8_t bit, bool down) override {
        if (!display_) return LH_ERR_PERMISSION_DENIED;
        unsigned button = 0;
        switch (bit) {
            case input::kMouseLeft: button = Button1; break;
            case input::kMouseMiddle: button = Button2; break;
            case input::kMouseRight: button = Button3; break;
            case input::kMouseBack: button = 8; break;
            case input::kMouseFwd: button = 9; break;
            default: return LH_ERR_INVALID_ARG;
        }
        return flush(XTestFakeButtonEvent(display_.get(), button, down, CurrentTime));
    }

    lh_error_t inject_mouse_motion(std::int32_t dx, std::int32_t dy, bool absolute,
                                   std::uint16_t x, std::uint16_t y) override {
        auto* d = display_.get();
        if (!d) return LH_ERR_PERMISSION_DENIED;
        if (!absolute) return flush(XTestFakeRelativeMotionEvent(d, dx, dy, CurrentTime));
        XWindowAttributes attrs{};
        if (!XGetWindowAttributes(d, DefaultRootWindow(d), &attrs)) return LH_ERR_IO;
        const auto px = (static_cast<std::int64_t>(x) * (attrs.width - 1) + 32767) / 65535;
        const auto py = (static_cast<std::int64_t>(y) * (attrs.height - 1) + 32767) / 65535;
        return flush(XTestFakeMotionEvent(d, DefaultScreen(d), static_cast<int>(px), static_cast<int>(py), CurrentTime));
    }

    lh_error_t inject_scroll(std::int32_t x, std::int32_t y) override {
        if (!display_) return LH_ERR_PERMISSION_DENIED;
        const auto scroll = [&](int amount, unsigned positive, unsigned negative) {
            const unsigned button = amount > 0 ? positive : negative;
            for (int n = std::abs(std::clamp(amount, -10, 10)); n > 0; --n) {
                XTestFakeButtonEvent(display_.get(), button, True, CurrentTime);
                XTestFakeButtonEvent(display_.get(), button, False, CurrentTime);
            }
        };
        scroll(y, 4, 5);
        scroll(x, 7, 6);
        return flush(true);
    }

private:
    lh_error_t flush(bool ok) {
        XFlush(display_.get());
        return ok ? LH_OK : LH_ERR_IO;
    }
    x11::Connection display_ = x11::connect();
};

}

std::unique_ptr<IScreenCapturer> create_platform_screen_capturer() { return std::make_unique<Screen>(); }
std::unique_ptr<IInputInjector> create_platform_input_injector() { return std::make_unique<Injector>(); }

lh_error_t open_host_permission_settings(std::string_view target) {
    if (target != "screen_capture" && target != "accessibility") return LH_ERR_INVALID_ARG;
    return LH_ERR_UNSUPPORTED_ROLE;
}

}
