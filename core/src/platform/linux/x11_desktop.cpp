#include "lighthop/platform.hpp"
#include "x11.hpp"

#include <X11/Xutil.h>
#include <X11/extensions/XShm.h>
#include <X11/extensions/XTest.h>
#include <X11/extensions/Xfixes.h>
#include <libyuv/scale_argb.h>
#include <sys/ipc.h>
#include <sys/shm.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <thread>

namespace lighthop::platform {
namespace {

using Clock = std::chrono::steady_clock;

bool native_x11(Display* d) {
    if (x11::is_xwayland(d)) return false;
    const char* type = std::getenv("XDG_SESSION_TYPE");
    if (type && std::string_view(type) == "wayland") return false;
    return (type && std::string_view(type) == "x11") || !std::getenv("WAYLAND_DISPLAY");
}

bool valid_screen(Display* d) {
    return d && native_x11(d) && DefaultDepth(d, DefaultScreen(d)) == 24;
}

struct ShmCaptureBuffer {
    Display* dpy = nullptr;
    XShmSegmentInfo info{};
    XImage* image = nullptr;
    unsigned width = 0u;
    unsigned height = 0u;
    bool attached = false;
    bool shm_added = false;

    ShmCaptureBuffer() {
        info.shmid = -1;
        info.shmaddr = reinterpret_cast<char*>(-1);
    }

    ~ShmCaptureBuffer() { reset(); }

    ShmCaptureBuffer(const ShmCaptureBuffer&) = delete;
    ShmCaptureBuffer& operator=(const ShmCaptureBuffer&) = delete;

    void reset() noexcept {
        if (attached && dpy != nullptr) {
            (void)XShmDetach(dpy, &info);
            XSync(dpy, False);
            attached = false;
        }
        if (image != nullptr) {
            image->data = nullptr;
            XDestroyImage(image);
            image = nullptr;
        }
        if (info.shmaddr != reinterpret_cast<char*>(-1)) {
            (void)shmdt(info.shmaddr);
            info.shmaddr = reinterpret_cast<char*>(-1);
        }
        if (info.shmid >= 0) {
            (void)shmctl(info.shmid, IPC_RMID, nullptr);
            info.shmid = -1;
        }
        shm_added = false;
        width = 0u;
        height = 0u;
        dpy = nullptr;
    }

    bool ensure(Display* d, unsigned w, unsigned h) noexcept {
        if (attached && dpy == d && width == w && height == h && image != nullptr) {
            return true;
        }
        reset();
        const int screen = DefaultScreen(d);
        XImage* img = XShmCreateImage(
            d, DefaultVisual(d, screen), static_cast<unsigned>(DefaultDepth(d, screen)),
            ZPixmap, nullptr, &info, w, h);
        if (img == nullptr || img->bytes_per_line <= 0) {
            if (img != nullptr) XDestroyImage(img);
            return false;
        }
        const std::size_t bytes = static_cast<std::size_t>(img->bytes_per_line) * h;
        info.shmid = shmget(IPC_PRIVATE, bytes, IPC_CREAT | 0600);
        if (info.shmid < 0) {
            XDestroyImage(img);
            return false;
        }
        void* addr = shmat(info.shmid, nullptr, 0);
        if (addr == reinterpret_cast<void*>(-1)) {
            (void)shmctl(info.shmid, IPC_RMID, nullptr);
            info.shmid = -1;
            XDestroyImage(img);
            return false;
        }
        info.shmaddr = static_cast<char*>(addr);
        img->data = info.shmaddr;
        info.readOnly = False;
        const unsigned long errs_before = x11::error_count();
        const Status ok = XShmAttach(d, &info);
        XSync(d, False);
        if (!ok || x11::error_count() != errs_before) {
            img->data = nullptr;
            XDestroyImage(img);
            (void)shmdt(info.shmaddr);
            info.shmaddr = reinterpret_cast<char*>(-1);
            (void)shmctl(info.shmid, IPC_RMID, nullptr);
            info.shmid = -1;
            return false;
        }
        // Mark segment for removal now that both client and X server have attached it.
        (void)shmctl(info.shmid, IPC_RMID, nullptr);
        info.shmid = -1;
        dpy = d;
        image = img;
        width = w;
        height = h;
        attached = true;
        shm_added = true;
        return true;
    }
};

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
            bool use_shm = XShmQueryExtension(d) != 0;
            ShmCaptureBuffer shm;
            VideoFrameRaw raw{};
            const auto interval = std::chrono::microseconds(1000000 / fps);
            std::chrono::milliseconds backoff{10};
            while (!stop.stop_requested()) {
                const auto now = Clock::now();
                const unsigned long errs_before = x11::error_count();
                XWindowAttributes attrs{};
                if (!XGetWindowAttributes(d, root, &attrs) || x11::error_count() != errs_before ||
                    attrs.width < 16 || attrs.height < 16) {
                    std::this_thread::sleep_for(backoff);
                    backoff = std::min(backoff * 2, std::chrono::milliseconds(100));
                    continue;
                }
                const auto w = static_cast<unsigned>(attrs.width);
                const auto h = static_cast<unsigned>(attrs.height);
                const auto scale = std::min({1.0, 1920.0 / w, 1080.0 / h});
                raw.width = static_cast<unsigned>(w * scale) & ~1u;
                raw.height = static_cast<unsigned>(h * scale) & ~1u;
                if (raw.width < 16 || raw.height < 16) {
                    std::this_thread::sleep_for(backoff);
                    backoff = std::min(backoff * 2, std::chrono::milliseconds(100));
                    continue;
                }
                raw.pts_us = static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count());

                XImage* image = nullptr;
                auto destroy = [](XImage* img) { XDestroyImage(img); };
                std::unique_ptr<XImage, decltype(destroy)> fallback_image(nullptr, destroy);

                if (use_shm && shm.ensure(d, w, h)) {
                    const unsigned long shm_errs = x11::error_count();
                    const Bool got = XShmGetImage(d, root, shm.image, 0, 0, AllPlanes);
                    XSync(d, False);
                    if (got && x11::error_count() == shm_errs) {
                        image = shm.image;
                    } else {
                        shm.reset();
                        use_shm = false;
                    }
                } else if (use_shm) {
                    use_shm = false;
                }

                if (image == nullptr) {
                    const unsigned long get_errs = x11::error_count();
                    fallback_image.reset(XGetImage(d, root, 0, 0, w, h, AllPlanes, ZPixmap));
                    XSync(d, False);
                    if (!fallback_image || x11::error_count() != get_errs) {
                        std::this_thread::sleep_for(backoff);
                        backoff = std::min(backoff * 2, std::chrono::milliseconds(100));
                        continue;
                    }
                    image = fallback_image.get();
                }

                if (image->bits_per_pixel != 32 || image->byte_order != LSBFirst ||
                    image->red_mask != 0xff0000 || image->blue_mask != 0xff) {
                    std::this_thread::sleep_for(backoff);
                    backoff = std::min(backoff * 2, std::chrono::milliseconds(100));
                    continue;
                }
                if (cursor) overlay_cursor(d, *image);
                raw.bgra.resize(static_cast<std::size_t>(raw.width) * raw.height * 4u);
                const int width = static_cast<int>(raw.width);
                if (libyuv::ARGBScale(reinterpret_cast<const std::uint8_t*>(image->data), image->bytes_per_line,
                    image->width, image->height, raw.bgra.data(), width * 4, width, static_cast<int>(raw.height),
                    libyuv::kFilterBilinear) != 0) {
                    std::this_thread::sleep_for(backoff);
                    backoff = std::min(backoff * 2, std::chrono::milliseconds(100));
                    continue;
                }
                fallback_image.reset();
                backoff = std::chrono::milliseconds(10);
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
