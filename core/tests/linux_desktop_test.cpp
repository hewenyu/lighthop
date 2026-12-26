#include "lighthop/platform.hpp"

#include <X11/Xlib.h>
#include <X11/keysym.h>

#include <chrono>
#include <cstdio>
#include <future>
#include <thread>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "failed line %d: %s\n", __LINE__, #expr); return 1; } } while (0)

using namespace lighthop;

int main() {
    auto* d = XOpenDisplay(nullptr);
    CHECK(d);
    const auto root = DefaultRootWindow(d);
    CHECK(DisplayWidth(d, DefaultScreen(d)) == 640 && DisplayHeight(d, DefaultScreen(d)) == 400);
    const auto w = XCreateSimpleWindow(d, root, 0, 0, 640, 400, 0, 0, 0xff0000);
    XSelectInput(d, w, ButtonPressMask | ButtonReleaseMask | KeyPressMask | KeyReleaseMask);
    XMapRaised(d, w);
    XSetInputFocus(d, w, RevertToParent, CurrentTime);
    XSync(d, False);

    std::promise<platform::VideoFrameRaw> first;
    auto frame = first.get_future();
    auto capture = platform::create_platform_screen_capturer();
    CHECK(capture->check_permissions().screen_capture_ok);
    auto displays = capture->list_displays();
    CHECK(!displays.empty() && displays[0].width == 640 && displays[0].height == 400);
    CHECK(capture->start(displays[0].id, 15, [&first, sent = false](const auto& raw) mutable {
        if (!sent) first.set_value(raw);
        sent = true;
    }) == LH_OK);
    CHECK(frame.wait_for(std::chrono::seconds(3)) == std::future_status::ready);
    capture->stop();
    const auto raw = frame.get();
    CHECK(raw.bgra.size() == 640 * 400 * 4 && raw.bgra[2] == 255 && raw.bgra[0] == 0);

    auto encoder = platform::create_platform_video_encoder();
    CHECK(encoder->configure(av::VideoCodec::H264_420, 640, 400, 1500000, 15) == LH_OK);
    av::VideoFrame encoded{};
    CHECK(encoder->encode(raw, true, encoded) == LH_OK && encoded.keyframe);
    CHECK(encoded.bitstream.size() > 4 && encoded.bitstream[0] == 0 && encoded.bitstream[1] == 0);
    auto decoder = platform::create_platform_video_decoder();
    CHECK(decoder->configure(av::VideoCodec::H264_420) == LH_OK);
    platform::VideoFrameRaw decoded;
    CHECK(decoder->decode(encoded, decoded) == LH_OK);
    CHECK(decoded.width == raw.width && decoded.height == raw.height);
    CHECK(decoded.bgra.size() == raw.bgra.size() && decoded.bgra[2] > 240 && decoded.bgra[0] < 15);

    auto input = platform::create_platform_input_injector();
    CHECK(input->check_permissions().accessibility_ok);
    CHECK(input->inject_mouse_motion(0, 0, true, 32768, 32768) == LH_OK);
    CHECK(input->inject_mouse_button(lighthop::input::kMouseLeft, true) == LH_OK);
    CHECK(input->inject_mouse_button(lighthop::input::kMouseLeft, false) == LH_OK);
    CHECK(input->inject_key(0x29, true) == LH_OK && input->inject_key(0x29, false) == LH_OK);
    XEvent event{};
    for (int i = 0; i < 100 && XPending(d) < 4; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    CHECK(XCheckWindowEvent(d, w, ButtonPressMask, &event));
    CHECK(event.xbutton.button == Button1 && event.xbutton.x == 320 && event.xbutton.y == 200);
    CHECK(XCheckWindowEvent(d, w, ButtonReleaseMask, &event));
    CHECK(XCheckWindowEvent(d, w, KeyPressMask, &event));
    CHECK(event.xkey.keycode == XKeysymToKeycode(d, XK_Escape));
    CHECK(XCheckWindowEvent(d, w, KeyReleaseMask, &event));
    XDestroyWindow(d, w);
    XCloseDisplay(d);
    std::puts("linux_desktop_test: ok");
    return 0;
}
