#include "lighthop/platform.hpp"

#include <X11/Xatom.h>
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <future>
#include <string>
#include <thread>
#include <vector>

#define CHECK(expr) do { if (!(expr)) { std::fprintf(stderr, "failed line %d: %s\n", __LINE__, #expr); return 1; } } while (0)

using namespace lighthop;

namespace {

Window find_window_by_title(Display* d, Window root, const std::string& title) {
    Window out_root = 0;
    Window parent = 0;
    Window* children = nullptr;
    unsigned count = 0;
    if (!XQueryTree(d, root, &out_root, &parent, &children, &count) || !children) {
        return 0;
    }
    Window found = 0;
    for (unsigned i = 0; i < count; ++i) {
        char* name = nullptr;
        if (XFetchName(d, children[i], &name) && name != nullptr) {
            if (title == name) found = children[i];
            XFree(name);
            if (found) break;
        }
    }
    XFree(children);
    return found;
}

platform::VideoFrameRaw make_split_frame(std::uint32_t w, std::uint32_t h) {
    platform::VideoFrameRaw f{};
    f.width = w;
    f.height = h;
    f.bgra.resize(static_cast<std::size_t>(w) * h * 4u, 255u);
    for (std::uint32_t y = 0; y < h; ++y) {
        for (std::uint32_t x = 0; x < w; ++x) {
            const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
            const bool left = x < w / 2u;
            f.bgra[off] = left ? 0u : 255u;
            f.bgra[off + 1u] = 0u;
            f.bgra[off + 2u] = left ? 255u : 0u;
            f.bgra[off + 3u] = 255u;
        }
    }
    return f;
}

}

int main() {
    // 1. Capture + encoder/decoder baseline + input injection.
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

    // 2. Non-fatal X11 error handler installed by x11::connect().
    {
        XWindowAttributes bad_attrs{};
        (void)XGetWindowAttributes(d, static_cast<Window>(0x7ffffffeu), &bad_attrs);
        XSync(d, False);
    }

    // 3. OpenH264 roundtrip + update_bitrate (up/down) + 4K configure / >4K guard.
    auto encoder = platform::create_platform_video_encoder();
    CHECK(encoder->configure(av::VideoCodec::H264_420, 640, 400, 1500000, 15) == LH_OK);
    CHECK(encoder->update_bitrate(3000000) == LH_OK);
    CHECK(encoder->update_bitrate(800000) == LH_OK);
    av::VideoFrame encoded{};
    CHECK(encoder->encode(raw, true, encoded) == LH_OK && encoded.keyframe);
    CHECK(encoded.bitstream.size() > 4 && encoded.bitstream[0] == 0 && encoded.bitstream[1] == 0);
    auto decoder = platform::create_platform_video_decoder();
    CHECK(decoder->configure(av::VideoCodec::H264_420) == LH_OK);
    platform::VideoFrameRaw decoded;
    CHECK(decoder->decode(encoded, decoded) == LH_OK);
    CHECK(decoded.width == raw.width && decoded.height == raw.height);
    CHECK(decoded.bgra.size() == raw.bgra.size() && decoded.bgra[2] > 240 && decoded.bgra[0] < 15);
    {
        auto enc4k = platform::create_platform_video_encoder();
        CHECK(enc4k->configure(av::VideoCodec::H264_420, 3840, 2160, 8000000, 30) == LH_OK);
        CHECK(enc4k->configure(av::VideoCodec::H264_420, 3842, 2160, 8000000, 30) == LH_ERR_INVALID_ARG);
    }

    // 4. Input injection baseline.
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
    XSync(d, False);

    // 5. Real X11 CLIPBOARD roundtrip across two independent providers.
    {
        auto clip_a = platform::create_platform_clipboard_provider();
        auto clip_b = platform::create_platform_clipboard_provider();
        CHECK(clip_a && clip_b);
        std::uint64_t seq_w1 = 0;
        const std::string payload1 = "Lighthop-X11-\xE4\xB8\xAD\xE6\x96\x87-clip";
        CHECK(clip_a->write_text(payload1, seq_w1) == LH_OK);
        CHECK(seq_w1 > 0);
        std::string got1;
        std::uint64_t seq_r1 = 0;
        bool sensitive1 = true;
        CHECK(clip_b->read_text(got1, seq_r1, sensitive1) == LH_OK);
        CHECK(!sensitive1 && got1 == payload1 && seq_r1 > 0);

        std::uint64_t seq_w2 = 0;
        const std::string payload2 = "second-value";
        CHECK(clip_b->write_text(payload2, seq_w2) == LH_OK);
        std::string got2;
        std::uint64_t seq_r2 = 0;
        bool sensitive2 = true;
        CHECK(clip_a->read_text(got2, seq_r2, sensitive2) == LH_OK);
        CHECK(!sensitive2 && got2 == payload2 && seq_r2 != seq_w1);
    }

    // 6. X11 viewer: buttons 8/9, ConfigureNotify immediate rescale, and FocusOut unlocking_ reset.
    {
        auto viewer = platform::create_viewer_window();
        const std::string title = "Lighthop X11Viewer Test";
        CHECK(viewer->open(title, 640, 400) == LH_OK);
        const auto split = make_split_frame(640, 400);
        CHECK(viewer->present(split) == LH_OK);
        XSync(d, False);

        Window vw = 0;
        for (int i = 0; i < 50 && !vw; ++i) {
            vw = find_window_by_title(d, root, title);
            if (!vw) std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        CHECK(vw != 0);

        std::vector<lighthop::input::PointerEvent> ptrs;
        std::vector<lighthop::input::KeyEvent> keys;
        int resets = 0;
        int unlocks = 0;
        platform::ViewerInput vi{};
        vi.pointer = [&](lighthop::input::PointerEvent ev) { ptrs.push_back(ev); };
        vi.key = [&](lighthop::input::KeyEvent ev) { keys.push_back(ev); };
        vi.reset = [&]() { ++resets; };
        vi.unlock = [&]() { ++unlocks; };
        viewer->set_on_input_reset(vi.reset);

        auto send_ev = [&](XEvent& ev, long mask) {
            ev.xany.display = d;
            ev.xany.window = vw;
            (void)XSendEvent(d, vw, False, mask, &ev);
            XSync(d, False);
        };

        // Focus in and verify buttons 8/9 map to kMouseBack / kMouseFwd.
        {
            XEvent fin{};
            fin.type = FocusIn;
            send_ev(fin, FocusChangeMask);
            for (unsigned btn : {8u, 9u}) {
                XEvent down{};
                down.type = ButtonPress;
                down.xbutton.button = btn;
                down.xbutton.x = 320;
                down.xbutton.y = 200;
                send_ev(down, ButtonPressMask);
                XEvent up{};
                up.type = ButtonRelease;
                up.xbutton.button = btn;
                up.xbutton.x = 320;
                up.xbutton.y = 200;
                send_ev(up, ButtonReleaseMask);
            }
            CHECK(viewer->process_events(vi));
            bool saw_back = false;
            bool saw_fwd = false;
            for (const auto& p : ptrs) {
                if (p.action == LH_POINTER_BUTTON_DOWN && p.x == lighthop::input::kMouseBack) saw_back = true;
                if (p.action == LH_POINTER_BUTTON_DOWN && p.x == lighthop::input::kMouseFwd) saw_fwd = true;
            }
            CHECK(saw_back && saw_fwd);
        }

        // Resize to 320x200 via ConfigureNotify and check pixel at (240, 100) is blue (right half of rescaled frame).
        {
            XResizeWindow(d, vw, 320, 200);
            XSync(d, False);
            XEvent cfg{};
            cfg.type = ConfigureNotify;
            cfg.xconfigure.event = vw;
            cfg.xconfigure.window = vw;
            cfg.xconfigure.width = 320;
            cfg.xconfigure.height = 200;
            send_ev(cfg, StructureNotifyMask);
            CHECK(viewer->process_events(vi));
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            XImage* img = XGetImage(d, vw, 0, 0, 320, 200, AllPlanes, ZPixmap);
            CHECK(img != nullptr);
            const unsigned long px_right = XGetPixel(img, 240, 100);
            const unsigned long px_left = XGetPixel(img, 80, 100);
            XDestroyImage(img);
            CHECK((px_right & 0xFFu) > 200u && ((px_right >> 16) & 0xFFu) < 40u);
            CHECK(((px_left >> 16) & 0xFFu) > 200u && (px_left & 0xFFu) < 40u);
        }

        // FocusOut must reset unlocking_ so subsequent Esc KeyRelease is not swallowed.
        {
            CHECK(viewer->set_relative_mouse_lock(true) == LH_OK);
            keys.clear();
            XEvent esc_down{};
            esc_down.type = KeyPress;
            esc_down.xkey.keycode = 9;
            send_ev(esc_down, KeyPressMask);
            CHECK(viewer->process_events(vi));
            CHECK(unlocks == 1);

            XEvent fout{};
            fout.type = FocusOut;
            send_ev(fout, FocusChangeMask);
            CHECK(viewer->process_events(vi));

            keys.clear();
            XEvent esc_up{};
            esc_up.type = KeyRelease;
            esc_up.xkey.keycode = 9;
            send_ev(esc_up, KeyReleaseMask);
            CHECK(viewer->process_events(vi));
            CHECK(keys.size() == 1u && keys[0].hid_usage == 0x29u && !keys[0].pressed);
        }

        viewer->close();
    }

    XCloseDisplay(d);
    std::puts("linux_desktop_test: ok");
    return 0;
}

