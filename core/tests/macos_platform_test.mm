#include "../src/desktop_stream.hpp"
#include "lighthop/crypto.hpp"
#include "lighthop/e2ee.hpp"
#include "lighthop/keystore.hpp"
#include "lighthop/platform.hpp"
#include "lighthop/transport.hpp"

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

namespace lighthop::platform {
bool macos_verify_agent_uds_peer(int fd, uid_t expected_uid) noexcept;
}

using namespace lighthop;

namespace {

platform::VideoFrameRaw make_quadrant_frame(std::uint32_t w, std::uint32_t h, std::uint64_t pts_us, std::uint8_t shift) {
    platform::VideoFrameRaw frame{};
    frame.width = w;
    frame.height = h;
    frame.pts_us = pts_us;
    frame.bgra.resize(static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4u);
    for (std::uint32_t y = 0; y < h; ++y) {
        for (std::uint32_t x = 0; x < w; ++x) {
            const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
            std::uint8_t r = 0u;
            std::uint8_t g = 0u;
            std::uint8_t b = 0u;
            if (x < w / 2u && y < h / 2u) {
                r = 33u; g = 163u; b = 101u;
            } else if (x >= w / 2u && y < h / 2u) {
                r = 217u; g = 51u; b = 77u;
            } else if (x < w / 2u && y >= h / 2u) {
                r = 32u; g = 92u; b = 238u;
            } else {
                r = static_cast<std::uint8_t>(240u - shift);
                g = static_cast<std::uint8_t>(240u - shift);
                b = static_cast<std::uint8_t>(240u - shift);
            }
            frame.bgra[off] = b;
            frame.bgra[off + 1u] = g;
            frame.bgra[off + 2u] = r;
            frame.bgra[off + 3u] = 255u;
        }
    }
    return frame;
}

bool near_rgb(const platform::VideoFrameRaw& frame, std::uint32_t x, std::uint32_t y, int r, int g, int b, int tol) {
    if (x >= frame.width || y >= frame.height) return false;
    const std::size_t off = (static_cast<std::size_t>(y) * frame.width + x) * 4u;
    if (off + 3u >= frame.bgra.size()) return false;
    return std::abs(static_cast<int>(frame.bgra[off + 2u]) - r) <= tol &&
           std::abs(static_cast<int>(frame.bgra[off + 1u]) - g) <= tol &&
           std::abs(static_cast<int>(frame.bgra[off]) - b) <= tol;
}

}

int main() {
    @autoreleasepool {
        auto dec = platform::create_platform_video_decoder();
        CHECK(dec && dec->configure(av::VideoCodec::H264_420) == LH_OK);
        av::VideoFrame bad{};
        bad.codec = av::VideoCodec::H264_420;
        bad.bitstream = {0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0xFFu, 0xFFu};
        platform::VideoFrameRaw bad_out{};
        CHECK(dec->decode(bad, bad_out) != LH_OK);

        NSPasteboard* pb = [NSPasteboard pasteboardWithUniqueName];
        CHECK(pb != nil);
        [pb clearContents];
        [pb declareTypes:@[@"org.nspasteboard.ConcealedType", NSPasteboardTypeString] owner:nil];
        [pb setString:@"top-secret" forType:NSPasteboardTypeString];
        bool saw_concealed = false;
        for (NSPasteboardType t in pb.types) {
            const char* utf8 = [t UTF8String];
            if (platform::is_concealed_clipboard_type(utf8 != nullptr ? utf8 : "")) saw_concealed = true;
        }
        CHECK(saw_concealed);
        [pb releaseGlobally];

        int fds[2]{-1, -1};
        CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
        CHECK(platform::macos_verify_agent_uds_peer(fds[0], ::geteuid()));
        CHECK(!platform::macos_verify_agent_uds_peer(fds[0], ::geteuid() + 1u));
        std::array<std::uint8_t, 32> token{};
        token.fill(0x5Au);
        std::vector<std::uint8_t> auth_pkt;
        CHECK(platform::build_unattended_auth_frame(token, "STATUS", auth_pkt));
        std::string cmd;
        auto wrong = token;
        wrong[3] ^= 0xFFu;
        CHECK(!platform::verify_unattended_auth_frame(auth_pkt, wrong, cmd));
        CHECK(platform::verify_unattended_auth_frame(auth_pkt, token, cmd) && cmd == "STATUS");
        ::close(fds[0]);
        ::close(fds[1]);

        CHECK(platform::macos_keycode_to_hid(0x08u) == 0x06u);
        CHECK(platform::macos_keycode_to_hid(0x35u) == 0x29u);
        CHECK(platform::macos_keycode_to_hid(0x36u) == 0xE7u);
        CHECK(platform::macos_keycode_to_hid(0x37u) == 0xE3u);
        CHECK(platform::macos_keycode_to_hid(0xFFFFu) == 0u);

        auto cap = platform::create_platform_screen_capturer();
        CHECK(cap != nullptr);
        (void)cap->check_permissions();
        auto unatt = platform::create_platform_unattended_coordinator();
        CHECK(unatt != nullptr);
        (void)unatt->diagnostics();
        (void)unatt->prevent_idle_sleep(true);
        (void)unatt->prevent_idle_sleep(false);

        av::VideoFrame encoded_keyframe{};
        platform::VideoFrameRaw decoded_sample{};
        {
            auto enc = platform::create_platform_video_encoder();
            CHECK(enc && enc->configure(av::VideoCodec::H264_420, 640u, 360u, 2000000u, 30u) == LH_OK);
            const auto src1 = make_quadrant_frame(640u, 360u, 10000u, 0u);
            CHECK(enc->encode(src1, true, encoded_keyframe) == LH_OK);
            CHECK(encoded_keyframe.keyframe && encoded_keyframe.bitstream.size() > 8u);
            CHECK(dec->decode(encoded_keyframe, decoded_sample) == LH_OK);
            CHECK(decoded_sample.width == 640u && decoded_sample.height == 360u);
            CHECK(near_rgb(decoded_sample, 80u, 80u, 33, 163, 101, 25));
            CHECK(near_rgb(decoded_sample, 480u, 80u, 217, 51, 77, 25));
            CHECK(near_rgb(decoded_sample, 80u, 270u, 32, 92, 238, 25));
            CHECK(near_rgb(decoded_sample, 480u, 270u, 240, 240, 240, 25));

            CHECK(enc->update_bitrate(3000000u) == LH_OK);
            const auto src2 = make_quadrant_frame(640u, 360u, 43333u, 40u);
            av::VideoFrame delta{};
            CHECK(enc->encode(src2, false, delta) == LH_OK);
            CHECK(delta.frame_id > encoded_keyframe.frame_id && !delta.bitstream.empty());
            platform::VideoFrameRaw dec2{};
            CHECK(dec->decode(delta, dec2) == LH_OK);
            CHECK(dec2.width == 640u && dec2.height == 360u);
            CHECK(near_rgb(dec2, 480u, 270u, 200, 200, 200, 30));

            const auto src3 = make_quadrant_frame(640u, 360u, 76666u, 0u);
            av::VideoFrame forced{};
            CHECK(enc->encode(src3, true, forced) == LH_OK);
            CHECK(forced.keyframe && !forced.bitstream.empty());
            platform::VideoFrameRaw dec3{};
            CHECK(dec->decode(forced, dec3) == LH_OK);
            CHECK(near_rgb(dec3, 80u, 80u, 33, 163, 101, 25));
        }

        {
            auto viewer = platform::create_viewer_window();
            CHECK(viewer != nullptr);
            CHECK(viewer->open("Lighthop MacViewer Test", 640u, 360u) == LH_OK);
            CHECK(viewer->present(decoded_sample) == LH_OK);

            NSWindow* win = nil;
            for (NSWindow* w in [NSApp windows]) {
                if ([w.title isEqualToString:@"Lighthop MacViewer Test"]) {
                    win = w;
                    break;
                }
            }
            CHECK(win != nil && win.contentView != nil);
            NSView* view = win.contentView;
            const NSSize sz = view.bounds.size;
            CHECK(sz.width > 0.0 && sz.height > 0.0);

            std::vector<input::PointerEvent> ptr_events;
            std::vector<input::KeyEvent> key_events;
            int resets = 0;
            int unlocks = 0;
            platform::ViewerInput vi{};
            vi.pointer = [&](input::PointerEvent ev) { ptr_events.push_back(ev); };
            vi.key = [&](input::KeyEvent ev) { key_events.push_back(ev); };
            vi.reset = [&]() { ++resets; };
            vi.unlock = [&]() { ++unlocks; };
            viewer->set_on_input_reset(vi.reset);

            const NSPoint mid = NSMakePoint(sz.width * 0.5, sz.height * 0.5);
            NSEvent* moveEv = [NSEvent mouseEventWithType:NSEventTypeMouseMoved
                                                 location:mid
                                            modifierFlags:0
                                                timestamp:1.0
                                             windowNumber:win.windowNumber
                                                  context:nil
                                              eventNumber:1
                                               clickCount:0
                                                 pressure:0.0f];
            NSEvent* downEv = [NSEvent mouseEventWithType:NSEventTypeLeftMouseDown
                                                 location:mid
                                            modifierFlags:0
                                                timestamp:1.1
                                             windowNumber:win.windowNumber
                                                  context:nil
                                              eventNumber:2
                                               clickCount:1
                                                 pressure:1.0f];
            NSEvent* upEv = [NSEvent mouseEventWithType:NSEventTypeLeftMouseUp
                                               location:mid
                                          modifierFlags:0
                                              timestamp:1.2
                                           windowNumber:win.windowNumber
                                                context:nil
                                            eventNumber:3
                                             clickCount:1
                                               pressure:0.0f];
            NSEvent* keyDownEv = [NSEvent keyEventWithType:NSEventTypeKeyDown
                                                  location:mid
                                             modifierFlags:0
                                                 timestamp:1.3
                                              windowNumber:win.windowNumber
                                                   context:nil
                                                characters:@"c"
                               charactersIgnoringModifiers:@"c"
                                                 isARepeat:NO
                                                   keyCode:0x08u];
            NSEvent* keyUpEv = [NSEvent keyEventWithType:NSEventTypeKeyUp
                                                location:mid
                                           modifierFlags:0
                                               timestamp:1.4
                                            windowNumber:win.windowNumber
                                                 context:nil
                                              characters:@"c"
                             charactersIgnoringModifiers:@"c"
                                               isARepeat:NO
                                                 keyCode:0x08u];
            [view mouseMoved:moveEv];
            [view mouseDown:downEv];
            [view mouseUp:upEv];
            [view keyDown:keyDownEv];
            [view keyUp:keyUpEv];
            CHECK(viewer->process_events(vi));
            CHECK(ptr_events.size() >= 3u);
            CHECK(key_events.size() == 2u && key_events[0].hid_usage == 0x06u && key_events[0].pressed && !key_events[1].pressed);

            CHECK(viewer->set_relative_mouse_lock(true) == LH_OK);
            NSEvent* escDown = [NSEvent keyEventWithType:NSEventTypeKeyDown
                                                location:mid
                                           modifierFlags:0
                                               timestamp:1.5
                                            windowNumber:win.windowNumber
                                                 context:nil
                                              characters:@"\x1B"
                             charactersIgnoringModifiers:@"\x1B"
                                               isARepeat:NO
                                                 keyCode:0x35u];
            NSEvent* escUp = [NSEvent keyEventWithType:NSEventTypeKeyUp
                                              location:mid
                                         modifierFlags:0
                                             timestamp:1.6
                                          windowNumber:win.windowNumber
                                               context:nil
                                            characters:@"\x1B"
                           charactersIgnoringModifiers:@"\x1B"
                                             isARepeat:NO
                                               keyCode:0x35u];
            [view keyDown:escDown];
            [view keyUp:escUp];
            CHECK(viewer->process_events(vi));
            CHECK(unlocks == 1 && resets >= 1);

            const int resets_before_resign = resets;
            [win.delegate windowDidResignKey:[NSNotification notificationWithName:NSWindowDidResignKeyNotification object:win]];
            CHECK(viewer->process_events(vi));
            CHECK(resets > resets_before_resign);

            CHECK(![win.delegate windowShouldClose:win]);
            CHECK(!viewer->process_events(vi));
            viewer->close();
        }

        {
            CHECK(crypto::ensure_initialized());
            const auto ks_dir = std::filesystem::temp_directory_path() / ("lighthop-mactest-" + crypto::random_hex(6));
            crypto::SealedFileKeyStore ks(ks_dir.string(), false);
            crypto::Ed25519KeyPair ctrl_id{};
            crypto::Ed25519KeyPair host_id{};
            CHECK(ks.load_or_create_device_identity("ctrl", ctrl_id) == LH_OK);
            CHECK(ks.load_or_create_device_identity("host", host_id) == LH_OK);

            std::array<std::uint8_t, 16> sid{};
            CHECK(crypto::random_bytes(sid.data(), sid.size()));
            sid[0] |= 1u;
            e2ee::SessionContext ctx{sid, "u1", "ctrl-mac", "host-mac", "https://lighthop.test"};
            e2ee::HostSessionAuthorizer auth;
            auth.preauthorize(ctx, ctrl_id.pk);

            transport::TransportConfig ccfg{};
            ccfg.role = e2ee::Role::Controller;
            transport::TransportConfig hcfg{};
            hcfg.role = e2ee::Role::Host;

            transport::TransportSession ctrl_t(ccfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, ctx, ctrl_id));
            transport::TransportSession host_t(hcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, ctx, host_id));
            CHECK(ctrl_t.open_udp() == LH_OK);
            CHECK(host_t.open_udp() == LH_OK);
            ctrl_t.set_p2p_peer("127.0.0.1", host_t.local_udp_port());
            host_t.set_p2p_peer("127.0.0.1", ctrl_t.local_udp_port());

            lh_error_t host_rc = LH_ERR_INTERNAL;
            std::thread host_hs([&]() { host_rc = host_t.perform_handshake_host(auth, 3000); });
            crypto::TofuResult tofu{};
            CHECK(ctrl_t.perform_handshake_controller(ks, tofu, 3000) == LH_OK);
            host_hs.join();
            CHECK(host_rc == LH_OK);

            VideoSink ctrl_sink;
            int delivered_frames = 0;
            ctrl_sink.set([&](const av::VideoFrame&, std::uint32_t w, std::uint32_t h) {
                if (w == 640u && h == 360u) ++delivered_frames;
            });

            DesktopStream ctrl_stream(ctrl_t, ctrl_sink, false, true);
            std::uint64_t now_us = 1000000u;
            CHECK(ctrl_stream.tick(now_us, false, false));

            bool host_got_req = false;
            for (int i = 0; i < 30 && !host_got_req; ++i) {
                (void)host_t.poll_once([&](const e2ee::DecryptedFrame& f, transport::PathKind) {
                    if (f.inner_type == e2ee::kInnerVideoRequest) host_got_req = true;
                }, 15);
            }
            CHECK(host_got_req);

            av::VideoFragmenter frag{4};
            auto packets = frag.fragment(encoded_keyframe);
            CHECK(!packets.empty());
            const std::array<std::uint8_t, 4> dims{0x02u, 0x80u, 0x01u, 0x68u};
            for (auto& p : packets) {
                p.insert(p.begin(), dims.begin(), dims.end());
                CHECK(host_t.send_app_data(e2ee::kInnerVideoFragment, p) == LH_OK);
            }

            for (int i = 0; i < 60 && delivered_frames == 0; ++i) {
                now_us += 15000u;
                (void)ctrl_t.poll_once([&](const e2ee::DecryptedFrame& f, transport::PathKind) {
                    (void)ctrl_stream.receive(f, now_us);
                }, 15);
                CHECK(ctrl_stream.tick(now_us, false, false));
            }
            CHECK(delivered_frames == 1);

            std::uint32_t fps = 0u;
            std::uint32_t kbps = 0u;
            ctrl_stream.measure(now_us, fps, kbps);
            ctrl_stream.measure(now_us + 1000000u, fps, kbps);
            CHECK(fps >= 1u && kbps > 0u);

            ctrl_t.close();
            host_t.close();
            std::error_code ec;
            std::filesystem::remove_all(ks_dir, ec);
        }
    }
    std::puts("macos_platform_test: ok");
    return 0;
}
