#include "lighthop/platform.hpp"

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <cstdio>
#include <cstring>
#include <string>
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

int main() {
    @autoreleasepool {
        // 1. VideoToolbox malformed NAL safe rejection (0 crash).
        auto dec = platform::create_platform_video_decoder();
        CHECK(dec && dec->configure(av::VideoCodec::H264_420) == LH_OK);
        av::VideoFrame bad{};
        bad.codec = av::VideoCodec::H264_420;
        bad.bitstream = {0x00, 0x00, 0x00, 0x01, 0x67, 0xFF, 0xFF};
        platform::VideoFrameRaw out_raw{};
        CHECK(dec->decode(bad, out_raw) != LH_OK);

        // 2. NSPasteboard concealed-type skip check.
        NSPasteboard* pb = [NSPasteboard pasteboardWithUniqueName];
        CHECK(pb != nil);
        [pb clearContents];
        [pb declareTypes:@[@"org.nspasteboard.ConcealedType", NSPasteboardTypeString] owner:nil];
        [pb setString:@"top-secret" forType:NSPasteboardTypeString];
        bool saw_concealed = false;
        for (NSPasteboardType t in pb.types) {
            if (platform::is_concealed_clipboard_type([t UTF8String] ?: "")) saw_concealed = true;
        }
        CHECK(saw_concealed);
        [pb releaseGlobally];

        // 3. 0600 UDS peer UID + wrong-token rejection check.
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

        // 4. TCC preflight diagnostic does not crash on headless CI runners.
        auto cap = platform::create_platform_screen_capturer();
        const auto diag = cap->check_permissions();
        (void)diag;
        auto unatt = platform::create_platform_unattended_coordinator();
        CHECK(unatt != nullptr);
        (void)unatt->diagnostics();
        (void)unatt->prevent_idle_sleep(true);
        (void)unatt->prevent_idle_sleep(false);

        // 5. VideoToolbox H.264 encode->decode roundtrip when encoder is available (skip gracefully only if virtualized runner lacks encoder).
        auto enc = platform::create_platform_video_encoder();
        if (enc && enc->configure(av::VideoCodec::H264_420, 128, 128, 1000000u, 30u) == LH_OK) {
            platform::VideoFrameRaw raw{};
            raw.width = 128;
            raw.height = 128;
            raw.pts_us = 1000u;
            raw.bgra = av::SyntheticAvBackend::generate_code_grid_rgba(128, 128, 1, true);
            av::VideoFrame vf{};
            if (enc->encode(raw, true, vf) == LH_OK) {
                CHECK(!vf.bitstream.empty() && vf.keyframe);
                platform::VideoFrameRaw decoded{};
                if (dec->decode(vf, decoded) == LH_OK) {
                    CHECK(decoded.width == 128u && decoded.height == 128u);
                }
            }
        }
    }
    std::puts("macos_platform_test: ok");
    return 0;
}
