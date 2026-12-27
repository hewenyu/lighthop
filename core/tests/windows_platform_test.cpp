#include "desktop_stream.hpp"
#include "lighthop/clipboard_sync.hpp"
#include "lighthop/crypto.hpp"
#include "lighthop/e2ee.hpp"
#include "lighthop/input_ledger.hpp"
#include "lighthop/keystore.hpp"
#include "lighthop/platform.hpp"
#include "lighthop/transport.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>

#include <array>
#include <cmath>
#include <cstdio>
#include <cstdlib>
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
HANDLE win_create_protected_agent_pipe(const wchar_t* pipe_name, const wchar_t* sddl) noexcept;
bool win_test_dxgi_access_lost_transition(std::uint64_t& out_rebuilds) noexcept;
}

using namespace lighthop;

namespace {

struct Sink final : public input::IInputSink {
    std::vector<std::pair<std::uint16_t, bool>> keys;
    std::vector<std::pair<std::uint8_t, bool>> btns;
    void on_key(std::uint16_t h, bool p) override { keys.emplace_back(h, p); }
    void on_mouse_button(std::uint8_t b, bool p) override { btns.emplace_back(b, p); }
};

platform::VideoFrameRaw make_quadrant_frame(std::uint32_t w, std::uint32_t h, std::uint64_t pts_us, std::uint8_t accent_shift) {
    platform::VideoFrameRaw f{};
    f.width = w;
    f.height = h;
    f.pts_us = pts_us;
    f.bgra.resize(static_cast<std::size_t>(w) * h * 4u);
    for (std::uint32_t y = 0u; y < h; ++y) {
        for (std::uint32_t x = 0u; x < w; ++x) {
            std::uint8_t r = 33u;
            std::uint8_t g = 163u;
            std::uint8_t b = 101u;
            if (x >= w / 2u && y < h / 2u) {
                r = 217u; g = 51u; b = 77u;
            } else if (x < w / 2u && y >= h / 2u) {
                r = 32u; g = 92u; b = 238u;
            } else if (x >= w / 2u && y >= h / 2u) {
                r = static_cast<std::uint8_t>(240u - accent_shift);
                g = static_cast<std::uint8_t>(240u - accent_shift);
                b = static_cast<std::uint8_t>(240u - accent_shift);
            }
            const std::size_t off = (static_cast<std::size_t>(y) * w + x) * 4u;
            f.bgra[off] = b;
            f.bgra[off + 1u] = g;
            f.bgra[off + 2u] = r;
            f.bgra[off + 3u] = 255u;
        }
    }
    return f;
}

bool near_rgb(const platform::VideoFrameRaw& f, std::uint32_t x, std::uint32_t y, int r, int g, int b, int tol) {
    const std::size_t off = (static_cast<std::size_t>(y) * f.width + x) * 4u;
    return std::abs(static_cast<int>(f.bgra[off + 2u]) - r) < tol
        && std::abs(static_cast<int>(f.bgra[off + 1u]) - g) < tol
        && std::abs(static_cast<int>(f.bgra[off]) - b) < tol;
}

}

int main() {
    {
        std::wstring pipe_name = L"\\\\.\\pipe\\lighthop-agent-test-" + std::to_wstring(::GetCurrentProcessId());
        HANDLE pipe = platform::win_create_protected_agent_pipe(pipe_name.c_str(), L"D:P(A;;GA;;;SY)(A;;GA;;;OW)");
        CHECK(pipe != INVALID_HANDLE_VALUE);

        HANDLE ok_client = ::CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        CHECK(ok_client != INVALID_HANDLE_VALUE);
        ::CloseHandle(ok_client);
        ::CloseHandle(pipe);

        HANDLE pipe2 = platform::win_create_protected_agent_pipe(pipe_name.c_str(), L"D:P(A;;GA;;;SY)");
        CHECK(pipe2 != INVALID_HANDLE_VALUE);
        HANDLE proc_tok = nullptr;
        CHECK(::OpenProcessToken(::GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &proc_tok));
        DWORD ul_sz = 0;
        (void)::GetTokenInformation(proc_tok, TokenUser, nullptr, 0, &ul_sz);
        std::vector<BYTE> user_buf(ul_sz);
        SID_AND_ATTRIBUTES disable_sids[1]{};
        DWORD disable_cnt = 0;
        if (ul_sz > 0 && ::GetTokenInformation(proc_tok, TokenUser, user_buf.data(), ul_sz, &ul_sz)) {
            auto* tu = reinterpret_cast<TOKEN_USER*>(user_buf.data());
            disable_sids[0].Sid = tu->User.Sid;
            disable_cnt = 1;
        }
        HANDLE restricted = nullptr;
        const BOOL ok_r = ::CreateRestrictedToken(proc_tok, DISABLE_MAX_PRIVILEGE, disable_cnt, disable_sids, 0, nullptr, 0, nullptr, &restricted);
        CHECK(ok_r);
        CHECK(::ImpersonateLoggedOnUser(restricted));
        HANDLE bad = ::CreateFileW(pipe_name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        const DWORD err = ::GetLastError();
        (void)::RevertToSelf();
        ::CloseHandle(restricted);
        ::CloseHandle(proc_tok);
        ::CloseHandle(pipe2);
        CHECK(bad == INVALID_HANDLE_VALUE);
        CHECK(err == ERROR_ACCESS_DENIED);
    }

    {
        input::AntiStuckKeyLedger ledger;
        clipboard::ClipboardSyncEngine clip;
        Sink sink;
        const std::uint32_t gen1 = ledger.desktop_generation();
        CHECK(ledger.apply_key({input::kHidLShift, true, input::kModLShift, gen1}, 100u, sink));
        CHECK(ledger.apply_key({0x1A, true, input::kModLShift, gen1}, 200u, sink));
        CHECK(ledger.apply_mouse_button({input::kMouseLeft, true, gen1}, 300u, sink));
        CHECK(!ledger.empty());

        ledger.on_desktop_switch(sink);
        clip.set_secure_desktop(true);
        CHECK(ledger.empty());
        CHECK(ledger.desktop_generation() == gen1 + 1u);
        CHECK(!ledger.apply_key({0x1A, true, 0u, gen1}, 400u, sink));
        std::vector<clipboard::OutgoingChunk> chunks;
        CHECK(clip.prepare_outbound("secret-on-uac", 1u, false, chunks) == clipboard::SyncStatus::SkippedSecureDesktop);
    }

    {
        std::uint64_t rebuilds = 0;
        CHECK(platform::win_test_dxgi_access_lost_transition(rebuilds));
        CHECK(rebuilds == 1u);
    }

    platform::VideoFrameRaw decoded_sample{};
    av::VideoFrame encoded_keyframe{};
    {
        auto enc = platform::create_platform_video_encoder();
        auto dec = platform::create_platform_video_decoder();
        CHECK(enc && dec);
        CHECK(enc->configure(av::VideoCodec::H264_420, 640u, 360u, 2000000u, 30u) == LH_OK);
        CHECK(dec->configure(av::VideoCodec::H264_420) == LH_OK);

        av::VideoFrame bad{};
        bad.codec = av::VideoCodec::H264_420;
        bad.bitstream = {0x12u, 0x34u, 0x56u, 0x78u, 0x9Au};
        platform::VideoFrameRaw bad_out{};
        CHECK(dec->decode(bad, bad_out) != LH_OK);

        const auto src1 = make_quadrant_frame(640u, 360u, 10000u, 0u);
        CHECK(enc->encode(src1, true, encoded_keyframe) == LH_OK);
        CHECK(encoded_keyframe.keyframe);
        CHECK(encoded_keyframe.bitstream.size() > 8u);
        CHECK(encoded_keyframe.bitstream[0] == 0u && encoded_keyframe.bitstream[1] == 0u);

        CHECK(dec->decode(encoded_keyframe, decoded_sample) == LH_OK);
        CHECK(decoded_sample.width == 640u && decoded_sample.height == 360u);
        CHECK(decoded_sample.bgra.size() == 640u * 360u * 4u);
        CHECK(near_rgb(decoded_sample, 80u, 80u, 33, 163, 101, 20));
        CHECK(near_rgb(decoded_sample, 480u, 80u, 217, 51, 77, 20));
        CHECK(near_rgb(decoded_sample, 80u, 270u, 32, 92, 238, 20));
        CHECK(near_rgb(decoded_sample, 480u, 270u, 240, 240, 240, 20));

        CHECK(enc->update_bitrate(3000000u) == LH_OK);
        const auto src2 = make_quadrant_frame(640u, 360u, 43333u, 40u);
        av::VideoFrame delta{};
        CHECK(enc->encode(src2, false, delta) == LH_OK);
        CHECK(delta.frame_id > encoded_keyframe.frame_id && !delta.bitstream.empty());
        platform::VideoFrameRaw dec2{};
        CHECK(dec->decode(delta, dec2) == LH_OK);
        CHECK(dec2.width == 640u && dec2.height == 360u);
        CHECK(near_rgb(dec2, 480u, 270u, 200, 200, 200, 25));

        const auto src3 = make_quadrant_frame(640u, 360u, 76666u, 0u);
        av::VideoFrame forced{};
        CHECK(enc->encode(src3, true, forced) == LH_OK);
        CHECK(forced.keyframe && !forced.bitstream.empty());
        platform::VideoFrameRaw dec3{};
        CHECK(dec->decode(forced, dec3) == LH_OK);
        CHECK(near_rgb(dec3, 80u, 80u, 33, 163, 101, 20));
    }

    {
        auto viewer = platform::create_viewer_window();
        CHECK(viewer != nullptr);
        CHECK(viewer->open("Lighthop WinViewer Test", 640u, 360u) == LH_OK);
        CHECK(viewer->present(decoded_sample) == LH_OK);

        HWND hwnd = ::FindWindowW(L"LighthopSessionWindow", L"Lighthop WinViewer Test");
        CHECK(hwnd != nullptr);

        RECT crc{};
        CHECK(::GetClientRect(hwnd, &crc));
        const int cw = crc.right - crc.left;
        const int ch = crc.bottom - crc.top;
        CHECK(cw > 0 && ch > 0);
        HDC mdc = ::CreateCompatibleDC(nullptr);
        BITMAPINFO bmi{};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = cw;
        bmi.bmiHeader.biHeight = -ch;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void* bits = nullptr;
        HBITMAP dib = ::CreateDIBSection(nullptr, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0u);
        CHECK(mdc && dib && bits);
        HGDIOBJ old = ::SelectObject(mdc, dib);
        (void)::SendMessageW(hwnd, WM_PRINTCLIENT, reinterpret_cast<WPARAM>(mdc), PRF_CLIENT);
        const auto* px = static_cast<const std::uint8_t*>(bits);
        const int sample_x = cw / 8;
        const int sample_y = ch / 4;
        const std::size_t off = (static_cast<std::size_t>(sample_y) * static_cast<std::size_t>(cw) + static_cast<std::size_t>(sample_x)) * 4u;
        CHECK(std::abs(static_cast<int>(px[off + 2u]) - 33) < 22);
        CHECK(std::abs(static_cast<int>(px[off + 1u]) - 163) < 22);
        CHECK(std::abs(static_cast<int>(px[off]) - 101) < 22);
        (void)::SelectObject(mdc, old);
        (void)::DeleteObject(dib);
        (void)::DeleteDC(mdc);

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

        (void)::PostMessageW(hwnd, WM_SETFOCUS, 0u, 0);
        const LPARAM mid_lp = MAKELPARAM(cw / 2, ch / 2);
        (void)::PostMessageW(hwnd, WM_MOUSEMOVE, 0u, mid_lp);
        (void)::PostMessageW(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, mid_lp);
        (void)::PostMessageW(hwnd, WM_LBUTTONUP, 0u, mid_lp);
        (void)::PostMessageW(hwnd, WM_MOUSEWHEEL, MAKEWPARAM(0, WHEEL_DELTA), 0);
        (void)::PostMessageW(hwnd, WM_KEYDOWN, 'C', static_cast<LPARAM>(0x2Eu << 16));
        (void)::PostMessageW(hwnd, WM_KEYUP, 'C', static_cast<LPARAM>((0x2Eu << 16) | (1u << 31)));
        CHECK(viewer->process_events(vi));
        CHECK(ptr_events.size() >= 4u);
        CHECK(key_events.size() == 2u && key_events[0].hid_usage == 6u && key_events[0].pressed && !key_events[1].pressed);

        CHECK(viewer->set_relative_mouse_lock(true) == LH_OK);
        (void)::PostMessageW(hwnd, WM_KEYDOWN, VK_ESCAPE, static_cast<LPARAM>(0x01u << 16));
        (void)::PostMessageW(hwnd, WM_KEYUP, VK_ESCAPE, static_cast<LPARAM>((0x01u << 16) | (1u << 31)));
        CHECK(viewer->process_events(vi));
        CHECK(unlocks == 1 && resets >= 1);

        const int resets_before_blur = resets;
        (void)::PostMessageW(hwnd, WM_KILLFOCUS, 0u, 0);
        CHECK(viewer->process_events(vi));
        CHECK(resets > resets_before_blur);

        (void)::PostMessageW(hwnd, WM_CLOSE, 0u, 0);
        CHECK(!viewer->process_events(vi));
        viewer->close();
    }

    {
        CHECK(crypto::ensure_initialized());
        const auto ks_dir = std::filesystem::temp_directory_path() / ("lighthop-wintest-" + crypto::random_hex(6));
        crypto::SealedFileKeyStore ks(ks_dir.string(), false);
        crypto::Ed25519KeyPair ctrl_id{};
        crypto::Ed25519KeyPair host_id{};
        CHECK(ks.load_or_create_device_identity("ctrl", ctrl_id) == LH_OK);
        CHECK(ks.load_or_create_device_identity("host", host_id) == LH_OK);

        std::array<std::uint8_t, 16> sid{};
        CHECK(crypto::random_bytes(sid.data(), sid.size()));
        sid[0] |= 1u;
        e2ee::SessionContext ctx{sid, "u1", "ctrl-win", "host-win", "https://lighthop.test"};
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

    std::puts("windows_platform_test: ok");
    return 0;
}
