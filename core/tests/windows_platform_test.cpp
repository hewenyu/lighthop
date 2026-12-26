#include "lighthop/clipboard_sync.hpp"
#include "lighthop/input_ledger.hpp"
#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>

#include <cstdio>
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

    // 2. Negative Case 2: Default -> Winlogon desktop switch releases held keys, increments generation, and blocks clipboard.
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

    // 3. Negative Case 3: Simulated DXGI_ERROR_ACCESS_LOST triggers clean rebuild state transition.
    {
        std::uint64_t rebuilds = 0;
        CHECK(platform::win_test_dxgi_access_lost_transition(rebuilds));
        CHECK(rebuilds == 1u);
    }

    std::puts("windows_platform_test: ok");
    return 0;
}
