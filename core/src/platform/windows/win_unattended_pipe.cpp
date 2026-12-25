#include "lighthop/platform.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>
#include <wtsapi32.h>

#include <atomic>
#include <string>

namespace lighthop::platform {

namespace {

bool query_current_input_desktop_is_secure() noexcept {
    HDESK hdesk = ::OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (!hdesk) return false;
    char name[128]{};
    DWORD needed = 0;
    const bool ok = ::GetUserObjectInformationA(hdesk, UOI_NAME, name, sizeof(name), &needed) != 0;
    ::CloseDesktop(hdesk);
    if (!ok) return false;
    return ::_stricmp(name, "Winlogon") == 0 || ::_stricmp(name, "Screen-saver") == 0;
}

class WinUnattendedCoordinator final : public IUnattendedCoordinator {
public:
    bool is_secure_desktop() const noexcept override {
        return query_current_input_desktop_is_secure();
    }

    std::uint32_t desktop_generation() const noexcept override {
        return gen_.load();
    }

    PermissionDiagnostic diagnostics() const override {
        PermissionDiagnostic d{};
        d.screen_capture_ok = true;
        d.accessibility_ok = true;
        d.message = "windows session0 coordinator active";
        return d;
    }

    lh_error_t prevent_idle_sleep(bool enable) override {
        if (enable) {
            (void)::SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
        } else {
            (void)::SetThreadExecutionState(ES_CONTINUOUS);
        }
        return LH_OK;
    }

private:
    std::atomic<std::uint32_t> gen_{1u};
};

}

HANDLE win_create_protected_agent_pipe(const wchar_t* pipe_name, const wchar_t* sddl) noexcept {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
        return INVALID_HANDLE_VALUE;
    }
    sa.lpSecurityDescriptor = sd;
    HANDLE pipe = ::CreateNamedPipeW(
        pipe_name,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1,
        65536,
        65536,
        0,
        &sa);
    ::LocalFree(sd);
    return pipe;
}

std::unique_ptr<IUnattendedCoordinator> create_platform_unattended_coordinator() {
    return std::make_unique<WinUnattendedCoordinator>();
}

}
