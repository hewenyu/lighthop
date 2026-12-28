#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

std::wstring random_hex(std::size_t bytes) {
    std::vector<std::uint8_t> raw(bytes, 0u);
    if (::BCryptGenRandom(nullptr, raw.data(), static_cast<ULONG>(raw.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        const auto ticks = static_cast<std::uint64_t>(::GetTickCount64()) ^ (static_cast<std::uint64_t>(::GetCurrentProcessId()) << 32);
        for (std::size_t i = 0; i < bytes; ++i) {
            raw[i] = static_cast<std::uint8_t>((ticks >> ((i % 8u) * 8u)) ^ (i * 37u));
        }
    }
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    std::wstring out;
    out.reserve(bytes * 2u);
    for (std::uint8_t b : raw) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::wstring executable_dir() {
    std::wstring buf(MAX_PATH, L'\0');
    while (true) {
        const DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0u) return L".";
        if (len < buf.size() - 1u) {
            buf.resize(len);
            break;
        }
        buf.resize(buf.size() * 2u);
    }
    const auto slash = buf.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : buf.substr(0u, slash);
}

bool file_exists(const std::wstring& path) {
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0u;
}

std::wstring resolve_bundled_exe(const std::wstring& dir, const std::wstring& name, std::wstring& out_dir) {
    const std::wstring runtime_dir = dir + L"\\runtime";
    const std::wstring in_runtime = runtime_dir + L"\\" + name;
    if (file_exists(in_runtime)) {
        out_dir = runtime_dir;
        return in_runtime;
    }
    out_dir = dir;
    return dir + L"\\" + name;
}

bool create_private_runtime_dir(std::wstring& out_dir) {
    wchar_t temp_root[MAX_PATH + 1]{};
    const DWORD n = ::GetTempPathW(MAX_PATH, temp_root);
    if (n == 0u || n > MAX_PATH) return false;

    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD len = 0u;
    (void)::GetTokenInformation(token, TokenUser, nullptr, 0u, &len);
    std::vector<std::uint8_t> tok_buf(len);
    if (len == 0u || !::GetTokenInformation(token, TokenUser, tok_buf.data(), len, &len)) {
        ::CloseHandle(token);
        return false;
    }
    ::CloseHandle(token);

    auto* user = reinterpret_cast<TOKEN_USER*>(tok_buf.data());
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = GENERIC_ALL;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(user->User.Sid);

    PACL dacl = nullptr;
    if (::SetEntriesInAclW(1u, &ea, nullptr, &dacl) != ERROR_SUCCESS || !dacl) return false;

    SECURITY_DESCRIPTOR sd{};
    const bool sd_ok = ::InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) != FALSE
        && ::SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE) != FALSE
        && ::SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) != FALSE;
    if (!sd_ok) {
        ::LocalFree(dacl);
        return false;
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = &sd;
    sa.bInheritHandle = FALSE;

    for (int attempt = 0; attempt < 16; ++attempt) {
        std::wstring cand = std::wstring(temp_root) + L"lighthop-" + random_hex(8u);
        if (::CreateDirectoryW(cand.c_str(), &sa)) {
            ::LocalFree(dacl);
            out_dir = std::move(cand);
            return true;
        }
    }
    ::LocalFree(dacl);
    return false;
}

bool read_file_utf16_from_utf8(const std::wstring& path, std::wstring& out) {
    HANDLE f = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!::GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 65536) {
        ::CloseHandle(f);
        return false;
    }
    std::string raw(static_cast<std::size_t>(sz.QuadPart), '\0');
    DWORD got = 0u;
    const BOOL ok = ::ReadFile(f, raw.data(), static_cast<DWORD>(raw.size()), &got, nullptr);
    ::CloseHandle(f);
    if (!ok || got == 0u) return false;
    raw.resize(got);
    while (!raw.empty() && (raw.back() == '\r' || raw.back() == '\n')) raw.pop_back();
    if (raw.empty()) return false;
    const int needed = ::MultiByteToWideChar(CP_UTF8, 0, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
    if (needed <= 0) return false;
    out.assign(static_cast<std::size_t>(needed), L'\0');
    (void)::MultiByteToWideChar(CP_UTF8, 0, raw.data(), static_cast<int>(raw.size()), out.data(), needed);
    return true;
}

bool wait_for_ready_line(HANDLE stdout_read, HANDLE proc_handle, const std::wstring& endpoint_path, std::wstring& out_endpoint) {
    std::string line;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < deadline) {
        DWORD avail = 0u;
        if (::PeekNamedPipe(stdout_read, nullptr, 0u, nullptr, &avail, nullptr) && avail > 0u) {
            char buf[256];
            DWORD got = 0u;
            if (::ReadFile(stdout_read, buf, std::min<DWORD>(avail, sizeof(buf)), &got, nullptr) && got > 0u) {
                line.append(buf, got);
                const auto nl = line.find('\n');
                if (nl != std::string::npos) {
                    if (line.rfind("READY ", 0) == 0 && read_file_utf16_from_utf8(endpoint_path, out_endpoint)) {
                        return true;
                    }
                    return false;
                }
            }
        }
        if (::WaitForSingleObject(proc_handle, 25u) == WAIT_OBJECT_0) return false;
    }
    return false;
}

}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR cmd_line, int) {
    const std::wstring dir = executable_dir();
    std::wstring daemon_dir;
    std::wstring ui_dir;
    const std::wstring daemon_exe = resolve_bundled_exe(dir, L"lighthop_ipc_daemon.exe", daemon_dir);
    const std::wstring ui_exe = resolve_bundled_exe(dir, L"lighthop-ui.exe", ui_dir);

    std::wstring runtime_dir;
    if (!create_private_runtime_dir(runtime_dir)) return 1;
    const std::wstring endpoint_path = runtime_dir + L"\\endpoint.json";

    auto cleanup_runtime = [&]() {
        (void)::DeleteFileW(endpoint_path.c_str());
        (void)::RemoveDirectoryW(runtime_dir.c_str());
    };

    HANDLE job = ::CreateJobObjectW(nullptr, nullptr);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        (void)::SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
    }

    SECURITY_ATTRIBUTES pipe_sa{};
    pipe_sa.nLength = sizeof(pipe_sa);
    pipe_sa.bInheritHandle = TRUE;

    HANDLE stdin_read = nullptr;
    HANDLE stdin_write = nullptr;
    HANDLE stdout_read = nullptr;
    HANDLE stdout_write = nullptr;
    if (!::CreatePipe(&stdin_read, &stdin_write, &pipe_sa, 0u) ||
        !::CreatePipe(&stdout_read, &stdout_write, &pipe_sa, 0u)) {
        if (job) ::CloseHandle(job);
        cleanup_runtime();
        return 1;
    }
    (void)::SetHandleInformation(stdin_write, HANDLE_FLAG_INHERIT, 0u);
    (void)::SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0u);

    std::wstring daemon_cmd = L"\"" + daemon_exe + L"\" --endpoint-file \"" + endpoint_path + L"\" --until-stdin-closes";
    HANDLE stderr_handle = ::GetStdHandle(STD_ERROR_HANDLE);
    HANDLE nul_handle = INVALID_HANDLE_VALUE;
    if (stderr_handle == nullptr || stderr_handle == INVALID_HANDLE_VALUE) {
        nul_handle = ::CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            &pipe_sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (nul_handle != INVALID_HANDLE_VALUE) stderr_handle = nul_handle;
    }
    STARTUPINFOW dsi{};
    dsi.cb = sizeof(dsi);
    dsi.dwFlags = STARTF_USESTDHANDLES;
    dsi.hStdInput = stdin_read;
    dsi.hStdOutput = stdout_write;
    dsi.hStdError = (stderr_handle != INVALID_HANDLE_VALUE) ? stderr_handle : nullptr;
    PROCESS_INFORMATION dpi{};
    const BOOL d_ok = ::CreateProcessW(
        daemon_exe.c_str(),
        daemon_cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW | CREATE_SUSPENDED,
        nullptr,
        daemon_dir.c_str(),
        &dsi,
        &dpi);
    ::CloseHandle(stdin_read);
    ::CloseHandle(stdout_write);
    if (nul_handle != INVALID_HANDLE_VALUE) ::CloseHandle(nul_handle);
    if (!d_ok) {
        ::CloseHandle(stdin_write);
        ::CloseHandle(stdout_read);
        if (job) ::CloseHandle(job);
        cleanup_runtime();
        return 1;
    }
    if (job) (void)::AssignProcessToJobObject(job, dpi.hProcess);
    (void)::ResumeThread(dpi.hThread);

    std::wstring endpoint_json;
    const bool ready = wait_for_ready_line(stdout_read, dpi.hProcess, endpoint_path, endpoint_json);
    ::CloseHandle(stdout_read);
    if (!ready) {
        ::CloseHandle(stdin_write);
        if (::WaitForSingleObject(dpi.hProcess, 3000u) != WAIT_OBJECT_0) {
            (void)::TerminateProcess(dpi.hProcess, 1u);
            (void)::WaitForSingleObject(dpi.hProcess, 1000u);
        }
        ::CloseHandle(dpi.hThread);
        ::CloseHandle(dpi.hProcess);
        if (job) ::CloseHandle(job);
        cleanup_runtime();
        return 1;
    }

    (void)::SetEnvironmentVariableW(L"LH_ENDPOINT", endpoint_json.c_str());
    std::wstring ui_cmd = L"\"" + ui_exe + L"\"";
    if (cmd_line && cmd_line[0] != L'\0') {
        ui_cmd.push_back(L' ');
        ui_cmd.append(cmd_line);
    }
    STARTUPINFOW usi{};
    usi.cb = sizeof(usi);
    PROCESS_INFORMATION upi{};
    const BOOL u_ok = ::CreateProcessW(
        ui_exe.c_str(),
        ui_cmd.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_SUSPENDED,
        nullptr,
        ui_dir.c_str(),
        &usi,
        &upi);
    if (!u_ok) {
        ::CloseHandle(stdin_write);
        if (::WaitForSingleObject(dpi.hProcess, 3000u) != WAIT_OBJECT_0) {
            (void)::TerminateProcess(dpi.hProcess, 1u);
            (void)::WaitForSingleObject(dpi.hProcess, 1000u);
        }
        ::CloseHandle(dpi.hThread);
        ::CloseHandle(dpi.hProcess);
        if (job) ::CloseHandle(job);
        cleanup_runtime();
        return 1;
    }
    if (job) (void)::AssignProcessToJobObject(job, upi.hProcess);
    (void)::ResumeThread(upi.hThread);

    HANDLE handles[2]{upi.hProcess, dpi.hProcess};
    const DWORD waited = ::WaitForMultipleObjects(2u, handles, FALSE, INFINITE);

    DWORD exit_code = 0u;
    if (waited == WAIT_OBJECT_0) {
        (void)::GetExitCodeProcess(upi.hProcess, &exit_code);
    } else if (waited == WAIT_OBJECT_0 + 1u) {
        (void)::GetExitCodeProcess(dpi.hProcess, &exit_code);
        (void)::TerminateProcess(upi.hProcess, 0u);
        (void)::WaitForSingleObject(upi.hProcess, 3000u);
    }

    ::CloseHandle(stdin_write);
    if (::WaitForSingleObject(dpi.hProcess, 3000u) != WAIT_OBJECT_0) {
        (void)::TerminateProcess(dpi.hProcess, 0u);
        (void)::WaitForSingleObject(dpi.hProcess, 1000u);
    }

    ::CloseHandle(upi.hThread);
    ::CloseHandle(upi.hProcess);
    ::CloseHandle(dpi.hThread);
    ::CloseHandle(dpi.hProcess);
    if (job) ::CloseHandle(job);
    cleanup_runtime();
    return static_cast<int>(exit_code);
}
