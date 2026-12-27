#include "ipc_server.hpp"

#include "control_runtime.hpp"
#include "engine_internal.hpp"
#include "ipc_json.hpp"
#include "lighthop/crypto.hpp"
#include "lighthop/platform.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace lighthop {

namespace {

constexpr std::size_t kBearerEntropyBytes = 32;
constexpr std::size_t kBearerHexLen = 64;
constexpr std::size_t kMaxHttpHeaderBytes = 8192;
constexpr std::size_t kMaxHttpHeaderLines = 32;
constexpr std::size_t kMaxWsMessageBytes = 65536;
constexpr std::size_t kMaxSendBufferBytes = 1024 * 1024;
constexpr std::size_t kMaxConnections = 64;
constexpr std::size_t kMaxControlRequests = 64;
constexpr auto kHandshakeTimeout = std::chrono::milliseconds(2000);
constexpr std::string_view kWsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#ifdef _WIN32
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;
#else
using NativeSocket = int;
constexpr NativeSocket kInvalidSocket = -1;
#endif

void close_socket(NativeSocket sock) noexcept {
    if (sock == kInvalidSocket) return;
#ifdef _WIN32
    ::closesocket(sock);
#else
    ::close(sock);
#endif
}

bool set_nonblocking(NativeSocket sock) noexcept {
#ifdef _WIN32
    u_long mode = 1;
    return ::ioctlsocket(sock, FIONBIO, &mode) == 0;
#else
    const int flags = ::fcntl(sock, F_GETFL, 0);
    if (flags < 0) return false;
    return ::fcntl(sock, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

void set_cloexec_and_nosigpipe(NativeSocket sock) noexcept {
#ifdef _WIN32
    (void)sock;
#else
    (void)::fcntl(sock, F_SETFD, FD_CLOEXEC);
#ifdef __APPLE__
    int one = 1;
    (void)::setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
#endif
}

void set_tcp_nodelay(NativeSocket sock) noexcept {
    int one = 1;
#ifdef _WIN32
    (void)::setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
#else
    (void)::setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#endif
}

bool last_error_would_block() noexcept {
#ifdef _WIN32
    const int err = ::WSAGetLastError();
    return err == WSAEWOULDBLOCK;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

std::ptrdiff_t socket_recv(NativeSocket sock, char* buf, std::size_t len) noexcept {
#ifdef _WIN32
    const int capped = static_cast<int>(
        std::min<std::size_t>(len, static_cast<std::size_t>(std::numeric_limits<int>::max()))
    );
    const int n = ::recv(sock, buf, capped, 0);
    return static_cast<std::ptrdiff_t>(n);
#else
    while (true) {
        const ssize_t n = ::recv(sock, buf, len, 0);
        if (n < 0 && errno == EINTR) continue;
        return static_cast<std::ptrdiff_t>(n);
    }
#endif
}

std::ptrdiff_t socket_send(NativeSocket sock, const char* buf, std::size_t len) noexcept {
#ifdef _WIN32
    const int capped = static_cast<int>(
        std::min<std::size_t>(len, static_cast<std::size_t>(std::numeric_limits<int>::max()))
    );
    const int n = ::send(sock, buf, capped, 0);
    return static_cast<std::ptrdiff_t>(n);
#else
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    while (true) {
        const ssize_t n = ::send(sock, buf, len, flags);
        if (n < 0 && errno == EINTR) continue;
        return static_cast<std::ptrdiff_t>(n);
    }
#endif
}

// RFC 3174 SHA-1 for RFC 6455 Sec-WebSocket-Accept handshake computation.
std::array<std::uint8_t, 20> sha1_digest(std::string_view input) noexcept {
    auto rotl = [](std::uint32_t v, unsigned shift) noexcept -> std::uint32_t {
        return (v << shift) | (v >> (32u - shift));
    };

    std::uint32_t h0 = 0x67452301u;
    std::uint32_t h1 = 0xEFCDAB89u;
    std::uint32_t h2 = 0x98BADCFEu;
    std::uint32_t h3 = 0x10325476u;
    std::uint32_t h4 = 0xC3D2E1F0u;

    const std::uint64_t bit_len = static_cast<std::uint64_t>(input.size()) * 8u;
    std::vector<std::uint8_t> msg(input.size() + 1u);
    if (!input.empty()) {
        std::memcpy(msg.data(), input.data(), input.size());
    }
    msg[input.size()] = 0x80u;
    while ((msg.size() % 64u) != 56u) {
        msg.push_back(0u);
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<std::uint8_t>((bit_len >> (static_cast<unsigned>(i) * 8u)) & 0xffu));
    }

    for (std::size_t chunk = 0; chunk < msg.size(); chunk += 64u) {
        std::array<std::uint32_t, 80> w{};
        for (std::size_t i = 0; i < 16u; ++i) {
            const std::size_t off = chunk + i * 4u;
            w[i] = (static_cast<std::uint32_t>(msg[off]) << 24)
                | (static_cast<std::uint32_t>(msg[off + 1u]) << 16)
                | (static_cast<std::uint32_t>(msg[off + 2u]) << 8)
                | static_cast<std::uint32_t>(msg[off + 3u]);
        }
        for (std::size_t i = 16u; i < 80u; ++i) {
            w[i] = rotl(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
        }

        std::uint32_t a = h0;
        std::uint32_t b = h1;
        std::uint32_t c = h2;
        std::uint32_t d = h3;
        std::uint32_t e = h4;

        for (std::size_t i = 0; i < 80u; ++i) {
            std::uint32_t f = 0;
            std::uint32_t k = 0;
            if (i < 20u) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999u;
            } else if (i < 40u) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            } else if (i < 60u) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            const std::uint32_t temp = rotl(a, 5u) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl(b, 30u);
            b = a;
            a = temp;
        }

        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
        h4 += e;
    }

    const std::array<std::uint32_t, 5> words{h0, h1, h2, h3, h4};
    std::array<std::uint8_t, 20> out{};
    for (std::size_t i = 0; i < words.size(); ++i) {
        out[i * 4u] = static_cast<std::uint8_t>((words[i] >> 24) & 0xffu);
        out[i * 4u + 1u] = static_cast<std::uint8_t>((words[i] >> 16) & 0xffu);
        out[i * 4u + 2u] = static_cast<std::uint8_t>((words[i] >> 8) & 0xffu);
        out[i * 4u + 3u] = static_cast<std::uint8_t>(words[i] & 0xffu);
    }
    return out;
}

std::string base64_encode(const std::uint8_t* data, std::size_t len) {
    static constexpr char kTable[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2u) / 3u) * 4u);
    for (std::size_t i = 0; i < len; i += 3u) {
        const std::uint32_t b0 = data[i];
        const std::uint32_t b1 = (i + 1u < len) ? data[i + 1u] : 0u;
        const std::uint32_t b2 = (i + 2u < len) ? data[i + 2u] : 0u;
        const std::uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kTable[(triple >> 18) & 0x3fu]);
        out.push_back(kTable[(triple >> 12) & 0x3fu]);
        out.push_back((i + 1u < len) ? kTable[(triple >> 6) & 0x3fu] : '=');
        out.push_back((i + 2u < len) ? kTable[triple & 0x3fu] : '=');
    }
    return out;
}

std::string compute_ws_accept(std::string_view key) {
    std::string combined;
    combined.reserve(key.size() + kWsGuid.size());
    combined.append(key);
    combined.append(kWsGuid);
    const auto digest = sha1_digest(combined);
    return base64_encode(digest.data(), digest.size());
}

std::string to_lower_ascii(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (char raw : input) {
        const auto c = static_cast<unsigned char>(raw);
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

std::string_view trim_ascii_ows(std::string_view input) noexcept {
    while (!input.empty() && (input.front() == ' ' || input.front() == '\t')) input.remove_prefix(1u);
    while (!input.empty() && (input.back() == ' ' || input.back() == '\t')) input.remove_suffix(1u);
    return input;
}

bool is_rfc9110_tchar(unsigned char c) noexcept {
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
        return true;
    }
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
        case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

bool is_valid_http_header_name(std::string_view name) noexcept {
    if (name.empty()) return false;
    for (char raw : name) {
        if (!is_rfc9110_tchar(static_cast<unsigned char>(raw))) return false;
    }
    return true;
}

bool is_valid_utf8(std::string_view text) noexcept {
    std::size_t i = 0;
    const std::size_t n = text.size();
    while (i < n) {
        const auto b0 = static_cast<unsigned char>(text[i]);
        if (b0 <= 0x7Fu) {
            i += 1u;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1u >= n) return false;
            const auto b1 = static_cast<unsigned char>(text[i + 1u]);
            if (b1 < 0x80u || b1 > 0xBFu) return false;
            i += 2u;
        } else if (b0 == 0xE0u) {
            if (i + 2u >= n) return false;
            const auto b1 = static_cast<unsigned char>(text[i + 1u]);
            const auto b2 = static_cast<unsigned char>(text[i + 2u]);
            if (b1 < 0xA0u || b1 > 0xBFu || b2 < 0x80u || b2 > 0xBFu) return false;
            i += 3u;
        } else if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
            if (i + 2u >= n) return false;
            const auto b1 = static_cast<unsigned char>(text[i + 1u]);
            const auto b2 = static_cast<unsigned char>(text[i + 2u]);
            if (b1 < 0x80u || b1 > 0xBFu || b2 < 0x80u || b2 > 0xBFu) return false;
            i += 3u;
        } else if (b0 == 0xEDu) {
            if (i + 2u >= n) return false;
            const auto b1 = static_cast<unsigned char>(text[i + 1u]);
            const auto b2 = static_cast<unsigned char>(text[i + 2u]);
            if (b1 < 0x80u || b1 > 0x9Fu || b2 < 0x80u || b2 > 0xBFu) return false;
            i += 3u;
        } else if (b0 == 0xF0u) {
            if (i + 3u >= n) return false;
            const auto b1 = static_cast<unsigned char>(text[i + 1u]);
            const auto b2 = static_cast<unsigned char>(text[i + 2u]);
            const auto b3 = static_cast<unsigned char>(text[i + 3u]);
            if (b1 < 0x90u || b1 > 0xBFu || b2 < 0x80u || b2 > 0xBFu || b3 < 0x80u || b3 > 0xBFu) return false;
            i += 4u;
        } else if (b0 >= 0xF1u && b0 <= 0xF3u) {
            if (i + 3u >= n) return false;
            const auto b1 = static_cast<unsigned char>(text[i + 1u]);
            const auto b2 = static_cast<unsigned char>(text[i + 2u]);
            const auto b3 = static_cast<unsigned char>(text[i + 3u]);
            if (b1 < 0x80u || b1 > 0xBFu || b2 < 0x80u || b2 > 0xBFu || b3 < 0x80u || b3 > 0xBFu) return false;
            i += 4u;
        } else if (b0 == 0xF4u) {
            if (i + 3u >= n) return false;
            const auto b1 = static_cast<unsigned char>(text[i + 1u]);
            const auto b2 = static_cast<unsigned char>(text[i + 2u]);
            const auto b3 = static_cast<unsigned char>(text[i + 3u]);
            if (b1 < 0x80u || b1 > 0x8Fu || b2 < 0x80u || b2 > 0xBFu || b3 < 0x80u || b3 > 0xBFu) return false;
            i += 4u;
        } else {
            return false;
        }
    }
    return true;
}

bool is_valid_ws_close_code(std::uint16_t code) noexcept {
    if (code < 1000u || code >= 5000u) return false;
    if (code <= 1003u) return true;
    if (code >= 1007u && code <= 1014u) return true;
    if (code >= 3000u && code <= 4999u) return true;
    return false;
}

bool header_has_token_ci(std::string_view header_value, std::string_view expected_lower) {
    std::size_t pos = 0;
    while (pos < header_value.size()) {
        const std::size_t comma = header_value.find(',', pos);
        const std::string_view part = (comma == std::string_view::npos)
            ? header_value.substr(pos)
            : header_value.substr(pos, comma - pos);
        if (to_lower_ascii(trim_ascii_ows(part)) == expected_lower) return true;
        if (comma == std::string_view::npos) break;
        pos = comma + 1u;
    }
    return false;
}

void append_ws_frame(std::string& out, std::uint8_t opcode, std::string_view payload) {
    out.push_back(static_cast<char>(0x80u | (opcode & 0x0fu)));
    const std::size_t len = payload.size();
    if (len <= 125u) {
        out.push_back(static_cast<char>(len));
    } else if (len <= 65535u) {
        out.push_back(static_cast<char>(126u));
        out.push_back(static_cast<char>((len >> 8) & 0xffu));
        out.push_back(static_cast<char>(len & 0xffu));
    } else {
        out.push_back(static_cast<char>(127u));
        const std::uint64_t len64 = static_cast<std::uint64_t>(len);
        for (int shift = 56; shift >= 0; shift -= 8) {
            out.push_back(static_cast<char>((len64 >> static_cast<unsigned>(shift)) & 0xffu));
        }
    }
    out.append(payload);
}

void append_ws_close_frame(std::string& out, std::uint16_t status_code) {
    std::array<char, 2> body{
        static_cast<char>((status_code >> 8) & 0xffu),
        static_cast<char>(status_code & 0xffu),
    };
    append_ws_frame(out, 0x8u, std::string_view(body.data(), body.size()));
}

#ifdef _WIN32

std::optional<std::wstring> utf8_to_wide(std::string_view utf8) {
    if (utf8.empty()) return std::wstring{};
    if (utf8.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) return std::nullopt;
    const int needed = ::MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8.data(),
        static_cast<int>(utf8.size()),
        nullptr,
        0
    );
    if (needed <= 0) return std::nullopt;
    std::wstring wide(static_cast<std::size_t>(needed), L'\0');
    const int written = ::MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8.data(),
        static_cast<int>(utf8.size()),
        wide.data(),
        needed
    );
    if (written != needed) return std::nullopt;
    return wide;
}

lh_error_t write_endpoint_file_atomic(const std::string& path_utf8, const std::string& content) {
    auto target_opt = utf8_to_wide(path_utf8);
    if (!target_opt.has_value() || target_opt->empty()) return LH_ERR_INVALID_ARG;
    const std::wstring& target = *target_opt;

    std::wstring parent = L".";
    const std::size_t slash = target.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        if (slash == 0u) {
            parent = target.substr(0, 1);
        } else if (slash == 2u && target[1] == L':') {
            parent = target.substr(0, 3);
        } else if (slash == 6u && target.rfind(L"\\\\?\\", 0) == 0 && target[5] == L':') {
            parent = target.substr(0, 7);
        } else {
            parent = target.substr(0, slash);
        }
    } else if (target.size() >= 2u && target[1] == L':') {
        parent = target.substr(0, 2);
    }

    const DWORD parent_attrs = ::GetFileAttributesW(parent.c_str());
    if (parent_attrs == INVALID_FILE_ATTRIBUTES
        || (parent_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
        || (parent_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return LH_ERR_IO;
    }

    const DWORD target_attrs = ::GetFileAttributesW(target.c_str());
    if (target_attrs != INVALID_FILE_ATTRIBUTES) {
        if ((target_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (target_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return LH_ERR_IO;
        }
    }

    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return LH_ERR_IO;
    }

    DWORD token_len = 0;
    ::GetTokenInformation(token, TokenUser, nullptr, 0, &token_len);
    if (token_len == 0) {
        ::CloseHandle(token);
        return LH_ERR_IO;
    }
    std::vector<std::uint8_t> token_buf(token_len);
    if (!::GetTokenInformation(token, TokenUser, token_buf.data(), token_len, &token_len)) {
        ::CloseHandle(token);
        return LH_ERR_IO;
    }
    ::CloseHandle(token);

    auto* token_user = reinterpret_cast<TOKEN_USER*>(token_buf.data());
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = GENERIC_ALL;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_USER;
    ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(token_user->User.Sid);

    PACL dacl = nullptr;
    if (::SetEntriesInAclW(1, &ea, nullptr, &dacl) != ERROR_SUCCESS || dacl == nullptr) {
        return LH_ERR_IO;
    }

    SECURITY_DESCRIPTOR sd{};
    if (!::InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION)
        || !::SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE)
        || !::SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        ::LocalFree(dacl);
        return LH_ERR_IO;
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = &sd;
    sa.bInheritHandle = FALSE;

    const std::string suffix = crypto::random_hex(8);
    auto suffix_w = utf8_to_wide(suffix);
    if (!suffix_w.has_value()) {
        ::LocalFree(dacl);
        return LH_ERR_IO;
    }
    std::wstring tmp_path = parent;
    if (!tmp_path.empty() && tmp_path.back() != L'\\' && tmp_path.back() != L'/') {
        tmp_path.push_back(L'\\');
    }
    tmp_path += L".lighthop-ipc-" + *suffix_w + L".tmp";

    HANDLE file = ::CreateFileW(
        tmp_path.c_str(),
        GENERIC_WRITE | WRITE_DAC,
        0,
        &sa,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr
    );
    if (file == INVALID_HANDLE_VALUE) {
        ::LocalFree(dacl);
        return LH_ERR_IO;
    }

    const DWORD sec_rc = ::SetSecurityInfo(
        file,
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        dacl,
        nullptr
    );
    ::LocalFree(dacl);
    if (sec_rc != ERROR_SUCCESS) {
        ::CloseHandle(file);
        ::DeleteFileW(tmp_path.c_str());
        return LH_ERR_IO;
    }

    std::size_t written_total = 0;
    while (written_total < content.size()) {
        DWORD chunk = 0;
        const DWORD to_write = static_cast<DWORD>(
            std::min<std::size_t>(
                content.size() - written_total,
                static_cast<std::size_t>(std::numeric_limits<DWORD>::max())
            )
        );
        if (!::WriteFile(file, content.data() + written_total, to_write, &chunk, nullptr) || chunk == 0) {
            ::CloseHandle(file);
            ::DeleteFileW(tmp_path.c_str());
            return LH_ERR_IO;
        }
        written_total += chunk;
    }

    const BOOL flushed = ::FlushFileBuffers(file);
    ::CloseHandle(file);
    if (!flushed) {
        ::DeleteFileW(tmp_path.c_str());
        return LH_ERR_IO;
    }

    const DWORD recheck_attrs = ::GetFileAttributesW(target.c_str());
    if (recheck_attrs != INVALID_FILE_ATTRIBUTES
        && ((recheck_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (recheck_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0)) {
        ::DeleteFileW(tmp_path.c_str());
        return LH_ERR_IO;
    }

    if (!::MoveFileExW(tmp_path.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        ::DeleteFileW(tmp_path.c_str());
        return LH_ERR_IO;
    }
    return LH_OK;
}

void remove_endpoint_file(const std::string& path_utf8) noexcept {
    if (path_utf8.empty()) return;
    auto target_opt = utf8_to_wide(path_utf8);
    if (target_opt.has_value()) {
        ::DeleteFileW(target_opt->c_str());
    }
}

#else

lh_error_t write_endpoint_file_atomic(const std::string& path_utf8, const std::string& content) {
    if (path_utf8.empty()) return LH_ERR_INVALID_ARG;

    std::string parent = ".";
    const std::size_t slash = path_utf8.find_last_of('/');
    if (slash != std::string::npos) {
        parent = (slash == 0) ? "/" : path_utf8.substr(0, slash);
    }

    struct stat parent_st{};
    if (::lstat(parent.c_str(), &parent_st) != 0
        || !S_ISDIR(parent_st.st_mode)
        || S_ISLNK(parent_st.st_mode)) {
        return LH_ERR_IO;
    }

    struct stat target_st{};
    if (::lstat(path_utf8.c_str(), &target_st) == 0) {
        if (S_ISLNK(target_st.st_mode) || S_ISDIR(target_st.st_mode)) {
            return LH_ERR_IO;
        }
    }

    std::string tmp_path = parent;
    if (!tmp_path.empty() && tmp_path.back() != '/') tmp_path.push_back('/');
    tmp_path += ".lighthop-ipc-" + crypto::random_hex(8) + ".tmp";

    // Create owner-only 0600 temp file atomically without symlink following.
    const int fd = ::open(
        tmp_path.c_str(),
        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
        static_cast<mode_t>(0600)
    );
    if (fd < 0) return LH_ERR_IO;

    std::size_t written_total = 0;
    while (written_total < content.size()) {
        const ssize_t n = ::write(fd, content.data() + written_total, content.size() - written_total);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            ::unlink(tmp_path.c_str());
            return LH_ERR_IO;
        }
        written_total += static_cast<std::size_t>(n);
    }

    if (::fsync(fd) != 0) {
        ::close(fd);
        ::unlink(tmp_path.c_str());
        return LH_ERR_IO;
    }
    if (::close(fd) != 0) {
        ::unlink(tmp_path.c_str());
        return LH_ERR_IO;
    }

    if (::lstat(path_utf8.c_str(), &target_st) == 0
        && (S_ISLNK(target_st.st_mode) || S_ISDIR(target_st.st_mode))) {
        ::unlink(tmp_path.c_str());
        return LH_ERR_IO;
    }

    if (::rename(tmp_path.c_str(), path_utf8.c_str()) != 0) {
        ::unlink(tmp_path.c_str());
        return LH_ERR_IO;
    }
    return LH_OK;
}

void remove_endpoint_file(const std::string& path_utf8) noexcept {
    if (!path_utf8.empty()) {
        (void)::unlink(path_utf8.c_str());
    }
}

#endif

lh_error_t ipc_default_window_open(void* user_data, lh_handle_t) {
    auto* engine = static_cast<lh_engine_t*>(user_data);
    if (engine != nullptr) {
        engine->ipc_window_opens.fetch_add(1u, std::memory_order_relaxed);
    }
    return LH_OK;
}

void ipc_default_window_close(void* user_data, lh_handle_t) {
    auto* engine = static_cast<lh_engine_t*>(user_data);
    if (engine != nullptr) {
        engine->ipc_window_closes.fetch_add(1u, std::memory_order_relaxed);
    }
}

std::string error_message_for_code(lh_error_t code) {
    switch (code) {
        case LH_OK: return "ok";
        case LH_ERR_INVALID_ARG: return "invalid argument";
        case LH_ERR_ABI_MISMATCH: return "abi mismatch";
        case LH_ERR_OUT_OF_MEMORY: return "out of memory";
        case LH_ERR_INTERNAL: return "internal error";
        case LH_ERR_INVALID_HANDLE: return "invalid handle";
        case LH_ERR_WOULD_DEADLOCK: return "would deadlock";
        case LH_ERR_INVALID_STATE: return "invalid state";
        case LH_ERR_AUTH_FAILED: return "authentication failed";
        case LH_ERR_IO: return "io error";
        case LH_ERR_CRYPTO: return "crypto error";
        case LH_ERR_CODEC: return "codec error";
        case LH_ERR_PEER_KEY_MISMATCH: return "peer key mismatch";
        case LH_ERR_REPLAY_DETECTED: return "replay detected";
        case LH_ERR_HANDSHAKE_FAILED: return "handshake failed";
        case LH_ERR_HOST_BUSY: return "host busy";
        case LH_ERR_PERMISSION_DENIED: return "permission denied";
        case LH_ERR_UNSUPPORTED_ROLE: return "unsupported role";
        case LH_ERR_TIMEOUT: return "timeout";
        case LH_ERR_CLIPBOARD_REJECTED: return "clipboard rejected";
        default: return "unknown error";
    }
}

}

struct IpcServer::Impl {
    explicit Impl(IpcServer& owner) : owner_(owner) {}

    struct ControlRequest {
        std::uint64_t connection;
        ipc_json::Value document;
    };
    struct Outbound {
        std::uint64_t recipient;
        std::string payload;
    };
    IpcServer& owner_;
    std::uint64_t next_connection = 1;
    std::deque<ControlRequest> requests;
    std::condition_variable work_ready;
    std::thread control_thread;
    std::vector<Outbound> outbound;

    struct Connection {
        std::uint64_t id = 0;
        NativeSocket sock = kInvalidSocket;
        std::chrono::steady_clock::time_point connected_at = std::chrono::steady_clock::now();
        bool upgraded = false;
        bool close_after_write = false;
        bool half_closed = false;
        bool closed = false;
        std::chrono::steady_clock::time_point close_deadline{};
        std::string read_buf;
        std::string write_buf;
        bool fragment_active = false;
        std::uint8_t fragment_opcode = 0;
        std::string fragment_buf;
    };

#ifdef _WIN32
    bool wsa_initialized = false;
    NativeSocket wake_read = kInvalidSocket;
    NativeSocket wake_write = kInvalidSocket;
#else
    int wake_read = -1;
    int wake_write = -1;
#endif
    NativeSocket listen_sock = kInvalidSocket;
    std::vector<Connection> connections;

    bool init_wakeup() noexcept {
#ifdef _WIN32
        NativeSocket tmp_listen = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (tmp_listen == kInvalidSocket) return false;
        int one = 1;
        (void)::setsockopt(tmp_listen, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&one), sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(tmp_listen, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0
            || ::listen(tmp_listen, 1) != 0) {
            close_socket(tmp_listen);
            return false;
        }
        int addr_len = sizeof(addr);
        if (::getsockname(tmp_listen, reinterpret_cast<sockaddr*>(&addr), &addr_len) != 0) {
            close_socket(tmp_listen);
            return false;
        }
        NativeSocket client = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (client == kInvalidSocket) {
            close_socket(tmp_listen);
            return false;
        }
        if (::connect(client, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
            close_socket(client);
            close_socket(tmp_listen);
            return false;
        }
        sockaddr_in peer{};
        int peer_len = sizeof(peer);
        NativeSocket server = ::accept(tmp_listen, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        close_socket(tmp_listen);
        if (server == kInvalidSocket) {
            close_socket(client);
            return false;
        }
        set_nonblocking(server);
        set_nonblocking(client);
        set_tcp_nodelay(server);
        set_tcp_nodelay(client);
        wake_read = server;
        wake_write = client;
        return true;
#else
        int fds[2]{-1, -1};
        if (::pipe(fds) != 0) return false;
        for (int fd : fds) {
            (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
            const int flags = ::fcntl(fd, F_GETFL, 0);
            if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
        wake_read = fds[0];
        wake_write = fds[1];
        return true;
#endif
    }

    void signal_wakeup_locked() noexcept {
        const char byte = 'w';
#ifdef _WIN32
        if (wake_write != kInvalidSocket) {
            (void)::send(wake_write, &byte, 1, 0);
        }
#else
        if (wake_write >= 0) {
            (void)::write(wake_write, &byte, 1);
        }
#endif
    }

    void close_wake_write_locked() noexcept {
#ifdef _WIN32
        if (wake_write != kInvalidSocket) {
            close_socket(wake_write);
            wake_write = kInvalidSocket;
        }
#else
        if (wake_write >= 0) {
            ::close(wake_write);
            wake_write = -1;
        }
#endif
    }

    void drain_wakeup() noexcept {
        char buf[64];
#ifdef _WIN32
        if (wake_read == kInvalidSocket) return;
        while (::recv(wake_read, buf, static_cast<int>(sizeof(buf)), 0) > 0) {}
#else
        if (wake_read < 0) return;
        while (::read(wake_read, buf, sizeof(buf)) > 0) {}
#endif
    }

    void cleanup_handles() noexcept {
        for (auto& conn : connections) {
            close_socket(conn.sock);
            conn.sock = kInvalidSocket;
        }
        connections.clear();
        close_socket(listen_sock);
        listen_sock = kInvalidSocket;
#ifdef _WIN32
        close_socket(wake_read);
        close_socket(wake_write);
        wake_read = kInvalidSocket;
        wake_write = kInvalidSocket;
        if (wsa_initialized) {
            ::WSACleanup();
            wsa_initialized = false;
        }
#else
        if (wake_read >= 0) {
            ::close(wake_read);
            wake_read = -1;
        }
        if (wake_write >= 0) {
            ::close(wake_write);
            wake_write = -1;
        }
#endif
    }

    void queue_send(Connection& conn, std::string_view data) {
        if (conn.closed) return;
        if (conn.write_buf.size() + data.size() > kMaxSendBufferBytes) {
            conn.closed = true;
            return;
        }
        conn.write_buf.append(data);
    }

    void queue_http_reject(Connection& conn, std::string_view status_line) {
        std::string resp;
        resp.reserve(status_line.size() + 32u);
        resp.append(status_line);
        resp.append("\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        queue_send(conn, resp);
        conn.close_after_write = true;
    }

    void queue_ws_close(Connection& conn, std::uint16_t code) {
        std::string frame;
        append_ws_close_frame(frame, code);
        queue_send(conn, frame);
        conn.close_after_write = true;
    }

    void drain_half_closed(Connection& conn) noexcept {
        char discard[4096];
        while (true) {
            const std::ptrdiff_t n = socket_recv(conn.sock, discard, sizeof(discard));
            if (n > 0) continue;
            if (n < 0 && last_error_would_block()) break;
            conn.closed = true;
            break;
        }
    }

    void flush_connection(Connection& conn) noexcept {
        while (!conn.write_buf.empty() && !conn.closed) {
            const std::ptrdiff_t sent = socket_send(conn.sock, conn.write_buf.data(), conn.write_buf.size());
            if (sent > 0) {
                conn.write_buf.erase(0, static_cast<std::size_t>(sent));
            } else if (sent < 0 && last_error_would_block()) {
                break;
            } else {
                conn.closed = true;
                break;
            }
        }
        if (conn.close_after_write && conn.write_buf.empty() && !conn.half_closed) {
#ifdef _WIN32
            (void)::shutdown(conn.sock, SD_SEND);
#else
            (void)::shutdown(conn.sock, SHUT_WR);
#endif
            conn.half_closed = true;
            conn.read_buf.clear();
            conn.close_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
            drain_half_closed(conn);
        }
    }

    void handle_handshake(Connection& conn, std::uint16_t bound_port, const std::string& expected_token) {
        const std::size_t scan_limit = std::min<std::size_t>(conn.read_buf.size(), kMaxHttpHeaderBytes + 4u);
        const std::string_view search_window(conn.read_buf.data(), scan_limit);
        const std::size_t header_end = search_window.find("\r\n\r\n");
        if (header_end == std::string_view::npos) {
            if (conn.read_buf.size() >= kMaxHttpHeaderBytes + 4u) {
                queue_http_reject(conn, "HTTP/1.1 431 Request Header Fields Too Large");
            }
            return;
        }
        if (header_end > kMaxHttpHeaderBytes) {
            queue_http_reject(conn, "HTTP/1.1 431 Request Header Fields Too Large");
            return;
        }

        const std::string_view header_block(conn.read_buf.data(), header_end);
        const std::size_t first_crlf = header_block.find("\r\n");
        const std::string_view request_line = (first_crlf == std::string_view::npos)
            ? header_block
            : header_block.substr(0, first_crlf);

        const std::size_t sp1 = request_line.find(' ');
        const std::size_t sp2 = (sp1 == std::string_view::npos) ? std::string_view::npos : request_line.find(' ', sp1 + 1u);
        if (sp1 == std::string_view::npos || sp2 == std::string_view::npos || request_line.find(' ', sp2 + 1u) != std::string_view::npos) {
            queue_http_reject(conn, "HTTP/1.1 400 Bad Request");
            return;
        }
        const std::string_view method = request_line.substr(0, sp1);
        const std::string_view target = request_line.substr(sp1 + 1u, sp2 - sp1 - 1u);
        const std::string_view version = request_line.substr(sp2 + 1u);
        if (method != "GET" || version != "HTTP/1.1") {
            queue_http_reject(conn, "HTTP/1.1 400 Bad Request");
            return;
        }

        bool has_origin = false;
        bool has_sec_fetch = false;
        std::size_t host_count = 0;
        std::string host_value;
        std::size_t auth_count = 0;
        std::string auth_value;
        bool upgrade_ws = false;
        bool connection_upgrade = false;
        std::size_t ws_key_count = 0;
        std::string ws_key;
        std::size_t ws_version_count = 0;
        std::string ws_version;

        std::size_t header_lines = 0;
        std::size_t pos = (first_crlf == std::string_view::npos) ? header_block.size() : first_crlf + 2u;
        while (pos < header_block.size()) {
            const std::size_t next = header_block.find("\r\n", pos);
            const std::string_view line = (next == std::string_view::npos)
                ? header_block.substr(pos)
                : header_block.substr(pos, next - pos);
            pos = (next == std::string_view::npos) ? header_block.size() : next + 2u;

            if (++header_lines > kMaxHttpHeaderLines) {
                queue_http_reject(conn, "HTTP/1.1 400 Bad Request");
                return;
            }
            const std::size_t colon = line.find(':');
            if (colon == std::string_view::npos || !is_valid_http_header_name(line.substr(0, colon))) {
                queue_http_reject(conn, "HTTP/1.1 400 Bad Request");
                return;
            }
            const std::string name = to_lower_ascii(line.substr(0, colon));
            const std::string_view val = trim_ascii_ows(line.substr(colon + 1u));

            if (name == "origin") {
                has_origin = true;
            } else if (name.rfind("sec-fetch-", 0) == 0) {
                has_sec_fetch = true;
            } else if (name == "host") {
                ++host_count;
                host_value.assign(val);
            } else if (name == "authorization") {
                ++auth_count;
                auth_value.assign(val);
            } else if (name == "upgrade") {
                if (header_has_token_ci(val, "websocket")) upgrade_ws = true;
            } else if (name == "connection") {
                if (header_has_token_ci(val, "upgrade")) connection_upgrade = true;
            } else if (name == "sec-websocket-key") {
                ++ws_key_count;
                ws_key.assign(val);
            } else if (name == "sec-websocket-version") {
                ++ws_version_count;
                ws_version.assign(val);
            }
        }

        if (has_origin || has_sec_fetch) {
            queue_http_reject(conn, "HTTP/1.1 403 Forbidden");
            return;
        }

        const std::string expected_host = "127.0.0.1:" + std::to_string(bound_port);
        if (host_count != 1u || host_value != expected_host) {
            queue_http_reject(conn, "HTTP/1.1 403 Forbidden");
            return;
        }

        constexpr std::string_view kBearerPrefix = "Bearer ";
        const bool auth_valid = (auth_count == 1u)
            && (auth_value.size() == kBearerPrefix.size() + kBearerHexLen)
            && (std::string_view(auth_value).substr(0, kBearerPrefix.size()) == kBearerPrefix)
            && crypto::constant_time_equals(std::string_view(auth_value).substr(kBearerPrefix.size()), expected_token);
        if (!auth_valid) {
            queue_http_reject(conn, "HTTP/1.1 401 Unauthorized");
            return;
        }

        if (target.rfind("/ipc?", 0) == 0) {
            queue_http_reject(conn, "HTTP/1.1 401 Unauthorized");
            return;
        }
        if (target != "/ipc") {
            queue_http_reject(conn, "HTTP/1.1 404 Not Found");
            return;
        }

        if (!upgrade_ws || !connection_upgrade || ws_version_count != 1u || ws_version != "13"
            || ws_key_count != 1u || ws_key.empty() || ws_key.size() > 64u) {
            queue_http_reject(conn, "HTTP/1.1 400 Bad Request");
            return;
        }

        const std::string accept = compute_ws_accept(ws_key);
        std::string response = "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
        queue_send(conn, response);
        conn.read_buf.erase(0, header_end + 4u);
        conn.upgraded = true;
    }

    static std::string serialize_id(const ipc_json::Value* id_val) {
        if (id_val == nullptr || id_val->is_null()) return "null";
        if (id_val->is_int()) return std::to_string(id_val->as_int());
        if (id_val->is_string()) return ipc_json::escape_string(id_val->as_string());
        return "null";
    }

    static std::string make_result_json(const std::string& id_json, const std::string& result_json) {
        return "{\"v\":1,\"id\":" + id_json + ",\"result\":" + result_json + "}";
    }

    static std::string make_error_json(const std::string& id_json, lh_error_t code, std::string_view message) {
        return "{\"v\":1,\"id\":" + id_json + ",\"error\":{\"code\":" + std::to_string(code)
            + ",\"message\":" + ipc_json::escape_string(message) + "}}";
    }

    static std::optional<lh_handle_t> parse_handle_param(const ipc_json::Value* params) {
        if (params == nullptr || !params->is_object()) return std::nullopt;
        const ipc_json::Value* handle_val = params->find("handle");
        if (handle_val == nullptr || !handle_val->is_string()) return std::nullopt;
        auto parsed = ipc_json::parse_u64_decimal(handle_val->as_string());
        if (!parsed.has_value() || *parsed == LH_INVALID_HANDLE) return std::nullopt;
        return *parsed;
    }

    void run_control_requests() {
        std::unique_lock lock(owner_.outbound_mu_);
        while (true) {
            work_ready.wait(lock, [&] { return owner_.stop_requested_ || !requests.empty(); });
            if (owner_.stop_requested_) return;
            auto request = std::move(requests.front());
            requests.pop_front();
            lock.unlock();
            auto reply = execute_rpc(request.document, owner_.engine_);
            lock.lock();
            if (owner_.stop_requested_) return;
            outbound.push_back({request.connection, std::move(reply)});
            signal_wakeup_locked();
        }
    }

    void handle_rpc_message(Connection& conn, std::string_view text, lh_engine_t* engine) {
        auto doc = ipc_json::parse(text);
        if (!doc.has_value() || !doc->is_object()) {
            std::string frame;
            append_ws_frame(frame, 0x1u, make_error_json("null", LH_ERR_INVALID_ARG, "invalid json request"));
            queue_send(conn, frame);
            return;
        }

        const std::string id_json = serialize_id(doc->find("id"));
        const ipc_json::Value* version = doc->find("v");
        if (version == nullptr || !version->is_int() || version->as_int() != 1) {
            std::string frame;
            append_ws_frame(frame, 0x1u, make_error_json(id_json, LH_ERR_ABI_MISMATCH, "unsupported protocol version"));
            queue_send(conn, frame);
            return;
        }

        const ipc_json::Value* method_val = doc->find("method");
        if (method_val == nullptr || !method_val->is_string()) {
            std::string frame;
            append_ws_frame(frame, 0x1u, make_error_json(id_json, LH_ERR_INVALID_ARG, "missing method"));
            queue_send(conn, frame);
            return;
        }
        const ipc_json::Value* params = doc->find("params");
        if (params != nullptr && !params->is_object()) {
            std::string frame;
            append_ws_frame(frame, 0x1u, make_error_json(id_json, LH_ERR_INVALID_ARG, "params must be an object"));
            queue_send(conn, frame);
            return;
        }

        const auto& method = method_val->as_string();
        std::string reply;
        if (method.starts_with("auth.") || method.starts_with("devices.") || method.starts_with("relays.")
            || method == "server.configure" || method == "tofu.resolve" || method == "session.disconnect") {
            std::lock_guard lock(owner_.outbound_mu_);
            if (owner_.stop_requested_) return;
            if (requests.size() < kMaxControlRequests) {
                requests.push_back({conn.id, std::move(*doc)});
                work_ready.notify_one();
                return;
            }
            reply = make_error_json(id_json, LH_ERR_INVALID_STATE, "control request queue full");
        } else {
            reply = execute_rpc(*doc, engine);
        }
        std::string frame;
        append_ws_frame(frame, 0x1u, reply);
        queue_send(conn, frame);
    }

    static std::string execute_rpc(const ipc_json::Value& doc, lh_engine_t* engine) {
        const auto& method = doc.find("method")->as_string();
        const auto* params = doc.find("params");
        const auto id_json = serialize_id(doc.find("id"));
        std::string reply;
        auto host_permission_fields_json = []() -> std::string {
            bool host_supported = false;
            bool screen_capture_ok = false;
            bool accessibility_ok = false;
            bool can_share_desktop = false;
            bool screen_capture_restart_required = false;
#if LH_HAS_DESKTOP_HOST
            screen_capture_ok = platform::create_platform_screen_capturer()->check_permissions().screen_capture_ok;
            accessibility_ok = platform::create_platform_input_injector()->check_permissions().accessibility_ok;
            can_share_desktop = screen_capture_ok && accessibility_ok;
#if defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
            host_supported = true;
            screen_capture_restart_required = !screen_capture_ok;
#else
            host_supported = can_share_desktop;
#endif
#endif
            return "\"hostSupported\":" + std::string(host_supported ? "true" : "false")
                + ",\"canShareDesktop\":" + std::string(can_share_desktop ? "true" : "false")
                + ",\"screenCaptureOk\":" + std::string(screen_capture_ok ? "true" : "false")
                + ",\"accessibilityOk\":" + std::string(accessibility_ok ? "true" : "false")
                + ",\"screenCaptureRestartRequired\":" + std::string(screen_capture_restart_required ? "true" : "false");
        };
        if (method == "engine.status") {
            const std::size_t active = engine->active_session_count();
            std::string result = "{\"abiVersion\":" + std::to_string(lh_abi_version())
                + ",\"coreVersion\":" + ipc_json::escape_string(lh_core_version())
                + "," + host_permission_fields_json()
                + ",\"activeSessions\":" + std::to_string(active) + "}";
            reply = make_result_json(id_json, result);
        } else if (method == "permissions.status") {
            reply = make_result_json(id_json, "{" + host_permission_fields_json() + "}");
        } else if (method == "permissions.open_settings") {
            const auto* target = params ? params->find("target") : nullptr;
            if (!target || !target->is_string()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "target is required");
            } else {
#if LH_HAS_DESKTOP_HOST
                const lh_error_t rc = platform::open_host_permission_settings(target->as_string());
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(id_json, "{\"opened\":true}");
                }
#else
                reply = make_error_json(id_json, LH_ERR_UNSUPPORTED_ROLE, error_message_for_code(LH_ERR_UNSUPPORTED_ROLE));
#endif
            }
        } else if (method == "session.create") {
            lh_handle_t handle = LH_INVALID_HANDLE;
            const lh_error_t rc = lh_session_create(engine, &handle);
            if (rc != LH_OK) {
                reply = make_error_json(id_json, rc, error_message_for_code(rc));
            } else {
                lh_window_callbacks_t hooks{};
                hooks.struct_size = static_cast<std::uint32_t>(sizeof(hooks));
                hooks.abi_version = LH_ABI_VERSION;
                hooks.user_data = engine;
                hooks.on_open = ipc_default_window_open;
                hooks.on_close = ipc_default_window_close;
                (void)lh_session_set_window_callbacks(engine, handle, &hooks);
                reply = make_result_json(
                    id_json,
                    "{\"handle\":\"" + std::to_string(handle) + "\",\"state\":\"stopped\"}"
                );
            }
        } else if (method == "session.start") {
            auto handle = parse_handle_param(params);
            if (!handle.has_value()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "invalid handle parameter");
            } else {
                const lh_error_t rc = lh_session_start(engine, *handle);
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(
                        id_json,
                        "{\"handle\":\"" + std::to_string(*handle) + "\",\"state\":\"running\",\"windowOpen\":true}"
                    );
                }
            }
        } else if (method == "session.stop") {
            auto handle = parse_handle_param(params);
            if (!handle.has_value()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "invalid handle parameter");
            } else {
                const lh_error_t rc = lh_session_stop(engine, *handle);
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(
                        id_json,
                        "{\"handle\":\"" + std::to_string(*handle) + "\",\"state\":\"stopped\",\"windowOpen\":false}"
                    );
                }
            }
        } else if (method == "session.destroy") {
            auto handle = parse_handle_param(params);
            if (!handle.has_value()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "invalid handle parameter");
            } else {
                const lh_error_t rc = lh_session_destroy(engine, *handle);
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(
                        id_json,
                        "{\"handle\":\"" + std::to_string(*handle) + "\",\"destroyed\":true}"
                    );
                }
            }
        } else if (method == "session.get_state") {
            auto handle = parse_handle_param(params);
            if (!handle.has_value()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "invalid handle parameter");
            } else {
                std::uint32_t state = LH_SESSION_STOPPED;
                bool window_open = false;
                if (!engine->query_session_info(*handle, state, window_open)) {
                    reply = make_error_json(id_json, LH_ERR_INVALID_HANDLE, error_message_for_code(LH_ERR_INVALID_HANDLE));
                } else {
                    reply = make_result_json(
                        id_json,
                        "{\"handle\":\"" + std::to_string(*handle)
                            + "\",\"state\":\"" + session_state_name(state)
                            + "\",\"windowOpen\":" + (window_open ? "true" : "false") + "}"
                    );
                }
            }
        } else if (method == "session.emit_event") {
            auto handle = parse_handle_param(params);
            const ipc_json::Value* type_val = (params != nullptr) ? params->find("eventType") : nullptr;
            const ipc_json::Value* value_val = (params != nullptr) ? params->find("eventValue") : nullptr;
            std::optional<std::uint64_t> parsed_value;
            if (value_val != nullptr && value_val->is_string()) {
                parsed_value = ipc_json::parse_u64_decimal(value_val->as_string());
            } else if (value_val != nullptr && value_val->is_int() && value_val->as_int() >= 0) {
                parsed_value = static_cast<std::uint64_t>(value_val->as_int());
            }
            if (!handle.has_value()
                || type_val == nullptr
                || !type_val->is_int()
                || type_val->as_int() < 0
                || type_val->as_int() > static_cast<std::int64_t>(std::numeric_limits<std::uint32_t>::max())
                || !parsed_value.has_value()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "invalid emit_event parameters");
            } else {
                const lh_error_t rc = lh_session_emit_event(
                    engine,
                    *handle,
                    static_cast<std::uint32_t>(type_val->as_int()),
                    *parsed_value
                );
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(
                        id_json,
                        "{\"handle\":\"" + std::to_string(*handle) + "\",\"emitted\":true}"
                    );
                }
            }
        } else if (method == "server.configure") {
            const auto* url_v = params ? params->find("url") : nullptr;
            if (!url_v || !url_v->is_string()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "missing url");
            } else {
                ControlRuntimeConfig cfg{};
                cfg.server_url = url_v->as_string();
                if (const auto* v = params->find("allowInsecureHttp"); v && v->is_bool()) cfg.allow_insecure_http = v->as_bool();
                if (const auto* v = params->find("caCertPem"); v && v->is_string()) cfg.ca_cert_pem = v->as_string();
                if (const auto* v = params->find("stateDir"); v && v->is_string()) cfg.state_dir = v->as_string();
                if (const auto* v = params->find("deviceName"); v && v->is_string()) cfg.device_name = v->as_string();
                if (const auto* v = params->find("desktop"); v && v->is_bool()) cfg.desktop = v->as_bool();
                if (cfg.desktop) cfg.can_host = false;
                if (const auto* v = params->find("canHost"); v && v->is_bool()) cfg.can_host = v->as_bool();
                RuntimeStatus st{};
                const lh_error_t rc = engine->ensure_control_runtime().configure_server(cfg, st);
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(id_json,
                        "{\"configured\":true,\"loggedIn\":" + std::string(st.logged_in ? "true" : "false")
                        + ",\"insecureHttp\":" + std::string(st.insecure_http ? "true" : "false")
                        + ",\"serverUrl\":" + ipc_json::escape_string(st.server_url)
                        + ",\"userId\":" + ipc_json::escape_string(st.user_id)
                        + ",\"username\":" + ipc_json::escape_string(st.username)
                        + ",\"deviceId\":" + ipc_json::escape_string(st.device_id)
                        + ",\"deviceName\":" + ipc_json::escape_string(st.device_name)
                        + ",\"canHost\":" + std::string(st.can_host ? "true" : "false")
                        + ",\"relayPolicy\":" + ipc_json::escape_string(st.relay_policy) + "}");
                }
            }
        } else if (method == "auth.register" || method == "auth.login") {
            const auto* user_v = params ? params->find("username") : nullptr;
            const auto* pass_v = params ? params->find("password") : nullptr;
            if (!user_v || !user_v->is_string() || !pass_v || !pass_v->is_string()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "username and password required");
            } else {
                RuntimeStatus st{};
                auto& rt = engine->ensure_control_runtime();
                const lh_error_t rc = (method == "auth.register")
                    ? rt.auth_register(user_v->as_string(), pass_v->as_string(), st)
                    : rt.auth_login(user_v->as_string(), pass_v->as_string(), st);
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(id_json,
                        "{\"configured\":true,\"loggedIn\":" + std::string(st.logged_in ? "true" : "false")
                        + ",\"insecureHttp\":" + std::string(st.insecure_http ? "true" : "false")
                        + ",\"serverUrl\":" + ipc_json::escape_string(st.server_url)
                        + ",\"userId\":" + ipc_json::escape_string(st.user_id)
                        + ",\"username\":" + ipc_json::escape_string(st.username)
                        + ",\"deviceId\":" + ipc_json::escape_string(st.device_id)
                        + ",\"deviceName\":" + ipc_json::escape_string(st.device_name)
                        + ",\"canHost\":" + std::string(st.can_host ? "true" : "false")
                        + ",\"relayPolicy\":" + ipc_json::escape_string(st.relay_policy) + "}");
                }
            }
        } else if (method == "auth.status") {
            RuntimeStatus st{};
            (void)engine->ensure_control_runtime().auth_status(st);
            reply = make_result_json(id_json,
                "{\"configured\":" + std::string(st.configured ? "true" : "false")
                + ",\"loggedIn\":" + std::string(st.logged_in ? "true" : "false")
                + ",\"insecureHttp\":" + std::string(st.insecure_http ? "true" : "false")
                + ",\"serverUrl\":" + ipc_json::escape_string(st.server_url)
                + ",\"userId\":" + ipc_json::escape_string(st.user_id)
                + ",\"username\":" + ipc_json::escape_string(st.username)
                + ",\"deviceId\":" + ipc_json::escape_string(st.device_id)
                + ",\"deviceName\":" + ipc_json::escape_string(st.device_name)
                + ",\"canHost\":" + std::string(st.can_host ? "true" : "false")
                + ",\"relayPolicy\":" + ipc_json::escape_string(st.relay_policy) + "}");
        } else if (method == "auth.logout") {
            (void)engine->ensure_control_runtime().auth_logout();
            reply = make_result_json(id_json, "{\"loggedIn\":false}");
        } else if (method == "devices.rename") {
            const auto* name = params ? params->find("name") : nullptr;
            if (!name || !name->is_string()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "name is required");
            } else {
                const auto rc = engine->ensure_control_runtime().rename_device(name->as_string());
                if (rc != LH_OK) reply = make_error_json(id_json, rc, error_message_for_code(rc));
                else reply = make_result_json(id_json, "{\"name\":" + ipc_json::escape_string(name->as_string()) + "}");
            }
#if LH_HAS_DESKTOP_HOST
        } else if (method == "devices.set_host_enabled") {
            const auto* enabled = params ? params->find("enabled") : nullptr;
            if (!enabled || !enabled->is_bool()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "enabled is required");
            } else {
                const auto rc = engine->ensure_control_runtime().set_host_enabled(enabled->as_bool());
                if (rc != LH_OK) reply = make_error_json(id_json, rc, error_message_for_code(rc));
                else reply = make_result_json(id_json, enabled->as_bool() ? "{\"enabled\":true}" : "{\"enabled\":false}");
            }
#endif
        } else if (method == "devices.list") {
            std::string local_id;
            std::vector<control::DeviceInfo> list;
            const lh_error_t rc = engine->ensure_control_runtime().list_devices(local_id, list);
            if (rc != LH_OK) {
                reply = make_error_json(id_json, rc, error_message_for_code(rc));
            } else {
                std::string arr = "[";
                for (std::size_t i = 0; i < list.size(); ++i) {
                    const auto& d = list[i];
                    if (i > 0u) arr.push_back(',');
                    arr += "{\"id\":" + ipc_json::escape_string(d.id)
                        + ",\"name\":" + ipc_json::escape_string(d.name)
                        + ",\"platform\":" + ipc_json::escape_string(d.platform)
                        + ",\"canHost\":" + std::string(d.can_host ? "true" : "false")
                        + ",\"identityPubkeyHex\":" + ipc_json::escape_string(d.identity_pubkey_hex)
                        + ",\"online\":" + std::string(d.online ? "true" : "false")
                        + ",\"busy\":" + std::string(d.busy ? "true" : "false")
                        + ",\"isSelf\":" + std::string(d.id == local_id ? "true" : "false")
                        + ",\"lastSeenAtMs\":" + std::to_string(d.last_seen_at_ms) + "}";
                }
                arr.push_back(']');
                reply = make_result_json(id_json,
                    "{\"localDeviceId\":" + ipc_json::escape_string(local_id) + ",\"devices\":" + arr + "}");
            }
        } else if (method == "relays.get_policy") {
            const std::string pol = engine->ensure_control_runtime().get_relay_policy();
            reply = make_result_json(id_json, "{\"policy\":" + ipc_json::escape_string(pol) + "}");
        } else if (method == "relays.set_policy") {
            const auto* pol_v = params ? params->find("policy") : nullptr;
            if (!pol_v || !pol_v->is_string()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "missing policy");
            } else {
                const lh_error_t rc = engine->ensure_control_runtime().set_relay_policy(pol_v->as_string());
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(id_json, "{\"policy\":" + ipc_json::escape_string(pol_v->as_string()) + "}");
                }
            }
        } else if (method == "devices.connect") {
            const auto* tid_v = params ? params->find("targetDeviceId") : nullptr;
            if (!tid_v || !tid_v->is_string()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "missing targetDeviceId");
            } else {
                const auto* prof_v = params->find("profile");
                const std::string prof = (prof_v && prof_v->is_string()) ? prof_v->as_string() : "office";
                std::uint16_t override_port = 0u;
                if (const auto* ov = params->find("p2pOverridePort"); ov && ov->is_int() && ov->as_int() > 0 && ov->as_int() <= 65535) {
                    override_port = static_cast<std::uint16_t>(ov->as_int());
                }
                bool disable_p2p = false;
                if (const auto* dp = params->find("disableP2p"); dp && dp->is_bool()) {
                    disable_p2p = dp->as_bool();
                }
                SessionMetrics m{};
                std::string err_code;
                const lh_error_t rc = engine->ensure_control_runtime().connect_device(
                    tid_v->as_string(), prof, m, err_code, override_port, disable_p2p);
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, err_code.empty() ? error_message_for_code(rc) : err_code);
                } else {
                    reply = make_result_json(id_json,
                        "{\"active\":" + std::string(m.active ? "true" : "false")
                        + ",\"role\":" + ipc_json::escape_string(m.role)
                        + ",\"peerDeviceId\":" + ipc_json::escape_string(m.peer_device_id)
                        + ",\"path\":" + ipc_json::escape_string(m.path)
                        + ",\"rttMs\":" + std::to_string(m.rtt_ms)
                        + ",\"fps\":" + std::to_string(m.fps)
                        + ",\"bitrateKbps\":" + std::to_string(m.bitrate_kbps)
                        + ",\"profile\":" + ipc_json::escape_string(m.profile)
                        + ",\"relativeMouse\":" + std::string(m.relative_mouse ? "true" : "false")
                        + ",\"muted\":" + std::string(m.muted ? "true" : "false") + "}");
                }
            }
        } else if (method == "tofu.resolve") {
            const auto* tid_v = params ? params->find("targetDeviceId") : nullptr;
            const auto* acc_v = params ? params->find("accept") : nullptr;
            if (!tid_v || !tid_v->is_string() || !acc_v || !acc_v->is_bool()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "targetDeviceId and accept required");
            } else {
                const auto* pk_v = params->find("newPubkeyHex");
                const std::string pk = (pk_v && pk_v->is_string()) ? pk_v->as_string() : "";
                const lh_error_t rc = engine->ensure_control_runtime().resolve_tofu(tid_v->as_string(), acc_v->as_bool(), pk);
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(id_json,
                        "{\"resolved\":true,\"accepted\":" + std::string(acc_v->as_bool() ? "true" : "false") + "}");
                }
            }
        } else if (method == "session.set_controls") {
            std::optional<std::string_view> prof;
            std::string prof_storage;
            std::optional<bool> rel;
            std::optional<bool> muted;
            if (params) {
                if (const auto* v = params->find("profile"); v && v->is_string()) {
                    prof_storage = v->as_string();
                    prof = prof_storage;
                }
                if (const auto* v = params->find("relativeMouse"); v && v->is_bool()) rel = v->as_bool();
                if (const auto* v = params->find("muted"); v && v->is_bool()) muted = v->as_bool();
            }
            SessionMetrics m{};
            const lh_error_t rc = engine->ensure_control_runtime().set_session_controls(prof, rel, muted, m);
            if (rc != LH_OK) {
                reply = make_error_json(id_json, rc, error_message_for_code(rc));
            } else {
                reply = make_result_json(id_json,
                    "{\"active\":" + std::string(m.active ? "true" : "false")
                    + ",\"role\":" + ipc_json::escape_string(m.role)
                    + ",\"peerDeviceId\":" + ipc_json::escape_string(m.peer_device_id)
                    + ",\"path\":" + ipc_json::escape_string(m.path)
                    + ",\"rttMs\":" + std::to_string(m.rtt_ms)
                    + ",\"fps\":" + std::to_string(m.fps)
                    + ",\"bitrateKbps\":" + std::to_string(m.bitrate_kbps)
                    + ",\"profile\":" + ipc_json::escape_string(m.profile)
                    + ",\"relativeMouse\":" + std::string(m.relative_mouse ? "true" : "false")
                    + ",\"muted\":" + std::string(m.muted ? "true" : "false") + "}");
            }
        } else if (method == "session.send_clipboard") {
            const auto* text_v = params ? params->find("text") : nullptr;
            if (!text_v || !text_v->is_string()) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "missing text");
            } else {
                bool sent = false;
                const lh_error_t rc = engine->ensure_control_runtime().send_clipboard_text(text_v->as_string(), sent);
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(id_json, sent ? "{\"sent\":true}" : "{\"sent\":false}");
                }
            }
        } else if (method == "session.probe_p2p") {
            const auto* ip_v = params ? params->find("ip") : nullptr;
            const auto* port_v = params ? params->find("port") : nullptr;
            const std::string ip = (ip_v && ip_v->is_string()) ? ip_v->as_string() : "";
            const std::uint16_t port = (port_v && port_v->is_int() && port_v->as_int() > 0 && port_v->as_int() <= 65535)
                ? static_cast<std::uint16_t>(port_v->as_int()) : 0u;
            const lh_error_t rc = engine->ensure_control_runtime().probe_p2p(ip, port);
            if (rc != LH_OK) {
                reply = make_error_json(id_json, rc, error_message_for_code(rc));
            } else {
                reply = make_result_json(id_json, "{\"probed\":true}");
            }
        } else if (method == "host.start") {
            const lh_error_t rc = engine->ensure_control_runtime().start_hosting();
            if (rc != LH_OK) {
                reply = make_error_json(id_json, rc, rc == LH_ERR_UNSUPPORTED_ROLE ? "ERR_UNSUPPORTED_ROLE" : error_message_for_code(rc));
            } else {
                reply = make_result_json(id_json, "{\"hosting\":true}");
            }
        } else if (method == "input.reset") {
            (void)engine->ensure_control_runtime().reset_input_state();
            reply = make_result_json(id_json, "{\"reset\":true}");
        } else if (method == "input.key" || method == "input.key_tap") {
            const bool tap = method == "input.key_tap";
            const auto* hid_v = params ? params->find("hidUsage") : nullptr;
            const auto* pressed_v = params ? params->find("pressed") : nullptr;
            if (!hid_v || !hid_v->is_int() || hid_v->as_int() < 1 || hid_v->as_int() > 65535
                || (tap ? pressed_v != nullptr : !pressed_v || !pressed_v->is_bool())) {
                reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "invalid hidUsage or pressed");
            } else {
                std::uint8_t mod_mask = 0u;
                if (const auto* m_v = params->find("modifierMask")) {
                    if (!m_v->is_int() || m_v->as_int() < 0 || m_v->as_int() > 255) {
                        reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "modifierMask must be 0..255");
                        goto send_reply;
                    }
                    mod_mask = static_cast<std::uint8_t>(m_v->as_int());
                }
                const auto hid = static_cast<std::uint16_t>(hid_v->as_int());
                auto& runtime = engine->ensure_control_runtime();
                const lh_error_t rc = tap ? runtime.send_key_tap(hid, mod_mask)
                                          : runtime.send_key_event(hid, pressed_v->as_bool(), mod_mask);
                if (rc != LH_OK) {
                    reply = make_error_json(id_json, rc, error_message_for_code(rc));
                } else {
                    reply = make_result_json(id_json, "{\"sent\":true}");
                }
            }
        } else if (method == "input.ctrl_alt_del") {
            const lh_error_t rc = engine->ensure_control_runtime().send_ctrl_alt_del();
            if (rc != LH_OK) {
                reply = make_error_json(id_json, rc, error_message_for_code(rc));
            } else {
                reply = make_result_json(id_json, "{\"sent\":true}");
            }
        } else if (method == "session.disconnect") {
            (void)engine->ensure_control_runtime().disconnect_session();
            reply = make_result_json(id_json, "{\"disconnected\":true}");
        } else {
            reply = make_error_json(id_json, LH_ERR_INVALID_ARG, "unknown method");
        }

send_reply:
        return reply;
    }

    void handle_ws_frames(Connection& conn, lh_engine_t* engine) {
        while (!conn.closed && !conn.close_after_write) {
            if (conn.read_buf.size() < 2u) return;
            const std::uint8_t b0 = static_cast<std::uint8_t>(conn.read_buf[0]);
            const std::uint8_t b1 = static_cast<std::uint8_t>(conn.read_buf[1]);
            const bool fin = (b0 & 0x80u) != 0u;
            const std::uint8_t rsv = static_cast<std::uint8_t>(b0 & 0x70u);
            const std::uint8_t opcode = static_cast<std::uint8_t>(b0 & 0x0fu);
            const bool masked = (b1 & 0x80u) != 0u;
            const std::uint8_t len7 = static_cast<std::uint8_t>(b1 & 0x7fu);

            if (rsv != 0u || !masked) {
                queue_ws_close(conn, 1002u);
                return;
            }

            std::size_t header_len = 2u;
            std::uint64_t payload_len = len7;
            if (len7 == 126u) {
                if (conn.read_buf.size() < 4u) return;
                payload_len = (static_cast<std::uint64_t>(static_cast<std::uint8_t>(conn.read_buf[2])) << 8)
                    | static_cast<std::uint64_t>(static_cast<std::uint8_t>(conn.read_buf[3]));
                header_len = 4u;
            } else if (len7 == 127u) {
                if (conn.read_buf.size() < 10u) return;
                payload_len = 0;
                for (std::size_t i = 0; i < 8u; ++i) {
                    payload_len = (payload_len << 8)
                        | static_cast<std::uint64_t>(static_cast<std::uint8_t>(conn.read_buf[2u + i]));
                }
                if ((payload_len & (std::uint64_t{1} << 63)) != 0u) {
                    queue_ws_close(conn, 1002u);
                    return;
                }
                header_len = 10u;
            }

            const bool is_control = (opcode >= 0x8u);
            if (is_control && (!fin || payload_len > 125u)) {
                queue_ws_close(conn, 1002u);
                return;
            }

            if (payload_len > kMaxWsMessageBytes) {
                queue_ws_close(conn, 1009u);
                return;
            }
            if (!is_control && conn.fragment_active && (conn.fragment_buf.size() + payload_len > kMaxWsMessageBytes)) {
                queue_ws_close(conn, 1009u);
                return;
            }

            const std::size_t frame_bytes = header_len + 4u + static_cast<std::size_t>(payload_len);
            if (conn.read_buf.size() < frame_bytes) return;

            std::array<std::uint8_t, 4> mask_key{};
            for (std::size_t i = 0; i < 4u; ++i) {
                mask_key[i] = static_cast<std::uint8_t>(conn.read_buf[header_len + i]);
            }

            std::string payload(static_cast<std::size_t>(payload_len), '\0');
            for (std::size_t i = 0; i < payload.size(); ++i) {
                const std::uint8_t raw = static_cast<std::uint8_t>(conn.read_buf[header_len + 4u + i]);
                payload[i] = static_cast<char>(raw ^ mask_key[i % 4u]);
            }
            conn.read_buf.erase(0, frame_bytes);

            if (opcode == 0x8u) {
                if (payload.size() == 1u) {
                    queue_ws_close(conn, 1002u);
                    return;
                }
                std::uint16_t close_code = 1000u;
                if (payload.size() >= 2u) {
                    close_code = static_cast<std::uint16_t>(
                        (static_cast<std::uint16_t>(static_cast<std::uint8_t>(payload[0])) << 8)
                        | static_cast<std::uint16_t>(static_cast<std::uint8_t>(payload[1]))
                    );
                    if (!is_valid_ws_close_code(close_code)) {
                        queue_ws_close(conn, 1002u);
                        return;
                    }
                    if (!is_valid_utf8(std::string_view(payload.data() + 2u, payload.size() - 2u))) {
                        queue_ws_close(conn, 1007u);
                        return;
                    }
                }
                queue_ws_close(conn, close_code);
                return;
            }
            if (opcode == 0x9u) {
                std::string pong;
                append_ws_frame(pong, 0xAu, payload);
                queue_send(conn, pong);
                continue;
            }
            if (opcode == 0xAu) {
                continue;
            }
            if (opcode == 0x2u) {
                queue_ws_close(conn, 1003u);
                return;
            }
            if (opcode == 0x1u) {
                if (conn.fragment_active) {
                    queue_ws_close(conn, 1002u);
                    return;
                }
                if (fin) {
                    if (!is_valid_utf8(payload)) {
                        queue_ws_close(conn, 1007u);
                        return;
                    }
                    handle_rpc_message(conn, payload, engine);
                } else {
                    conn.fragment_active = true;
                    conn.fragment_opcode = opcode;
                    conn.fragment_buf = std::move(payload);
                }
                continue;
            }
            if (opcode == 0x0u) {
                if (!conn.fragment_active) {
                    queue_ws_close(conn, 1002u);
                    return;
                }
                conn.fragment_buf.append(payload);
                if (fin) {
                    conn.fragment_active = false;
                    std::string full = std::move(conn.fragment_buf);
                    conn.fragment_buf.clear();
                    if (!is_valid_utf8(full)) {
                        queue_ws_close(conn, 1007u);
                        return;
                    }
                    handle_rpc_message(conn, full, engine);
                }
                continue;
            }

            queue_ws_close(conn, 1002u);
            return;
        }
    }
};

IpcServer::IpcServer(lh_engine_t* engine) : impl_(std::make_unique<Impl>(*this)), engine_(engine) {}

IpcServer::~IpcServer() {
    (void)stop();
}

lh_error_t IpcServer::start(const char* endpoint_file_utf8, std::uint16_t* out_port) {
    if (out_port != nullptr) *out_port = 0;
    {
        std::lock_guard<std::mutex> lock(outbound_mu_);
        if (running_) return LH_ERR_INVALID_STATE;
    }
    if (!crypto::ensure_initialized()) return LH_ERR_CRYPTO;

#ifdef _WIN32
    WSADATA wsa{};
    if (::WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return LH_ERR_IO;
    }
    impl_->wsa_initialized = true;
#endif

    if (!impl_->init_wakeup()) {
        impl_->cleanup_handles();
        return LH_ERR_IO;
    }

    NativeSocket listen_sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == kInvalidSocket) {
        impl_->cleanup_handles();
        return LH_ERR_IO;
    }
    set_cloexec_and_nosigpipe(listen_sock);

#ifdef _WIN32
    // WinSock2 requires SO_EXCLUSIVEADDRUSE (never SO_REUSEADDR) to block loopback hijacking.
    int exclusive = 1;
    if (::setsockopt(listen_sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) != 0) {
        close_socket(listen_sock);
        impl_->cleanup_handles();
        return LH_ERR_IO;
    }
#endif

    if (!set_nonblocking(listen_sock)) {
        close_socket(listen_sock);
        impl_->cleanup_handles();
        return LH_ERR_IO;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(listen_sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_socket(listen_sock);
        impl_->cleanup_handles();
        return LH_ERR_IO;
    }
    if (::listen(listen_sock, 16) != 0) {
        close_socket(listen_sock);
        impl_->cleanup_handles();
        return LH_ERR_IO;
    }

    sockaddr_in bound{};
#ifdef _WIN32
    int bound_len = sizeof(bound);
#else
    socklen_t bound_len = sizeof(bound);
#endif
    if (::getsockname(listen_sock, reinterpret_cast<sockaddr*>(&bound), &bound_len) != 0) {
        close_socket(listen_sock);
        impl_->cleanup_handles();
        return LH_ERR_IO;
    }

    const std::uint16_t bound_port = ntohs(bound.sin_port);
    if (bound_port == 0u) {
        close_socket(listen_sock);
        impl_->cleanup_handles();
        return LH_ERR_IO;
    }

    bearer_token_ = crypto::random_hex(kBearerEntropyBytes);
    if (bearer_token_.size() != kBearerHexLen) {
        crypto::secure_zero(bearer_token_);
        close_socket(listen_sock);
        impl_->cleanup_handles();
        return LH_ERR_CRYPTO;
    }

    if (endpoint_file_utf8 != nullptr && endpoint_file_utf8[0] != '\0') {
        const std::string endpoint_json = "{\"url\":\"ws://127.0.0.1:" + std::to_string(bound_port)
            + "/ipc\",\"port\":" + std::to_string(bound_port)
            + ",\"token\":\"" + bearer_token_ + "\"}\n";
        const lh_error_t file_rc = write_endpoint_file_atomic(endpoint_file_utf8, endpoint_json);
        if (file_rc != LH_OK) {
            crypto::secure_zero(bearer_token_);
            close_socket(listen_sock);
            impl_->cleanup_handles();
            return file_rc;
        }
        endpoint_file_path_ = endpoint_file_utf8;
    }

    impl_->listen_sock = listen_sock;
    port_ = bound_port;
    {
        std::lock_guard<std::mutex> lock(outbound_mu_);
        stop_requested_ = false;
        running_ = true;
    }

    impl_->control_thread = std::thread([this] { impl_->run_control_requests(); });
    io_thread_ = std::thread([this]() {
        while (true) {
            std::vector<Impl::Outbound> messages;
            {
                std::lock_guard<std::mutex> lock(outbound_mu_);
                if (stop_requested_) break;
                messages.swap(impl_->outbound);
            }
            if (!messages.empty()) {
                for (const auto& msg : messages) {
                    std::string frame;
                    append_ws_frame(frame, 0x1u, msg.payload);
                    for (auto& conn : impl_->connections) {
                        if (msg.recipient != 0 && msg.recipient != conn.id) continue;
                        if (conn.upgraded && !conn.closed && !conn.close_after_write) {
                            impl_->queue_send(conn, frame);
                            impl_->flush_connection(conn);
                        }
                    }
                }
            }

            const auto now = std::chrono::steady_clock::now();
            int timeout_ms = 500;
            for (auto& conn : impl_->connections) {
                if (!conn.upgraded && !conn.closed) {
                    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - conn.connected_at);
                    if (elapsed >= kHandshakeTimeout) {
                        conn.closed = true;
                    } else {
                        const int rem = static_cast<int>((kHandshakeTimeout - elapsed).count());
                        timeout_ms = std::min(timeout_ms, std::max(1, rem));
                    }
                }
                if (conn.half_closed && !conn.closed) {
                    if (now >= conn.close_deadline) {
                        conn.closed = true;
                    } else {
                        const int rem = static_cast<int>(
                            std::chrono::duration_cast<std::chrono::milliseconds>(conn.close_deadline - now).count());
                        timeout_ms = std::min(timeout_ms, std::max(1, rem));
                    }
                }
            }

            impl_->connections.erase(
                std::remove_if(impl_->connections.begin(), impl_->connections.end(), [this](Impl::Connection& c) {
                    if (c.closed) {
                        {
                            std::lock_guard lock(outbound_mu_);
                            std::erase_if(impl_->requests, [&](const auto& req) { return req.connection == c.id; });
                        }
                        close_socket(c.sock);
                        c.sock = kInvalidSocket;
                        return true;
                    }
                    return false;
                }),
                impl_->connections.end()
            );

#ifdef _WIN32
            std::vector<WSAPOLLFD> pfds;
            pfds.reserve(2u + impl_->connections.size());
            pfds.push_back(WSAPOLLFD{impl_->wake_read, POLLRDNORM, 0});
            pfds.push_back(WSAPOLLFD{impl_->listen_sock, POLLRDNORM, 0});
            for (const auto& conn : impl_->connections) {
                SHORT events = (!conn.close_after_write || conn.half_closed) ? POLLRDNORM : 0;
                if (!conn.write_buf.empty()) events |= POLLWRNORM;
                pfds.push_back(WSAPOLLFD{conn.sock, events, 0});
            }
            const int ready = ::WSAPoll(pfds.data(), static_cast<ULONG>(pfds.size()), timeout_ms);
            if (ready <= 0) continue;
            constexpr SHORT kReadMask = POLLRDNORM | POLLHUP | POLLERR;
            constexpr SHORT kWriteMask = POLLWRNORM;
#else
            std::vector<pollfd> pfds;
            pfds.reserve(2u + impl_->connections.size());
            pfds.push_back(pollfd{impl_->wake_read, POLLIN, 0});
            pfds.push_back(pollfd{impl_->listen_sock, POLLIN, 0});
            for (const auto& conn : impl_->connections) {
                short events = (!conn.close_after_write || conn.half_closed) ? POLLIN : 0;
                if (!conn.write_buf.empty()) events |= POLLOUT;
                pfds.push_back(pollfd{conn.sock, events, 0});
            }
            const int ready = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
            if (ready <= 0) continue;
            constexpr short kReadMask = POLLIN | POLLHUP | POLLERR;
            constexpr short kWriteMask = POLLOUT;
#endif

            if ((pfds[0].revents & kReadMask) != 0) {
                impl_->drain_wakeup();
            }

            if ((pfds[1].revents & kReadMask) != 0) {
                while (true) {
                    sockaddr_in peer{};
#ifdef _WIN32
                    int peer_len = sizeof(peer);
#else
                    socklen_t peer_len = sizeof(peer);
#endif
                    NativeSocket client = ::accept(impl_->listen_sock, reinterpret_cast<sockaddr*>(&peer), &peer_len);
                    if (client == kInvalidSocket) break;

                    if (peer.sin_family != AF_INET
                        || ntohl(peer.sin_addr.s_addr) != INADDR_LOOPBACK
                        || impl_->connections.size() >= kMaxConnections) {
                        close_socket(client);
                        continue;
                    }
                    set_cloexec_and_nosigpipe(client);
                    if (!set_nonblocking(client)) {
                        close_socket(client);
                        continue;
                    }
                    set_tcp_nodelay(client);

                    Impl::Connection conn;
                    conn.id = impl_->next_connection++;
                    conn.sock = client;
                    conn.connected_at = std::chrono::steady_clock::now();
                    impl_->connections.push_back(std::move(conn));
                }
            }

            const std::size_t existing_count = pfds.size() - 2u;
            for (std::size_t i = 0; i < existing_count; ++i) {
                auto& conn = impl_->connections[i];
                const auto revents = pfds[2u + i].revents;

                if ((revents & kReadMask) != 0 && conn.half_closed && !conn.closed) {
                    impl_->drain_half_closed(conn);
                    continue;
                }
                if ((revents & kReadMask) != 0 && !conn.closed && !conn.close_after_write) {
                    char chunk[4096];
                    bool peer_eof = false;
                    while (!conn.closed && !conn.close_after_write) {
                        const std::ptrdiff_t n = socket_recv(conn.sock, chunk, sizeof(chunk));
                        if (n > 0) {
                            conn.read_buf.append(chunk, static_cast<std::size_t>(n));
                            if (!conn.upgraded) {
                                impl_->handle_handshake(conn, port_, bearer_token_);
                            }
                            if (conn.upgraded && !conn.closed && !conn.close_after_write) {
                                impl_->handle_ws_frames(conn, engine_);
                            }
                            if (!conn.closed && !conn.close_after_write && conn.write_buf.size() >= 65536u) {
                                impl_->flush_connection(conn);
                            }
                        } else if (n == 0) {
                            peer_eof = true;
                            break;
                        } else if (last_error_would_block()) {
                            break;
                        } else {
                            conn.closed = true;
                            break;
                        }
                    }

                    if (peer_eof && !conn.closed) {
                        if (!conn.close_after_write) {
                            if (!conn.upgraded) {
                                impl_->handle_handshake(conn, port_, bearer_token_);
                            }
                            if (conn.upgraded && !conn.closed && !conn.close_after_write) {
                                impl_->handle_ws_frames(conn, engine_);
                            }
                        }
                        if (conn.write_buf.empty()) {
                            conn.closed = true;
                        } else {
                            conn.close_after_write = true;
                        }
                    }
                }

                if (((revents & kWriteMask) != 0 || !conn.write_buf.empty()) && !conn.closed) {
                    impl_->flush_connection(conn);
                }
            }
        }
    });

    if (out_port != nullptr) *out_port = bound_port;
    return LH_OK;
}

lh_error_t IpcServer::stop() {
    if ((io_thread_.joinable() && io_thread_.get_id() == std::this_thread::get_id())
        || (impl_->control_thread.joinable() && impl_->control_thread.get_id() == std::this_thread::get_id())) {
        return LH_ERR_WOULD_DEADLOCK;
    }

    {
        std::lock_guard<std::mutex> lock(outbound_mu_);
        stop_requested_ = true;
        impl_->requests.clear();
        impl_->work_ready.notify_one();
        if (running_) {
            impl_->signal_wakeup_locked();
        }
    }

    if (io_thread_.joinable()) {
        io_thread_.join();
    }
    if (impl_->control_thread.joinable()) impl_->control_thread.join();

    {
        std::lock_guard<std::mutex> lock(outbound_mu_);
        running_ = false;
        stop_requested_ = true;
        impl_->outbound.clear();
        impl_->close_wake_write_locked();
    }

    impl_->cleanup_handles();
    crypto::secure_zero(bearer_token_);
    remove_endpoint_file(endpoint_file_path_);
    endpoint_file_path_.clear();
    port_ = 0;
    return LH_OK;
}

void IpcServer::broadcast_json(std::string payload) {
    std::lock_guard<std::mutex> lock(outbound_mu_);
    if (!running_ || stop_requested_) return;
    impl_->outbound.push_back({0, std::move(payload)});
    impl_->signal_wakeup_locked();
}

}
