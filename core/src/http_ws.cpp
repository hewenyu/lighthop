#include "lighthop/http_ws.hpp"
#include "lighthop/crypto.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <limits>
#include <mutex>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using NativeSock = SOCKET;
static constexpr NativeSock kBadSock = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
using NativeSock = int;
static constexpr NativeSock kBadSock = -1;
#endif

#if defined(LIGHTHOP_HAS_OPENSSL)
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

namespace lighthop::net {

namespace {

#if !defined(__APPLE__) && !defined(_WIN32)
void close_native_sock(NativeSock s) noexcept {
    if (s == kBadSock) return;
    ::close(s);
}

void shutdown_native_sock(NativeSock s) noexcept {
    if (s == kBadSock) return;
    (void)::shutdown(s, SHUT_RDWR);
}
#endif

std::string to_lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string trim_ascii(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.remove_suffix(1);
    return std::string(s);
}

std::string_view trim_ows(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}

bool has_ctl_or_crlf(std::string_view sv) noexcept {
    for (char ch : sv) {
        const auto c = static_cast<unsigned char>(ch);
        if (c < 0x20u || c == 0x7Fu) return true;
    }
    return false;
}

bool is_ascii_digit(char ch) noexcept {
    return ch >= '0' && ch <= '9';
}

bool is_ascii_alpha(char ch) noexcept {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
}

bool parse_strict_u64(std::string_view sv, std::uint64_t& out) noexcept {
    if (sv.empty()) return false;
    for (char ch : sv) {
        if (!is_ascii_digit(ch)) return false;
    }
    std::uint64_t value = 0;
    const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), value);
    if (ec != std::errc{} || ptr != sv.data() + sv.size()) return false;
    out = value;
    return true;
}

bool parse_strict_port(std::string_view sv, std::uint16_t& out) noexcept {
    if (sv.empty() || sv.front() == '0') return false;
    for (char ch : sv) {
        if (!is_ascii_digit(ch)) return false;
    }
    std::uint16_t value = 0;
    const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), value);
    if (ec != std::errc{} || ptr != sv.data() + sv.size() || value == 0u) return false;
    out = value;
    return true;
}

bool header_has_token(std::string_view value, std::string_view token_lower) {
    std::size_t pos = 0;
    while (pos <= value.size()) {
        const std::size_t comma = value.find(',', pos);
        const std::size_t end = (comma == std::string_view::npos) ? value.size() : comma;
        if (to_lower_ascii(trim_ows(value.substr(pos, end - pos))) == token_lower) return true;
        if (comma == std::string_view::npos) break;
        pos = comma + 1u;
    }
    return false;
}

bool parse_status_line(std::string_view line, bool require_http11, int& out_status) noexcept {
    if (line.size() < 12u) return false;
    if (line.substr(0, 7u) != "HTTP/1.") return false;
    if (require_http11 ? (line[7] != '1') : (line[7] != '0' && line[7] != '1')) return false;
    if (line[8] != ' ') return false;
    if (!is_ascii_digit(line[9]) || !is_ascii_digit(line[10]) || !is_ascii_digit(line[11])) return false;
    if (line.size() > 12u && line[12] != ' ') return false;
    const int status = (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0');
    if (status < 100 || status > 599) return false;
    out_status = status;
    return true;
}

#if !defined(__APPLE__) && !defined(_WIN32)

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

void append_host_header(std::string& req, const ParsedUrl& parsed) {
    req.append("Host: ");
    if (parsed.host.find(':') != std::string::npos) {
        req.append("[").append(parsed.host).append("]");
    } else {
        req.append(parsed.host);
    }
    if ((parsed.is_tls && parsed.port != 443u) || (!parsed.is_tls && parsed.port != 80u)) {
        req.append(":").append(std::to_string(parsed.port));
    }
}

int remaining_ms_until(std::chrono::steady_clock::time_point deadline) noexcept {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return 0;
    const auto diff = deadline - now;
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(diff).count();
    if (ms <= 0) return 1;
    return static_cast<int>(std::min<std::int64_t>(ms, std::numeric_limits<int>::max()));
}

bool set_socket_nonblocking(NativeSock s) noexcept {
#ifdef _WIN32
    u_long nonblock = 1;
    return ::ioctlsocket(s, FIONBIO, &nonblock) == 0;
#else
    (void)::fcntl(s, F_SETFD, FD_CLOEXEC);
    const int orig_flags = ::fcntl(s, F_GETFL, 0);
    return orig_flags >= 0 && ::fcntl(s, F_SETFL, orig_flags | O_NONBLOCK) == 0;
#endif
}

bool is_valid_header_name(std::string_view name) noexcept {
    if (name.empty() || has_ctl_or_crlf(name)) return false;
    return name.find(' ') == std::string_view::npos &&
           name.find('\t') == std::string_view::npos &&
           name.find(':') == std::string_view::npos;
}

std::string base64_encode(std::span<const std::uint8_t> in) {
    std::string out;
    out.resize(sodium_base64_encoded_len(in.size(), sodium_base64_VARIANT_ORIGINAL));
    sodium_bin2base64(out.data(), out.size(), in.data(), in.size(), sodium_base64_VARIANT_ORIGINAL);
    if (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

std::array<std::uint8_t, 20> sha1_bytes(std::string_view input) {
    std::uint32_t h0 = 0x67452301u;
    std::uint32_t h1 = 0xEFCDAB89u;
    std::uint32_t h2 = 0x98BADCFEu;
    std::uint32_t h3 = 0x10325476u;
    std::uint32_t h4 = 0xC3D2E1F0u;

    std::vector<std::uint8_t> data(input.begin(), input.end());
    const std::uint64_t bit_len = static_cast<std::uint64_t>(data.size()) * 8u;
    data.push_back(0x80u);
    while ((data.size() % 64u) != 56u) data.push_back(0u);
    for (int i = 7; i >= 0; --i) {
        data.push_back(static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xFFu));
    }

    auto rol = [](std::uint32_t x, unsigned n) noexcept -> std::uint32_t {
        return (x << n) | (x >> (32u - n));
    };

    for (std::size_t off = 0; off < data.size(); off += 64u) {
        std::uint32_t w[80]{};
        for (std::size_t i = 0; i < 16u; ++i) {
            const std::size_t j = off + i * 4u;
            w[i] = (static_cast<std::uint32_t>(data[j]) << 24)
                | (static_cast<std::uint32_t>(data[j + 1u]) << 16)
                | (static_cast<std::uint32_t>(data[j + 2u]) << 8)
                | static_cast<std::uint32_t>(data[j + 3u]);
        }
        for (std::size_t i = 16u; i < 80u; ++i) {
            w[i] = rol(w[i - 3u] ^ w[i - 8u] ^ w[i - 14u] ^ w[i - 16u], 1u);
        }
        std::uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (std::size_t i = 0; i < 80u; ++i) {
            std::uint32_t f = 0, k = 0;
            if (i < 20u) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
            else if (i < 40u) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
            else if (i < 60u) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
            const std::uint32_t tmp = rol(a, 5u) + f + e + k + w[i];
            e = d; d = c; c = rol(b, 30u); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }

    std::array<std::uint8_t, 20> out{};
    const std::uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (std::size_t i = 0; i < 5u; ++i) {
        out[i * 4u] = static_cast<std::uint8_t>((hs[i] >> 24) & 0xFFu);
        out[i * 4u + 1u] = static_cast<std::uint8_t>((hs[i] >> 16) & 0xFFu);
        out[i * 4u + 2u] = static_cast<std::uint8_t>((hs[i] >> 8) & 0xFFu);
        out[i * 4u + 3u] = static_cast<std::uint8_t>(hs[i] & 0xFFu);
    }
    return out;
}

enum class ChunkStatus {
    Complete,
    NeedMore,
    Invalid,
};

ChunkStatus decode_chunked_body(std::string_view src, std::size_t max_bytes, std::string& out_body) {
    out_body.clear();
    std::size_t off = 0;
    while (off < src.size()) {
        const std::size_t crlf = src.find("\r\n", off);
        if (crlf == std::string_view::npos) return ChunkStatus::NeedMore;
        std::string_view size_tok = src.substr(off, crlf - off);
        if (const auto semi = size_tok.find(';'); semi != std::string_view::npos) {
            size_tok = size_tok.substr(0, semi);
            while (!size_tok.empty() && (size_tok.back() == ' ' || size_tok.back() == '\t')) {
                size_tok.remove_suffix(1);
            }
        }
        if (size_tok.empty()) return ChunkStatus::Invalid;
        std::size_t len = 0;
        for (char ch : size_tok) {
            if (len > (max_bytes >> 4)) return ChunkStatus::Invalid;
            unsigned digit = 0;
            if (ch >= '0' && ch <= '9') digit = static_cast<unsigned>(ch - '0');
            else if (ch >= 'a' && ch <= 'f') digit = static_cast<unsigned>(ch - 'a' + 10);
            else if (ch >= 'A' && ch <= 'F') digit = static_cast<unsigned>(ch - 'A' + 10);
            else return ChunkStatus::Invalid;
            len = (len << 4) | digit;
        }
        off = crlf + 2u;
        if (len == 0u) {
            if (off >= src.size()) return ChunkStatus::NeedMore;
            if (src.size() - off == 1u) {
                return (src[off] == '\r') ? ChunkStatus::NeedMore : ChunkStatus::Invalid;
            }
            if (src[off] == '\r' && src[off + 1u] == '\n') return ChunkStatus::Complete;
            const std::size_t trailer_end = src.find("\r\n\r\n", off);
            if (trailer_end == std::string_view::npos) return ChunkStatus::NeedMore;
            std::size_t pos = off;
            while (pos < trailer_end) {
                const std::size_t next = src.find("\r\n", pos);
                const std::size_t end = (next == std::string_view::npos || next > trailer_end) ? trailer_end : next;
                const std::string_view line = src.substr(pos, end - pos);
                const std::size_t colon = line.find(':');
                if (colon == std::string_view::npos || !is_valid_header_name(line.substr(0, colon)) ||
                    has_ctl_or_crlf(line.substr(colon + 1u))) {
                    return ChunkStatus::Invalid;
                }
                if (next == std::string_view::npos || next >= trailer_end) break;
                pos = next + 2u;
            }
            return ChunkStatus::Complete;
        }
        if (src.size() - off < len + 2u) return ChunkStatus::NeedMore;
        if (src[off + len] != '\r' || src[off + len + 1u] != '\n') return ChunkStatus::Invalid;
        if (out_body.size() + len > max_bytes) return ChunkStatus::Invalid;
        out_body.append(src.data() + off, len);
        off += len + 2u;
    }
    return ChunkStatus::NeedMore;
}

lh_error_t parse_ws_handshake_response(std::string_view head, std::string_view expected_accept) {
    const std::size_t line_end = head.find("\r\n");
    const std::string_view status_line = (line_end == std::string_view::npos) ? head : head.substr(0, line_end);
    int status = 0;
    if (!parse_status_line(status_line, /*require_http11=*/true, status)) return LH_ERR_IO;
    if (status == 401 || status == 403) return LH_ERR_AUTH_FAILED;
    if (status != 101) return LH_ERR_IO;

    bool has_upgrade = false;
    bool has_connection = false;
    bool seen_accept = false;
    std::string accept_val;

    std::size_t pos = (line_end == std::string_view::npos) ? head.size() : line_end + 2u;
    while (pos < head.size()) {
        const std::size_t next = head.find("\r\n", pos);
        const std::string_view line = head.substr(pos, next == std::string_view::npos ? std::string_view::npos : next - pos);
        const std::size_t colon = line.find(':');
        if (colon == std::string_view::npos) return LH_ERR_IO;
        const std::string_view raw_key = line.substr(0, colon);
        const std::string_view raw_val = line.substr(colon + 1u);
        if (!is_valid_header_name(raw_key) || has_ctl_or_crlf(raw_val)) return LH_ERR_IO;
        const std::string key = to_lower_ascii(raw_key);
        const std::string_view val = trim_ows(raw_val);
        if (key == "upgrade" && header_has_token(val, "websocket")) {
            has_upgrade = true;
        } else if (key == "connection" && header_has_token(val, "upgrade")) {
            has_connection = true;
        } else if (key == "sec-websocket-accept") {
            if (seen_accept && accept_val != val) return LH_ERR_IO;
            seen_accept = true;
            accept_val = std::string(val);
        }
        if (next == std::string_view::npos) break;
        pos = next + 2u;
    }

    if (!has_upgrade || !has_connection || !seen_accept) return LH_ERR_IO;
    return crypto::constant_time_equals(accept_val, expected_accept) ? LH_OK : LH_ERR_IO;
}

class TcpTlsStream {
public:
    enum class IoStatus {
        Ok,
        Eof,
        WantRead,
        WantWrite,
        Error,
    };

    struct IoResult {
        IoStatus status = IoStatus::Error;
        std::size_t bytes = 0;
    };

    ~TcpTlsStream() { close(); }

    // Socket remains non-blocking for its entire lifecycle so TLS handshakes, reads, and writes obey deadlines.
    lh_error_t connect(const ParsedUrl& url, const TlsOptions& tls) {
        if (url.is_tls) {
#if !defined(LIGHTHOP_HAS_OPENSSL)
            (void)tls;
            return LH_ERR_IO;
#endif
        } else if (!tls.allow_insecure_http) {
            return LH_ERR_AUTH_FAILED;
        }

        struct addrinfo hints{};
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_family = AF_UNSPEC;
        const std::string port_str = std::to_string(url.port);
        struct addrinfo* res = nullptr;
        if (::getaddrinfo(url.host.c_str(), port_str.c_str(), &hints, &res) != 0 || res == nullptr) {
            return LH_ERR_IO;
        }
        const int connect_timeout_ms = tls.timeout_ms > 0 ? tls.timeout_ms : 5000;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(connect_timeout_ms);
        bool timed_out = false;

        for (auto* p = res; p != nullptr; p = p->ai_next) {
            if (std::chrono::steady_clock::now() >= deadline) {
                timed_out = true;
                break;
            }
            NativeSock s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (s == kBadSock) continue;
            if (!set_socket_nonblocking(s)) {
                close_native_sock(s);
                continue;
            }
#ifdef _WIN32
            const int rc = ::connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
            bool connected = (rc == 0);
            if (!connected && ::WSAGetLastError() == WSAEWOULDBLOCK) {
                const int pr = wait_socket_until(s, /*want_write=*/true, deadline);
                if (pr == 0) {
                    timed_out = true;
                    close_native_sock(s);
                    break;
                }
                if (pr > 0) {
                    int err = 0;
                    int err_len = sizeof(err);
                    connected = (::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &err_len) == 0 && err == 0);
                }
            }
#else
            const int rc = ::connect(s, p->ai_addr, p->ai_addrlen);
            bool connected = (rc == 0);
            if (!connected && errno == EINPROGRESS) {
                const int pr = wait_socket_until(s, /*want_write=*/true, deadline);
                if (pr == 0) {
                    timed_out = true;
                    close_native_sock(s);
                    break;
                }
                if (pr > 0) {
                    int err = 0;
                    socklen_t err_len = sizeof(err);
                    connected = (::getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &err_len) == 0 && err == 0);
                }
            }
#endif
            if (connected) {
                sock_ = s;
                break;
            }
            close_native_sock(s);
        }
        ::freeaddrinfo(res);
        if (sock_ == kBadSock) return timed_out ? LH_ERR_TIMEOUT : LH_ERR_IO;

#if defined(LIGHTHOP_HAS_OPENSSL)
        if (url.is_tls) {
            ssl_ctx_ = ::SSL_CTX_new(::TLS_client_method());
            if (ssl_ctx_ == nullptr) { close(); return LH_ERR_CRYPTO; }
            if (!tls.ca_cert_pem.empty()) {
                if (tls.ca_cert_pem.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
                    close();
                    return LH_ERR_INVALID_ARG;
                }
                X509_STORE* store = ::SSL_CTX_get_cert_store(ssl_ctx_);
                BIO* bio = ::BIO_new_mem_buf(tls.ca_cert_pem.data(), static_cast<int>(tls.ca_cert_pem.size()));
                if (bio == nullptr) { close(); return LH_ERR_CRYPTO; }
                bool added = false;
                while (X509* cert = ::PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
                    if (::X509_STORE_add_cert(store, cert) == 1) added = true;
                    ::X509_free(cert);
                }
                ::BIO_free(bio);
                if (!added) { close(); return LH_ERR_CRYPTO; }
            } else {
                ::SSL_CTX_set_default_verify_paths(ssl_ctx_);
            }
            ::SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_PEER, nullptr);
            ssl_ = ::SSL_new(ssl_ctx_);
            if (ssl_ == nullptr) { close(); return LH_ERR_CRYPTO; }
            X509_VERIFY_PARAM* param = ::SSL_get0_param(ssl_);
            in_addr v4{};
            in6_addr v6{};
            if (::inet_pton(AF_INET, url.host.c_str(), &v4) == 1 ||
                ::inet_pton(AF_INET6, url.host.c_str(), &v6) == 1) {
                ::X509_VERIFY_PARAM_set1_ip_asc(param, url.host.c_str());
            } else {
                ::SSL_set_tlsext_host_name(ssl_, url.host.c_str());
                ::X509_VERIFY_PARAM_set1_host(param, url.host.c_str(), url.host.size());
            }
            ::SSL_set_fd(ssl_, static_cast<int>(sock_));
            while (true) {
                ::ERR_clear_error();
                const int rc = ::SSL_connect(ssl_);
                if (rc == 1) break;
                const int err = ::SSL_get_error(ssl_, rc);
                if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                    const int pr = wait_socket_until(sock_, err == SSL_ERROR_WANT_WRITE, deadline);
                    if (pr == 0) { close(); return LH_ERR_TIMEOUT; }
                    if (pr < 0) { close(); return LH_ERR_IO; }
                    continue;
                }
                close();
                return LH_ERR_AUTH_FAILED;
            }
        }
#endif
        return LH_OK;
    }

    bool is_tls() const noexcept {
#if defined(LIGHTHOP_HAS_OPENSSL)
        return ssl_ != nullptr;
#else
        return false;
#endif
    }

    bool has_tls_pending() const noexcept {
#if defined(LIGHTHOP_HAS_OPENSSL)
        return ssl_ != nullptr && ::SSL_pending(ssl_) > 0;
#else
        return false;
#endif
    }

    NativeSock raw_socket() const noexcept { return sock_; }

    static int poll_socket(NativeSock s, bool want_write, int timeout_ms) noexcept {
        if (s == kBadSock) return -1;
#ifdef _WIN32
        WSAPOLLFD pfd{s, static_cast<short>(want_write ? POLLWRNORM : POLLRDNORM), 0};
        return ::WSAPoll(&pfd, 1, timeout_ms);
#else
        struct pollfd pfd{s, static_cast<short>(want_write ? POLLOUT : POLLIN), 0};
        return ::poll(&pfd, 1, timeout_ms);
#endif
    }

    static int wait_socket_until(NativeSock s, bool want_write, std::chrono::steady_clock::time_point deadline) noexcept {
        while (true) {
            const int rem = remaining_ms_until(deadline);
            if (rem <= 0) return 0;
            const int pr = poll_socket(s, want_write, rem);
#ifndef _WIN32
            if (pr < 0 && errno == EINTR) continue;
#endif
            return pr;
        }
    }

    IoResult try_write_some(const std::uint8_t* ptr, std::size_t len) noexcept {
        if (sock_ == kBadSock) return {IoStatus::Error, 0};
        const std::size_t chunk = std::min<std::size_t>(len, 65536u);
#if defined(LIGHTHOP_HAS_OPENSSL)
        if (ssl_ != nullptr) {
            ::ERR_clear_error();
            const int n = ::SSL_write(ssl_, ptr, static_cast<int>(chunk));
            if (n > 0) return {IoStatus::Ok, static_cast<std::size_t>(n)};
            const int err = ::SSL_get_error(ssl_, n);
            if (err == SSL_ERROR_WANT_READ) return {IoStatus::WantRead, 0};
            if (err == SSL_ERROR_WANT_WRITE) return {IoStatus::WantWrite, 0};
            if (err == SSL_ERROR_ZERO_RETURN) return {IoStatus::Eof, 0};
            return {IoStatus::Error, 0};
        }
#endif
        while (true) {
#ifdef _WIN32
            const int n = ::send(sock_, reinterpret_cast<const char*>(ptr), static_cast<int>(chunk), 0);
            if (n > 0) return {IoStatus::Ok, static_cast<std::size_t>(n)};
            if (n == 0) return {IoStatus::Eof, 0};
            if (::WSAGetLastError() == WSAEWOULDBLOCK) return {IoStatus::WantWrite, 0};
            return {IoStatus::Error, 0};
#else
            const ssize_t n = ::send(sock_, ptr, chunk, MSG_NOSIGNAL);
            if (n > 0) return {IoStatus::Ok, static_cast<std::size_t>(n)};
            if (n == 0) return {IoStatus::Eof, 0};
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return {IoStatus::WantWrite, 0};
            return {IoStatus::Error, 0};
#endif
        }
    }

    IoResult try_read_some(void* buf, std::size_t cap) noexcept {
        if (sock_ == kBadSock) return {IoStatus::Error, 0};
#if defined(LIGHTHOP_HAS_OPENSSL)
        if (ssl_ != nullptr) {
            ::ERR_clear_error();
            const int n = ::SSL_read(ssl_, buf, static_cast<int>(cap));
            if (n > 0) return {IoStatus::Ok, static_cast<std::size_t>(n)};
            const int err = ::SSL_get_error(ssl_, n);
            if (err == SSL_ERROR_WANT_READ) return {IoStatus::WantRead, 0};
            if (err == SSL_ERROR_WANT_WRITE) return {IoStatus::WantWrite, 0};
            if (err == SSL_ERROR_ZERO_RETURN) return {IoStatus::Eof, 0};
            return {IoStatus::Error, 0};
        }
#endif
        while (true) {
#ifdef _WIN32
            const int n = ::recv(sock_, static_cast<char*>(buf), static_cast<int>(cap), 0);
            if (n > 0) return {IoStatus::Ok, static_cast<std::size_t>(n)};
            if (n == 0) return {IoStatus::Eof, 0};
            if (::WSAGetLastError() == WSAEWOULDBLOCK) return {IoStatus::WantRead, 0};
            return {IoStatus::Error, 0};
#else
            const ssize_t n = ::recv(sock_, buf, cap, 0);
            if (n > 0) return {IoStatus::Ok, static_cast<std::size_t>(n)};
            if (n == 0) return {IoStatus::Eof, 0};
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return {IoStatus::WantRead, 0};
            return {IoStatus::Error, 0};
#endif
        }
    }

    lh_error_t write_all(std::span<const std::uint8_t> data, std::chrono::steady_clock::time_point deadline) noexcept {
        std::size_t off = 0;
        while (off < data.size()) {
            const IoResult r = try_write_some(data.data() + off, data.size() - off);
            if (r.status == IoStatus::Ok) {
                off += r.bytes;
                continue;
            }
            if (r.status == IoStatus::WantRead || r.status == IoStatus::WantWrite) {
                const int pr = wait_socket_until(sock_, r.status == IoStatus::WantWrite, deadline);
                if (pr == 0) return LH_ERR_TIMEOUT;
                if (pr < 0) return LH_ERR_IO;
                continue;
            }
            return LH_ERR_IO;
        }
        return LH_OK;
    }

    bool is_open() const noexcept { return sock_ != kBadSock; }

    void close() noexcept {
#if defined(LIGHTHOP_HAS_OPENSSL)
        if (ssl_ != nullptr) {
            // Avoid waiting for close_notify on half-open peers during teardown.
            ::SSL_set_quiet_shutdown(ssl_, 1);
            ::SSL_shutdown(ssl_);
            ::SSL_free(ssl_);
            ssl_ = nullptr;
        }
        if (ssl_ctx_ != nullptr) {
            ::SSL_CTX_free(ssl_ctx_);
            ssl_ctx_ = nullptr;
        }
#endif
        close_native_sock(sock_);
        sock_ = kBadSock;
    }

private:
    NativeSock sock_ = kBadSock;
#if defined(LIGHTHOP_HAS_OPENSSL)
    SSL_CTX* ssl_ctx_ = nullptr;
    SSL* ssl_ = nullptr;
#endif
};

class PortableHttpClient final : public IHttpClient {
public:
    lh_error_t request(
        std::string_view method,
        std::string_view url,
        const std::map<std::string, std::string>& headers,
        std::string_view body,
        const TlsOptions& tls,
        HttpResponse& out
    ) override {
        out = {};
        ParsedUrl parsed{};
        if (!parse_url(url, parsed)) return LH_ERR_INVALID_ARG;
        if (parsed.scheme != "http" && parsed.scheme != "https") return LH_ERR_INVALID_ARG;

        if (method.empty() || has_ctl_or_crlf(method) || method.find(' ') != std::string_view::npos) {
            return LH_ERR_INVALID_ARG;
        }
        for (const auto& [k, v] : headers) {
            if (!is_valid_header_name(k) || has_ctl_or_crlf(v)) {
                return LH_ERR_INVALID_ARG;
            }
        }

        const int timeout_ms = tls.timeout_ms > 0 ? tls.timeout_ms : 5000;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

        TcpTlsStream stream;
        const lh_error_t crc = stream.connect(parsed, tls);
        if (crc != LH_OK) return crc;

        std::string req;
        req.reserve(256u + body.size());
        req.append(method).append(" ").append(parsed.target).append(" HTTP/1.1\r\n");
        append_host_header(req, parsed);
        req.append("\r\nConnection: close\r\n");
        if (!body.empty()) {
            req.append("Content-Length: ").append(std::to_string(body.size())).append("\r\n");
        }
        for (const auto& [k, v] : headers) {
            const auto lk = to_lower_ascii(k);
            if (lk == "host" || lk == "connection" || lk == "content-length") continue;
            req.append(k).append(": ").append(v).append("\r\n");
        }
        req.append("\r\n").append(body);

        const lh_error_t wrc = stream.write_all(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(req.data()), req.size()), deadline);
        if (wrc != LH_OK) return wrc;

        constexpr std::size_t kMaxHttpBodyBytes = 4u << 20;
        std::string raw;
        char buf[4096];
        bool headers_parsed = false;
        bool chunked = false;
        bool has_content_length = false;
        bool no_body = false;
        std::uint64_t content_length = 0;
        std::size_t body_offset = 0;
        bool wait_for_write = false;
        bool eof = false;

        while (true) {
            if (!headers_parsed) {
                const std::size_t header_end = raw.find("\r\n\r\n");
                if (header_end != std::string::npos) {
                    const std::string_view head(raw.data(), header_end);
                    const std::size_t line_end = head.find("\r\n");
                    const std::string_view status_line = head.substr(0, line_end);
                    if (!parse_status_line(status_line, /*require_http11=*/false, out.status)) return LH_ERR_IO;

                    std::size_t pos = (line_end == std::string_view::npos) ? head.size() : line_end + 2u;
                    while (pos < head.size()) {
                        const std::size_t next = head.find("\r\n", pos);
                        const std::string_view line = head.substr(
                            pos, next == std::string_view::npos ? std::string_view::npos : next - pos);
                        const std::size_t colon = line.find(':');
                        if (colon == std::string_view::npos) return LH_ERR_IO;
                        const std::string_view raw_key = line.substr(0, colon);
                        const std::string_view raw_val = line.substr(colon + 1u);
                        if (!is_valid_header_name(raw_key) || has_ctl_or_crlf(raw_val)) return LH_ERR_IO;
                        const std::string key = to_lower_ascii(raw_key);
                        const std::string val = trim_ascii(raw_val);
                        out.headers[key] = val;
                        if (key == "transfer-encoding") {
                            if (to_lower_ascii(val) != "chunked") return LH_ERR_IO;
                            chunked = true;
                        } else if (key == "content-length") {
                            std::size_t cl_pos = 0;
                            while (cl_pos <= val.size()) {
                                const std::size_t comma = val.find(',', cl_pos);
                                const std::size_t end = (comma == std::string::npos) ? val.size() : comma;
                                std::uint64_t parsed_len = 0;
                                if (!parse_strict_u64(trim_ows(std::string_view(val).substr(cl_pos, end - cl_pos)), parsed_len)) {
                                    return LH_ERR_IO;
                                }
                                if (parsed_len > kMaxHttpBodyBytes) return LH_ERR_IO;
                                if (has_content_length && content_length != parsed_len) return LH_ERR_IO;
                                has_content_length = true;
                                content_length = parsed_len;
                                if (comma == std::string::npos) break;
                                cl_pos = comma + 1u;
                            }
                        }
                        if (next == std::string_view::npos) break;
                        pos = next + 2u;
                    }
                    if (chunked && has_content_length) return LH_ERR_IO;
                    no_body = (method == "HEAD" || out.status == 204 || out.status == 304 ||
                               (out.status >= 100 && out.status < 200));
                    body_offset = header_end + 4u;
                    headers_parsed = true;
                }
            }

            if (headers_parsed) {
                if (no_body) {
                    out.body.clear();
                    return LH_OK;
                }
                const std::string_view body_raw(raw.data() + body_offset, raw.size() - body_offset);
                if (has_content_length && body_raw.size() >= content_length) {
                    out.body.assign(body_raw.data(), static_cast<std::size_t>(content_length));
                    return LH_OK;
                }
                if (chunked) {
                    std::string decoded;
                    const ChunkStatus cs = decode_chunked_body(body_raw, kMaxHttpBodyBytes, decoded);
                    if (cs == ChunkStatus::Complete) {
                        out.body = std::move(decoded);
                        return LH_OK;
                    }
                    if (cs == ChunkStatus::Invalid) return LH_ERR_IO;
                }
            }

            if (eof) break;

            if (wait_for_write || !stream.has_tls_pending()) {
                const int pr = TcpTlsStream::wait_socket_until(stream.raw_socket(), wait_for_write, deadline);
                if (pr == 0) return LH_ERR_TIMEOUT;
                if (pr < 0) return LH_ERR_IO;
            }

            const TcpTlsStream::IoResult r = stream.try_read_some(buf, sizeof(buf));
            if (r.status == TcpTlsStream::IoStatus::Ok) {
                wait_for_write = false;
                raw.append(buf, r.bytes);
                if (raw.size() > kMaxHttpBodyBytes + 65536u) return LH_ERR_IO;
                continue;
            }
            if (r.status == TcpTlsStream::IoStatus::Eof) {
                eof = true;
                continue;
            }
            if (r.status == TcpTlsStream::IoStatus::WantRead) {
                wait_for_write = false;
                continue;
            }
            if (r.status == TcpTlsStream::IoStatus::WantWrite) {
                wait_for_write = true;
                continue;
            }
            return LH_ERR_IO;
        }

        if (!headers_parsed) return LH_ERR_IO;
        const std::string_view body_raw(raw.data() + body_offset, raw.size() - body_offset);
        if (chunked || has_content_length) return LH_ERR_IO;
        if (body_raw.size() > kMaxHttpBodyBytes) return LH_ERR_IO;
        out.body.assign(body_raw);
        return LH_OK;
    }
};

class PortableWsClient final : public IWsClient {
public:
    static constexpr int kWsWriteTimeoutMs = 1500;
    static constexpr int kPollSliceMs = 25;
    static constexpr std::size_t kMaxWsMessageBytes = 512u << 10;
    static constexpr int kMaxConsecutiveControlFrames = 16;

    ~PortableWsClient() override { close(); }

    lh_error_t connect(
        std::string_view url,
        const std::map<std::string, std::string>& headers,
        const TlsOptions& tls
    ) override {
        initiate_shutdown();
        std::lock_guard<std::mutex> rlock(read_mu_);
        std::lock_guard<std::mutex> wlock(write_mu_);
        std::lock_guard<std::mutex> ilock(io_mu_);
        close_io_locked();

        ParsedUrl parsed{};
        if (!parse_url(url, parsed)) return LH_ERR_INVALID_ARG;
        if (parsed.scheme != "ws" && parsed.scheme != "wss") return LH_ERR_INVALID_ARG;
        for (const auto& [k, v] : headers) {
            if (!is_valid_header_name(k) || has_ctl_or_crlf(v)) {
                return LH_ERR_INVALID_ARG;
            }
        }

        const int timeout_ms = tls.timeout_ms > 0 ? tls.timeout_ms : 5000;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

        const lh_error_t crc = stream_.connect(parsed, tls);
        if (crc != LH_OK) return crc;

        std::array<std::uint8_t, 16> nonce{};
        if (!crypto::random_bytes(nonce.data(), nonce.size())) {
            close_io_locked();
            return LH_ERR_CRYPTO;
        }
        const std::string sec_key = base64_encode(nonce);
        const std::string expected_accept_raw = sec_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        const auto sha = sha1_bytes(expected_accept_raw);
        const std::string expected_accept = base64_encode(sha);

        std::string req;
        req.append("GET ").append(parsed.target).append(" HTTP/1.1\r\n");
        append_host_header(req, parsed);
        req.append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n");
        req.append("Sec-WebSocket-Key: ").append(sec_key).append("\r\n");
        for (const auto& [k, v] : headers) {
            const auto lk = to_lower_ascii(k);
            if (lk == "host" || lk == "upgrade" || lk == "connection" ||
                lk == "sec-websocket-version" || lk == "sec-websocket-key") continue;
            req.append(k).append(": ").append(v).append("\r\n");
        }
        req.append("\r\n");

        const lh_error_t wrc = stream_.write_all(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(req.data()), req.size()), deadline);
        if (wrc != LH_OK) {
            close_io_locked();
            return wrc;
        }

        std::size_t header_end = std::string::npos;
        bool want_write = false;
        while (header_end == std::string::npos) {
            if (want_write || !stream_.has_tls_pending()) {
                const int pr = TcpTlsStream::wait_socket_until(stream_.raw_socket(), want_write, deadline);
                if (pr == 0) { close_io_locked(); return LH_ERR_TIMEOUT; }
                if (pr < 0) { close_io_locked(); return LH_ERR_IO; }
            }
            char buf[2048];
            const TcpTlsStream::IoResult r = stream_.try_read_some(buf, sizeof(buf));
            if (r.status == TcpTlsStream::IoStatus::Ok) {
                want_write = false;
                buf_.append(buf, r.bytes);
                if (buf_.size() > 16384u) { close_io_locked(); return LH_ERR_IO; }
                header_end = buf_.find("\r\n\r\n");
                continue;
            }
            if (r.status == TcpTlsStream::IoStatus::WantRead) {
                want_write = false;
                continue;
            }
            if (r.status == TcpTlsStream::IoStatus::WantWrite) {
                want_write = true;
                continue;
            }
            close_io_locked();
            return LH_ERR_IO;
        }

        const std::string_view head(buf_.data(), header_end);
        const lh_error_t hrc = parse_ws_handshake_response(head, expected_accept);
        if (hrc != LH_OK) {
            close_io_locked();
            return hrc;
        }
        buf_.erase(0, header_end + 4u);

        {
            std::lock_guard<std::mutex> sl(shutdown_mu_);
            shutdown_sock_ = stream_.raw_socket();
            ++stream_epoch_locked_;
            stream_epoch_.store(stream_epoch_locked_, std::memory_order_release);
            closed_.store(false, std::memory_order_release);
        }
        return LH_OK;
    }

    lh_error_t send_frame(std::uint8_t opcode, std::span<const std::uint8_t> data) {
        if ((opcode & 0x0Fu) >= 0x8u && data.size() > 125u) return LH_ERR_INVALID_ARG;
        std::lock_guard<std::mutex> wlock(write_mu_);

        std::uint64_t my_epoch = 0;
        NativeSock sock = kBadSock;
        bool is_tls = false;
        {
            std::lock_guard<std::mutex> ilock(io_mu_);
            if (closed_.load(std::memory_order_acquire) || !stream_.is_open()) return LH_ERR_IO;
            my_epoch = stream_epoch_locked_;
            sock = stream_.raw_socket();
            is_tls = stream_.is_tls();
        }

        std::array<std::uint8_t, 4> mask{};
        if (!crypto::random_bytes(mask.data(), mask.size())) return LH_ERR_CRYPTO;

        std::vector<std::uint8_t> frame;
        frame.reserve(14u + data.size());
        frame.push_back(static_cast<std::uint8_t>(0x80u | (opcode & 0x0Fu)));
        const std::size_t n = data.size();
        if (n <= 125u) {
            frame.push_back(static_cast<std::uint8_t>(0x80u | n));
        } else if (n <= 65535u) {
            frame.push_back(0x80u | 126u);
            frame.push_back(static_cast<std::uint8_t>((n >> 8) & 0xFFu));
            frame.push_back(static_cast<std::uint8_t>(n & 0xFFu));
        } else {
            frame.push_back(0x80u | 127u);
            for (int i = 7; i >= 0; --i) {
                frame.push_back(static_cast<std::uint8_t>((static_cast<std::uint64_t>(n) >> (i * 8)) & 0xFFu));
            }
        }
        frame.insert(frame.end(), mask.begin(), mask.end());
        for (std::size_t i = 0; i < n; ++i) {
            frame.push_back(static_cast<std::uint8_t>(data[i] ^ mask[i & 3u]));
        }

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kWsWriteTimeoutMs);
        std::size_t off = 0;
        while (off < frame.size()) {
            TcpTlsStream::IoResult r{};
            {
                std::lock_guard<std::mutex> ilock(io_mu_);
                if (closed_.load(std::memory_order_acquire) ||
                    stream_epoch_locked_ != my_epoch ||
                    !stream_.is_open()) {
                    return LH_ERR_IO;
                }
                r = stream_.try_write_some(frame.data() + off, frame.size() - off);
                if (r.status == TcpTlsStream::IoStatus::Ok) {
                    off += r.bytes;
                    if (is_tls && tls_write_retry_) {
                        tls_write_retry_ = false;
                        tls_retry_cv_.notify_all();
                    }
                    continue;
                }
                if (r.status == TcpTlsStream::IoStatus::WantRead || r.status == TcpTlsStream::IoStatus::WantWrite) {
                    if (is_tls) tls_write_retry_ = true;
                } else {
                    close_io_locked();
                    return LH_ERR_IO;
                }
            }

            const bool want_write = (r.status == TcpTlsStream::IoStatus::WantWrite);
            while (true) {
                if (closed_.load(std::memory_order_acquire) ||
                    stream_epoch_.load(std::memory_order_acquire) != my_epoch) {
                    return LH_ERR_IO;
                }
                const int rem = remaining_ms_until(deadline);
                if (rem <= 0) {
                    abort_and_close(my_epoch);
                    return LH_ERR_TIMEOUT;
                }
                const int pr = TcpTlsStream::poll_socket(sock, want_write, std::min(rem, kPollSliceMs));
#ifndef _WIN32
                if (pr < 0 && errno == EINTR) continue;
#endif
                if (pr < 0) {
                    abort_and_close(my_epoch);
                    return LH_ERR_IO;
                }
                if (pr > 0) break;
            }
        }
        return LH_OK;
    }

    lh_error_t send_text(std::string_view text) override {
        return send_frame(0x1u, std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
    }

    lh_error_t send_binary(std::span<const std::uint8_t> data) override {
        return send_frame(0x2u, data);
    }

    lh_error_t recv(WsMessage& out, int timeout_ms) override {
        out = {};
        const auto wait_ms = (timeout_ms >= 0) ? timeout_ms : 500;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
        bool first_poll = true;
        bool want_write = false;
        int consecutive_control_frames = 0;
        bool epoch_initialized = false;
        std::uint64_t my_epoch = 0;

        std::lock_guard<std::mutex> rlock(read_mu_);
        while (true) {
            bool tls_ready = false;
            bool wait_for_tls_retry = false;
            NativeSock sock = kBadSock;
            std::uint8_t action_send_op = 0;
            bool action_abort = false;
            std::vector<std::uint8_t> action_payload;
            {
                std::unique_lock<std::mutex> ilock(io_mu_);
                if (!epoch_initialized) {
                    if (closed_.load(std::memory_order_acquire) || !stream_.is_open()) return LH_ERR_IO;
                    my_epoch = stream_epoch_locked_;
                    epoch_initialized = true;
                } else if (closed_.load(std::memory_order_acquire) ||
                           stream_epoch_locked_ != my_epoch ||
                           !stream_.is_open()) {
                    return LH_ERR_IO;
                }

                if (buf_.size() >= 2u) {
                    const std::uint8_t b0 = static_cast<std::uint8_t>(buf_[0]);
                    const std::uint8_t b1 = static_cast<std::uint8_t>(buf_[1]);
                    const bool fin = (b0 & 0x80u) != 0u;
                    const bool rsv_nonzero = (b0 & 0x70u) != 0u;
                    const std::uint8_t op = static_cast<std::uint8_t>(b0 & 0x0Fu);
                    const bool masked = (b1 & 0x80u) != 0u;
                    if (rsv_nonzero || (op >= 0x3u && op <= 0x7u) || op >= 0xBu) {
                        close_io_locked();
                        return LH_ERR_IO;
                    }
                    std::uint64_t len = b1 & 0x7Fu;
                    std::size_t hdr = 2u;
                    bool complete_hdr = true;
                    if (len == 126u) {
                        if (buf_.size() < 4u) complete_hdr = false;
                        else {
                            len = (static_cast<std::uint64_t>(static_cast<std::uint8_t>(buf_[2])) << 8)
                                | static_cast<std::uint8_t>(buf_[3]);
                            hdr = 4u;
                        }
                    } else if (len == 127u) {
                        if (buf_.size() < 10u) complete_hdr = false;
                        else {
                            len = 0;
                            for (std::size_t i = 0; i < 8u; ++i) {
                                len = (len << 8) | static_cast<std::uint8_t>(buf_[2u + i]);
                            }
                            hdr = 10u;
                        }
                    }
                    if (complete_hdr) {
                        if (masked) hdr += 4u;
                        if (len > kMaxWsMessageBytes || (op >= 0x8u && (!fin || len > 125u))) {
                            close_io_locked();
                            return LH_ERR_IO;
                        }
                        if (buf_.size() >= hdr + static_cast<std::size_t>(len)) {
                            std::vector<std::uint8_t> payload(
                                buf_.begin() + static_cast<std::ptrdiff_t>(hdr),
                                buf_.begin() + static_cast<std::ptrdiff_t>(hdr + static_cast<std::size_t>(len)));
                            if (masked) {
                                const std::size_t mask_off = hdr - 4u;
                                for (std::size_t i = 0; i < payload.size(); ++i) {
                                    payload[i] ^= static_cast<std::uint8_t>(buf_[mask_off + (i & 3u)]);
                                }
                            }
                            buf_.erase(0, hdr + static_cast<std::size_t>(len));
                            if (op == 0x9u || op == 0xAu) {
                                if (++consecutive_control_frames > kMaxConsecutiveControlFrames) {
                                    close_io_locked();
                                    return LH_ERR_IO;
                                }
                                if (op == 0xAu) continue;
                                action_send_op = 0xAu;
                                action_payload = std::move(payload);
                            } else if (op == 0x8u) {
                                std::uint16_t reply_code = 1000u;
                                if (payload.size() == 1u) {
                                    reply_code = 1002u;
                                } else if (payload.size() >= 2u) {
                                    const std::string_view reason(
                                        reinterpret_cast<const char*>(payload.data() + 2u), payload.size() - 2u);
                                    if (!is_valid_utf8(reason)) reply_code = 1007u;
                                }
                                action_send_op = 0x8u;
                                action_abort = true;
                                action_payload = {
                                    static_cast<std::uint8_t>((reply_code >> 8) & 0xFFu),
                                    static_cast<std::uint8_t>(reply_code & 0xFFu),
                                };
                            } else if (op == 0x1u || op == 0x2u) {
                                consecutive_control_frames = 0;
                                if (frag_active_) {
                                    close_io_locked();
                                    return LH_ERR_IO;
                                }
                                if (fin) {
                                    if (op == 0x1u && !is_valid_utf8(std::string_view(
                                            reinterpret_cast<const char*>(payload.data()), payload.size()))) {
                                        action_send_op = 0x8u;
                                        action_abort = true;
                                        action_payload = {0x03u, 0xEFu};
                                    } else {
                                        out.opcode = (op == 0x1u) ? WsOpcode::Text : WsOpcode::Binary;
                                        out.data = std::move(payload);
                                        return LH_OK;
                                    }
                                } else {
                                    frag_active_ = true;
                                    frag_opcode_ = op;
                                    frag_buf_ = std::move(payload);
                                    continue;
                                }
                            } else if (op == 0x0u) {
                                consecutive_control_frames = 0;
                                if (!frag_active_ || frag_buf_.size() + payload.size() > kMaxWsMessageBytes) {
                                    close_io_locked();
                                    return LH_ERR_IO;
                                }
                                frag_buf_.insert(frag_buf_.end(), payload.begin(), payload.end());
                                if (fin) {
                                    frag_active_ = false;
                                    const std::uint8_t msg_op = frag_opcode_;
                                    frag_opcode_ = 0;
                                    std::vector<std::uint8_t> complete = std::move(frag_buf_);
                                    frag_buf_.clear();
                                    if (msg_op == 0x1u && !is_valid_utf8(std::string_view(
                                            reinterpret_cast<const char*>(complete.data()), complete.size()))) {
                                        action_send_op = 0x8u;
                                        action_abort = true;
                                        action_payload = {0x03u, 0xEFu};
                                    } else {
                                        out.opcode = (msg_op == 0x1u) ? WsOpcode::Text : WsOpcode::Binary;
                                        out.data = std::move(complete);
                                        return LH_OK;
                                    }
                                } else {
                                    continue;
                                }
                            } else {
                                close_io_locked();
                                return LH_ERR_IO;
                            }
                        }
                    }
                }

                if (action_send_op == 0u) {
                    if (tls_write_retry_) {
                        if (wait_ms == 0) return LH_ERR_TIMEOUT;
                        const int rem = remaining_ms_until(deadline);
                        if (rem <= 0) return LH_ERR_TIMEOUT;
                        tls_retry_cv_.wait_for(ilock, std::chrono::milliseconds(std::min(rem, kPollSliceMs)));
                        wait_for_tls_retry = true;
                    } else {
                        tls_ready = stream_.has_tls_pending();
                        sock = stream_.raw_socket();
                    }
                }
            }

            if (action_send_op != 0u) {
                const lh_error_t src = send_frame(action_send_op, action_payload);
                if (action_abort) {
                    abort_and_close(my_epoch);
                    return LH_ERR_IO;
                }
                if (src != LH_OK) {
                    abort_and_close(my_epoch);
                    return src;
                }
                continue;
            }
            if (wait_for_tls_retry) continue;

            if (!tls_ready || want_write) {
                if (wait_ms == 0) {
                    if (!first_poll) return LH_ERR_TIMEOUT;
                    first_poll = false;
                    const int pr = TcpTlsStream::poll_socket(sock, want_write, 0);
                    if (pr <= 0) return LH_ERR_TIMEOUT;
                } else {
                    const int rem = remaining_ms_until(deadline);
                    if (rem <= 0) return LH_ERR_TIMEOUT;
                    const int pr = TcpTlsStream::poll_socket(sock, want_write, std::min(rem, kPollSliceMs));
#ifndef _WIN32
                    if (pr < 0 && errno == EINTR) continue;
#endif
                    if (pr < 0) {
                        abort_and_close(my_epoch);
                        return LH_ERR_IO;
                    }
                    if (pr == 0) continue;
                }
            }

            std::lock_guard<std::mutex> ilock(io_mu_);
            if (closed_.load(std::memory_order_acquire) ||
                stream_epoch_locked_ != my_epoch ||
                !stream_.is_open() ||
                stream_.raw_socket() != sock) {
                return LH_ERR_IO;
            }
            if (tls_write_retry_) continue;

            char tmp[4096];
            const TcpTlsStream::IoResult r = stream_.try_read_some(tmp, sizeof(tmp));
            if (r.status == TcpTlsStream::IoStatus::Ok) {
                want_write = false;
                buf_.append(tmp, r.bytes);
                if (buf_.size() > kMaxWsMessageBytes + 65536u) {
                    close_io_locked();
                    return LH_ERR_IO;
                }
                continue;
            }
            if (r.status == TcpTlsStream::IoStatus::WantRead) {
                want_write = false;
                if (wait_ms == 0) return LH_ERR_TIMEOUT;
                continue;
            }
            if (r.status == TcpTlsStream::IoStatus::WantWrite) {
                want_write = true;
                if (wait_ms == 0) return LH_ERR_TIMEOUT;
                continue;
            }
            close_io_locked();
            return LH_ERR_IO;
        }
    }

    void close() noexcept override {
        std::uint64_t target_epoch = 0;
        {
            std::lock_guard<std::mutex> sl(shutdown_mu_);
            closed_.store(true, std::memory_order_release);
            target_epoch = stream_epoch_.load(std::memory_order_acquire);
            if (shutdown_sock_ != kBadSock) {
                shutdown_native_sock(shutdown_sock_);
            }
        }
        std::lock_guard<std::mutex> ilock(io_mu_);
        if (stream_epoch_locked_ == target_epoch && stream_.is_open()) {
            close_io_locked();
        } else {
            tls_retry_cv_.notify_all();
        }
    }

    bool is_open() const noexcept override {
        return !closed_.load(std::memory_order_acquire);
    }

private:
    void initiate_shutdown() noexcept {
        std::lock_guard<std::mutex> sl(shutdown_mu_);
        closed_.store(true, std::memory_order_release);
        if (shutdown_sock_ != kBadSock) {
            shutdown_native_sock(shutdown_sock_);
        }
    }

    void abort_and_close(std::uint64_t expected_epoch) noexcept {
        {
            std::lock_guard<std::mutex> sl(shutdown_mu_);
            if (stream_epoch_.load(std::memory_order_acquire) != expected_epoch) return;
            closed_.store(true, std::memory_order_release);
            if (shutdown_sock_ != kBadSock) {
                shutdown_native_sock(shutdown_sock_);
            }
        }
        std::lock_guard<std::mutex> ilock(io_mu_);
        if (stream_epoch_locked_ == expected_epoch && stream_.is_open()) {
            close_io_locked();
        }
    }

    // Requires io_mu_ held; never closes sock_ while shutdown_mu_ could issue shutdown() on it.
    void close_io_locked() noexcept {
        {
            std::lock_guard<std::mutex> sl(shutdown_mu_);
            closed_.store(true, std::memory_order_release);
            shutdown_sock_ = kBadSock;
            ++stream_epoch_locked_;
            stream_epoch_.store(stream_epoch_locked_, std::memory_order_release);
        }
        stream_.close();
        buf_.clear();
        frag_active_ = false;
        frag_opcode_ = 0;
        frag_buf_.clear();
        tls_write_retry_ = false;
        tls_retry_cv_.notify_all();
    }

    // Lock order invariant: read_mu_ -> write_mu_ -> io_mu_ -> shutdown_mu_.
    // poll() always executes outside io_mu_ and shutdown_mu_.
    mutable std::mutex read_mu_;
    mutable std::mutex write_mu_;
    mutable std::mutex io_mu_;
    mutable std::mutex shutdown_mu_;
    std::condition_variable tls_retry_cv_;
    std::atomic<bool> closed_{true};
    std::atomic<std::uint64_t> stream_epoch_{0};
    std::uint64_t stream_epoch_locked_ = 0;
    NativeSock shutdown_sock_ = kBadSock;
    TcpTlsStream stream_;
    std::string buf_;
    bool frag_active_ = false;
    std::uint8_t frag_opcode_ = 0;
    std::vector<std::uint8_t> frag_buf_;
    bool tls_write_retry_ = false;
};

#endif

}

bool parse_url(std::string_view url, ParsedUrl& out) {
    out = {};
    for (char ch : url) {
        const auto c = static_cast<unsigned char>(ch);
        if (c <= 0x20u || c == 0x7Fu || c == '\\') return false;
    }
    const std::size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos || scheme_end == 0u) return false;
    const std::string_view raw_scheme = url.substr(0, scheme_end);
    if (!is_ascii_alpha(raw_scheme.front())) return false;
    for (char ch : raw_scheme) {
        if (!is_ascii_alpha(ch) && !is_ascii_digit(ch) && ch != '+' && ch != '-' && ch != '.') {
            return false;
        }
    }
    out.scheme = to_lower_ascii(raw_scheme);
    out.is_tls = (out.scheme == "https" || out.scheme == "wss");

    const std::string_view rest = url.substr(scheme_end + 3u);
    const std::size_t delim = rest.find_first_of("/?#");
    const std::string_view authority = (delim == std::string_view::npos) ? rest : rest.substr(0, delim);
    if (authority.empty() || authority.find('@') != std::string_view::npos) return false;

    if (delim == std::string_view::npos) {
        out.target = "/";
    } else {
        std::string_view tail = rest.substr(delim);
        if (const std::size_t hash = tail.find('#'); hash != std::string_view::npos) {
            tail = tail.substr(0, hash);
        }
        if (tail.empty()) {
            out.target = "/";
        } else if (tail.front() == '/') {
            out.target = std::string(tail);
        } else {
            out.target = "/";
            out.target.append(tail);
        }
    }

    if (authority.front() == '[') {
        const std::size_t close_br = authority.find(']');
        if (close_br == std::string_view::npos || close_br <= 1u) return false;
        out.host = std::string(authority.substr(1, close_br - 1u));
        in6_addr v6{};
        if (::inet_pton(AF_INET6, out.host.c_str(), &v6) != 1) return false;
        const std::string_view after = authority.substr(close_br + 1u);
        if (after.empty()) {
            out.port = out.is_tls ? 443u : 80u;
        } else if (after.front() == ':') {
            if (!parse_strict_port(after.substr(1u), out.port)) return false;
        } else {
            return false;
        }
    } else {
        if (authority.find('[') != std::string_view::npos || authority.find(']') != std::string_view::npos) {
            return false;
        }
        const std::size_t colon = authority.find(':');
        if (colon != std::string_view::npos) {
            if (authority.find(':', colon + 1u) != std::string_view::npos) return false;
            out.host = std::string(authority.substr(0, colon));
            if (!parse_strict_port(authority.substr(colon + 1u), out.port)) return false;
        } else {
            out.host = std::string(authority);
            out.port = out.is_tls ? 443u : 80u;
        }
    }
    return !out.host.empty() && out.port > 0u;
}

namespace {
std::mutex& factory_mutex() {
    static std::mutex mu;
    return mu;
}

HttpClientFactory& registered_http_factory() {
    static HttpClientFactory fn;
    return fn;
}

WsClientFactory& registered_ws_factory() {
    static WsClientFactory fn;
    return fn;
}
}

void set_platform_http_ws_factories(HttpClientFactory http_factory, WsClientFactory ws_factory) {
    std::lock_guard<std::mutex> lock(factory_mutex());
    registered_http_factory() = std::move(http_factory);
    registered_ws_factory() = std::move(ws_factory);
}

std::unique_ptr<IHttpClient> try_create_registered_http_client() {
    HttpClientFactory fn;
    {
        std::lock_guard<std::mutex> lock(factory_mutex());
        fn = registered_http_factory();
    }
    return fn ? fn() : nullptr;
}

std::unique_ptr<IWsClient> try_create_registered_ws_client() {
    WsClientFactory fn;
    {
        std::lock_guard<std::mutex> lock(factory_mutex());
        fn = registered_ws_factory();
    }
    return fn ? fn() : nullptr;
}

#if !defined(__APPLE__) && !defined(_WIN32)
std::unique_ptr<IHttpClient> create_default_http_client() {
    if (auto custom = try_create_registered_http_client()) return custom;
    return std::make_unique<PortableHttpClient>();
}

std::unique_ptr<IWsClient> create_default_ws_client() {
    if (auto custom = try_create_registered_ws_client()) return custom;
    return std::make_unique<PortableWsClient>();
}
#endif

}
