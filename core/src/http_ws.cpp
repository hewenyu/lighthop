#include "lighthop/http_ws.hpp"
#include "lighthop/crypto.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstring>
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

#if !defined(__APPLE__) && !defined(_WIN32)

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

class TcpTlsStream {
public:
    ~TcpTlsStream() { close(); }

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
        for (auto* p = res; p != nullptr; p = p->ai_next) {
            NativeSock s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (s == kBadSock) continue;
#ifdef _WIN32
            u_long nonblock = 1;
            (void)::ioctlsocket(s, FIONBIO, &nonblock);
            const int rc = ::connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
            bool connected = (rc == 0);
            if (!connected && ::WSAGetLastError() == WSAEWOULDBLOCK) {
                WSAPOLLFD pfd{s, POLLWRNORM, 0};
                if (::WSAPoll(&pfd, 1, connect_timeout_ms) > 0) {
                    int err = 0;
                    int err_len = sizeof(err);
                    connected = (::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &err_len) == 0 && err == 0);
                }
            }
            nonblock = 0;
            (void)::ioctlsocket(s, FIONBIO, &nonblock);
#else
            (void)::fcntl(s, F_SETFD, FD_CLOEXEC);
            const int orig_flags = ::fcntl(s, F_GETFL, 0);
            if (orig_flags >= 0) (void)::fcntl(s, F_SETFL, orig_flags | O_NONBLOCK);
            const int rc = ::connect(s, p->ai_addr, p->ai_addrlen);
            bool connected = (rc == 0);
            if (!connected && errno == EINPROGRESS) {
                struct pollfd pfd{s, POLLOUT, 0};
                if (::poll(&pfd, 1, connect_timeout_ms) > 0) {
                    int err = 0;
                    socklen_t err_len = sizeof(err);
                    connected = (::getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &err_len) == 0 && err == 0);
                }
            }
            if (orig_flags >= 0) (void)::fcntl(s, F_SETFL, orig_flags);
#endif
            if (connected) {
                sock_ = s;
                break;
            }
            close_native_sock(s);
        }
        ::freeaddrinfo(res);
        if (sock_ == kBadSock) return LH_ERR_IO;

#if defined(LIGHTHOP_HAS_OPENSSL)
        if (url.is_tls) {
            ssl_ctx_ = ::SSL_CTX_new(::TLS_client_method());
            if (ssl_ctx_ == nullptr) { close(); return LH_ERR_CRYPTO; }
            if (!tls.ca_cert_pem.empty()) {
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
            ::SSL_set_tlsext_host_name(ssl_, url.host.c_str());
            X509_VERIFY_PARAM* param = ::SSL_get0_param(ssl_);
            in_addr v4{};
            in6_addr v6{};
            if (::inet_pton(AF_INET, url.host.c_str(), &v4) == 1 ||
                ::inet_pton(AF_INET6, url.host.c_str(), &v6) == 1) {
                ::X509_VERIFY_PARAM_set1_ip_asc(param, url.host.c_str());
            } else {
                ::X509_VERIFY_PARAM_set1_host(param, url.host.c_str(), url.host.size());
            }
            ::SSL_set_fd(ssl_, static_cast<int>(sock_));
            if (::SSL_connect(ssl_) != 1) {
                close();
                return LH_ERR_AUTH_FAILED;
            }
        }
#endif
        return LH_OK;
    }

    bool has_tls_pending() const noexcept {
#if defined(LIGHTHOP_HAS_OPENSSL)
        return ssl_ != nullptr && ::SSL_pending(ssl_) > 0;
#else
        return false;
#endif
    }

    NativeSock raw_socket() const noexcept { return sock_; }

    static bool poll_socket_readable(NativeSock s, int timeout_ms) noexcept {
        if (s == kBadSock) return false;
#ifdef _WIN32
        WSAPOLLFD pfd{s, POLLRDNORM, 0};
        return ::WSAPoll(&pfd, 1, timeout_ms) > 0;
#else
        struct pollfd pfd{s, POLLIN, 0};
        return ::poll(&pfd, 1, timeout_ms) > 0;
#endif
    }

    bool wait_readable(int timeout_ms) const noexcept {
        if (sock_ == kBadSock) return false;
        if (has_tls_pending()) return true;
        return poll_socket_readable(sock_, timeout_ms);
    }

    lh_error_t write_all(std::span<const std::uint8_t> data) noexcept {
        std::size_t off = 0;
        while (off < data.size()) {
            const int chunk = static_cast<int>(std::min<std::size_t>(data.size() - off, 65536u));
            int n = -1;
#if defined(LIGHTHOP_HAS_OPENSSL)
            if (ssl_ != nullptr) {
                n = ::SSL_write(ssl_, data.data() + off, chunk);
            } else
#endif
            {
#ifdef _WIN32
                n = ::send(sock_, reinterpret_cast<const char*>(data.data() + off), chunk, 0);
#else
                n = static_cast<int>(::send(sock_, data.data() + off, static_cast<std::size_t>(chunk), MSG_NOSIGNAL));
#endif
            }
            if (n <= 0) return LH_ERR_IO;
            off += static_cast<std::size_t>(n);
        }
        return LH_OK;
    }

    int read_some(void* buf, std::size_t cap) noexcept {
        if (sock_ == kBadSock) return -1;
#if defined(LIGHTHOP_HAS_OPENSSL)
        if (ssl_ != nullptr) {
            return ::SSL_read(ssl_, buf, static_cast<int>(cap));
        }
#endif
#ifdef _WIN32
        return ::recv(sock_, static_cast<char*>(buf), static_cast<int>(cap), 0);
#else
        return static_cast<int>(::recv(sock_, buf, cap, 0));
#endif
    }

    bool is_open() const noexcept { return sock_ != kBadSock; }

    void close() noexcept {
#if defined(LIGHTHOP_HAS_OPENSSL)
        if (ssl_ != nullptr) {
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

        auto has_ctl_or_crlf = [](std::string_view sv) noexcept {
            for (unsigned char c : sv) {
                if (c < 0x20u || c == 0x7Fu) return true;
            }
            return false;
        };
        if (method.empty() || has_ctl_or_crlf(method) || method.find(' ') != std::string_view::npos) {
            return LH_ERR_INVALID_ARG;
        }
        for (const auto& [k, v] : headers) {
            if (k.empty() || has_ctl_or_crlf(k) || k.find(' ') != std::string::npos || k.find(':') != std::string::npos ||
                has_ctl_or_crlf(v)) {
                return LH_ERR_INVALID_ARG;
            }
        }

        TcpTlsStream stream;
        const lh_error_t crc = stream.connect(parsed, tls);
        if (crc != LH_OK) return crc;

        std::string req;
        req.reserve(256u + body.size());
        req.append(method).append(" ").append(parsed.target).append(" HTTP/1.1\r\n");
        req.append("Host: ").append(parsed.host);
        if ((parsed.is_tls && parsed.port != 443u) || (!parsed.is_tls && parsed.port != 80u)) {
            req.append(":").append(std::to_string(parsed.port));
        }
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

        if (stream.write_all(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(req.data()), req.size())) != LH_OK) {
            return LH_ERR_IO;
        }

        constexpr std::size_t kMaxHttpBodyBytes = 4u << 20;
        std::string raw;
        char buf[4096];
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(tls.timeout_ms > 0 ? tls.timeout_ms : 5000);
        while (true) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
            if (rem <= 0) return LH_ERR_TIMEOUT;
            if (!stream.wait_readable(static_cast<int>(std::min<std::int64_t>(rem, 1000)))) {
                continue;
            }
            const int n = stream.read_some(buf, sizeof(buf));
            if (n == 0) break;
            if (n < 0) return LH_ERR_IO;
            raw.append(buf, static_cast<std::size_t>(n));
            if (raw.size() > kMaxHttpBodyBytes + 65536u) return LH_ERR_IO;
        }

        const std::size_t header_end = raw.find("\r\n\r\n");
        if (header_end == std::string::npos) return LH_ERR_IO;

        std::string head = raw.substr(0, header_end);
        std::string body_raw = raw.substr(header_end + 4u);

        std::size_t line_end = head.find("\r\n");
        const std::string status_line = head.substr(0, line_end);
        const std::size_t sp1 = status_line.find(' ');
        if (sp1 == std::string::npos) return LH_ERR_IO;
        out.status = std::atoi(status_line.c_str() + sp1 + 1);

        bool chunked = false;
        std::size_t pos = (line_end == std::string::npos) ? head.size() : line_end + 2u;
        while (pos < head.size()) {
            const std::size_t next = head.find("\r\n", pos);
            const std::string line = head.substr(pos, next == std::string::npos ? std::string::npos : next - pos);
            const std::size_t colon = line.find(':');
            if (colon != std::string::npos) {
                const std::string key = to_lower_ascii(trim_ascii(line.substr(0, colon)));
                const std::string val = trim_ascii(line.substr(colon + 1u));
                out.headers[key] = val;
                if (key == "transfer-encoding" && to_lower_ascii(val).find("chunked") != std::string::npos) {
                    chunked = true;
                }
            }
            if (next == std::string::npos) break;
            pos = next + 2u;
        }

        if (chunked) {
            std::size_t off = 0;
            while (off < body_raw.size()) {
                const std::size_t crlf = body_raw.find("\r\n", off);
                if (crlf == std::string::npos) return LH_ERR_IO;
                std::string_view size_tok(body_raw.data() + off, crlf - off);
                if (const auto semi = size_tok.find(';'); semi != std::string_view::npos) {
                    size_tok = size_tok.substr(0, semi);
                }
                if (size_tok.empty()) return LH_ERR_IO;
                std::size_t len = 0;
                for (char ch : size_tok) {
                    if (len > (kMaxHttpBodyBytes >> 4)) return LH_ERR_IO;
                    unsigned digit = 0;
                    if (ch >= '0' && ch <= '9') digit = static_cast<unsigned>(ch - '0');
                    else if (ch >= 'a' && ch <= 'f') digit = static_cast<unsigned>(ch - 'a' + 10);
                    else if (ch >= 'A' && ch <= 'F') digit = static_cast<unsigned>(ch - 'A' + 10);
                    else return LH_ERR_IO;
                    len = (len << 4) | digit;
                }
                if (len == 0u) break;
                off = crlf + 2u;
                if (off > body_raw.size() || len > body_raw.size() - off) return LH_ERR_IO;
                if (out.body.size() + len > kMaxHttpBodyBytes) return LH_ERR_IO;
                out.body.append(body_raw, off, len);
                if (body_raw.size() - (off + len) < 2u) return LH_ERR_IO;
                off += len + 2u;
            }
        } else {
            if (body_raw.size() > kMaxHttpBodyBytes) return LH_ERR_IO;
            out.body = std::move(body_raw);
        }
        return LH_OK;
    }
};

class PortableWsClient final : public IWsClient {
public:
    ~PortableWsClient() override { close(); }

    lh_error_t connect(
        std::string_view url,
        const std::map<std::string, std::string>& headers,
        const TlsOptions& tls
    ) override {
        std::lock_guard<std::mutex> lock(io_mu_);
        close_locked();
        ParsedUrl parsed{};
        if (!parse_url(url, parsed)) return LH_ERR_INVALID_ARG;
        if (parsed.scheme != "ws" && parsed.scheme != "wss") return LH_ERR_INVALID_ARG;
        auto has_ctl = [](std::string_view sv) noexcept {
            for (unsigned char c : sv) {
                if (c < 0x20u || c == 0x7Fu) return true;
            }
            return false;
        };
        for (const auto& [k, v] : headers) {
            if (k.empty() || has_ctl(k) || k.find(' ') != std::string::npos || k.find(':') != std::string::npos ||
                has_ctl(v)) {
                return LH_ERR_INVALID_ARG;
            }
        }

        const lh_error_t crc = stream_.connect(parsed, tls);
        if (crc != LH_OK) return crc;

        std::array<std::uint8_t, 16> nonce{};
        if (!crypto::random_bytes(nonce.data(), nonce.size())) {
            close_locked();
            return LH_ERR_CRYPTO;
        }
        const std::string sec_key = base64_encode(nonce);
        const std::string expected_accept_raw = sec_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        const auto sha = sha1_bytes(expected_accept_raw);
        const std::string expected_accept = base64_encode(sha);

        std::string req;
        req.append("GET ").append(parsed.target).append(" HTTP/1.1\r\n");
        req.append("Host: ").append(parsed.host);
        if ((parsed.is_tls && parsed.port != 443u) || (!parsed.is_tls && parsed.port != 80u)) {
            req.append(":").append(std::to_string(parsed.port));
        }
        req.append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n");
        req.append("Sec-WebSocket-Key: ").append(sec_key).append("\r\n");
        for (const auto& [k, v] : headers) {
            const auto lk = to_lower_ascii(k);
            if (lk == "host" || lk == "upgrade" || lk == "connection" ||
                lk == "sec-websocket-version" || lk == "sec-websocket-key") continue;
            req.append(k).append(": ").append(v).append("\r\n");
        }
        req.append("\r\n");

        if (stream_.write_all(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(req.data()), req.size())) != LH_OK) {
            close_locked();
            return LH_ERR_IO;
        }

        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(tls.timeout_ms > 0 ? tls.timeout_ms : 5000);
        std::size_t header_end = std::string::npos;
        while (header_end == std::string::npos) {
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
            if (rem <= 0) { close_locked(); return LH_ERR_TIMEOUT; }
            if (!stream_.wait_readable(static_cast<int>(std::min<std::int64_t>(rem, 500)))) continue;
            char buf[2048];
            const int n = stream_.read_some(buf, sizeof(buf));
            if (n <= 0) { close_locked(); return LH_ERR_IO; }
            buf_.append(buf, static_cast<std::size_t>(n));
            if (buf_.size() > 16384u) { close_locked(); return LH_ERR_IO; }
            header_end = buf_.find("\r\n\r\n");
        }

        const std::string head = buf_.substr(0, header_end);
        buf_.erase(0, header_end + 4u);
        if (head.find(" 101 ") == std::string::npos) {
            close_locked();
            return (head.find(" 401 ") != std::string::npos || head.find(" 403 ") != std::string::npos)
                ? LH_ERR_AUTH_FAILED : LH_ERR_IO;
        }
        if (head.find(expected_accept) == std::string::npos) {
            close_locked();
            return LH_ERR_IO;
        }
        return LH_OK;
    }

    lh_error_t send_frame(std::uint8_t opcode, std::span<const std::uint8_t> data) {
        std::lock_guard<std::mutex> lock(io_mu_);
        return send_frame_locked(opcode, data);
    }

    lh_error_t send_frame_locked(std::uint8_t opcode, std::span<const std::uint8_t> data) {
        if (!stream_.is_open()) return LH_ERR_IO;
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
        return stream_.write_all(frame);
    }

    lh_error_t send_text(std::string_view text) override {
        return send_frame(0x1u, std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
    }

    lh_error_t send_binary(std::span<const std::uint8_t> data) override {
        return send_frame(0x2u, data);
    }

    lh_error_t recv(WsMessage& out, int timeout_ms) override {
        constexpr std::size_t kMaxWsMessageBytes = 512u << 10;
        out = {};
        const auto wait_ms = (timeout_ms >= 0) ? timeout_ms : 500;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
        bool first_poll = true;
        while (true) {
            bool tls_ready = false;
            NativeSock sock = kBadSock;
            {
                std::lock_guard<std::mutex> lock(io_mu_);
                if (!stream_.is_open()) return LH_ERR_IO;
                if (buf_.size() >= 2u) {
                    const std::uint8_t b0 = static_cast<std::uint8_t>(buf_[0]);
                    const std::uint8_t b1 = static_cast<std::uint8_t>(buf_[1]);
                    const bool fin = (b0 & 0x80u) != 0u;
                    const std::uint8_t op = static_cast<std::uint8_t>(b0 & 0x0Fu);
                    const bool masked = (b1 & 0x80u) != 0u;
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
                            close_locked();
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
                            if (op == 0x9u) {
                                (void)send_frame_locked(0xAu, payload);
                                continue;
                            }
                            if (op == 0xAu) continue;
                            if (op == 0x8u) {
                                close_locked();
                                return LH_ERR_IO;
                            }
                            if (op == 0x1u || op == 0x2u) {
                                if (frag_active_) {
                                    close_locked();
                                    return LH_ERR_IO;
                                }
                                if (fin) {
                                    out.opcode = (op == 0x1u) ? WsOpcode::Text : WsOpcode::Binary;
                                    out.data = std::move(payload);
                                    return LH_OK;
                                }
                                frag_active_ = true;
                                frag_opcode_ = op;
                                frag_buf_ = std::move(payload);
                                continue;
                            }
                            if (op == 0x0u) {
                                if (!frag_active_ || frag_buf_.size() + payload.size() > kMaxWsMessageBytes) {
                                    close_locked();
                                    return LH_ERR_IO;
                                }
                                frag_buf_.insert(frag_buf_.end(), payload.begin(), payload.end());
                                if (fin) {
                                    frag_active_ = false;
                                    out.opcode = (frag_opcode_ == 0x1u) ? WsOpcode::Text : WsOpcode::Binary;
                                    out.data = std::move(frag_buf_);
                                    frag_buf_.clear();
                                    return LH_OK;
                                }
                                continue;
                            }
                            close_locked();
                            return LH_ERR_IO;
                        }
                    }
                }
                tls_ready = stream_.has_tls_pending();
                sock = stream_.raw_socket();
            }
            const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
            if (!tls_ready) {
                if (wait_ms == 0) {
                    if (!first_poll) return LH_ERR_TIMEOUT;
                    first_poll = false;
                    if (!TcpTlsStream::poll_socket_readable(sock, 0)) return LH_ERR_TIMEOUT;
                } else {
                    if (rem <= 0) return LH_ERR_TIMEOUT;
                    if (!TcpTlsStream::poll_socket_readable(sock, static_cast<int>(std::min<std::int64_t>(rem, 100)))) continue;
                }
            }
            std::lock_guard<std::mutex> lock(io_mu_);
            if (!stream_.is_open() || stream_.raw_socket() != sock) return LH_ERR_IO;
            char tmp[4096];
            const int n = stream_.read_some(tmp, sizeof(tmp));
            if (n <= 0) {
                close_locked();
                return LH_ERR_IO;
            }
            buf_.append(tmp, static_cast<std::size_t>(n));
        }
    }

    void close() noexcept override {
        std::lock_guard<std::mutex> lock(io_mu_);
        close_locked();
    }

    bool is_open() const noexcept override {
        std::lock_guard<std::mutex> lock(io_mu_);
        return stream_.is_open();
    }

private:
    void close_locked() noexcept {
        stream_.close();
        buf_.clear();
        frag_active_ = false;
        frag_opcode_ = 0;
        frag_buf_.clear();
    }

    mutable std::mutex io_mu_;
    TcpTlsStream stream_;
    std::string buf_;
    bool frag_active_ = false;
    std::uint8_t frag_opcode_ = 0;
    std::vector<std::uint8_t> frag_buf_;
};

#endif

}

bool parse_url(std::string_view url, ParsedUrl& out) {
    out = {};
    for (unsigned char c : url) {
        if (c <= 0x20u || c == 0x7Fu) return false;
    }
    const std::size_t scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) return false;
    out.scheme = to_lower_ascii(url.substr(0, scheme_end));
    out.is_tls = (out.scheme == "https" || out.scheme == "wss");
    std::string_view rest = url.substr(scheme_end + 3u);
    const std::size_t slash = rest.find('/');
    const std::string_view authority = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    out.target = (slash == std::string_view::npos) ? "/" : std::string(rest.substr(slash));
    if (authority.empty()) return false;

    if (authority.front() == '[') {
        const std::size_t close_br = authority.find(']');
        if (close_br == std::string_view::npos) return false;
        out.host = std::string(authority.substr(1, close_br - 1u));
        if (close_br + 1u < authority.size() && authority[close_br + 1u] == ':') {
            const int p = std::atoi(std::string(authority.substr(close_br + 2u)).c_str());
            if (p <= 0 || p > 65535) return false;
            out.port = static_cast<std::uint16_t>(p);
        } else {
            out.port = out.is_tls ? 443u : 80u;
        }
    } else {
        const std::size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            out.host = std::string(authority.substr(0, colon));
            const int p = std::atoi(std::string(authority.substr(colon + 1u)).c_str());
            if (p <= 0 || p > 65535) return false;
            out.port = static_cast<std::uint16_t>(p);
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
