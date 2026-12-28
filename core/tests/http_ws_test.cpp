// Copyright (c) 2026 Lighthop Contributors
// SPDX-License-Identifier: LicenseRef-MITNC-1.0

#include "lighthop/crypto.hpp"
#include "lighthop/http_ws.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#if !defined(_WIN32) && !defined(__APPLE__)
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {

int g_failures = 0;

void check(bool cond, const char* msg, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL line %d: %s\n", line, msg);
        std::fflush(stderr);
        ++g_failures;
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

void test_parse_url() {
    std::fprintf(stderr, "[RUN] test_parse_url\n");
    std::fflush(stderr);

    lighthop::net::ParsedUrl out{};
    const char* bad_urls[] = {
        "https://trusted:443@evil.com",
        "https://trusted:443@evil.com/path",
        "https://user:pass@example.com/a",
        "https://trusted@host?q=1",
        "https://host:99999/x",
        "https://host:0/x",
        "https://host:443abc/x",
        "https://host:/x",
        "https://host:-1/x",
        "https://host:+443/x",
        "https://[::1]:/x",
        "https://[::1]:99999/x",
        "https://[::1]abc/x",
        "https://[::1/x",
        "https://[]/x",
        "https://::1/x",
        "https://host\\evil.com/x",
        "https://host/a\\b",
        "https://host /x",
        "https://host\r\n/x",
        "https://host\x01/x",
        "://host/x",
    };
    for (const char* u : bad_urls) {
        const bool ok = lighthop::net::parse_url(u, out);
        if (ok) {
            std::fprintf(stderr, "FAIL: parse_url unexpectedly accepted '%s' (host='%s' port=%u target='%s')\n",
                u, out.host.c_str(), static_cast<unsigned>(out.port), out.target.c_str());
            ++g_failures;
        }
    }

    CHECK(lighthop::net::parse_url("https://[::1]:8443/path?a=1#frag", out));
    CHECK(out.scheme == "https");
    CHECK(out.is_tls);
    CHECK(out.host == "::1");
    CHECK(out.port == 8443u);
    CHECK(out.target == "/path?a=1");

    CHECK(lighthop::net::parse_url("http://[::1]/x", out));
    CHECK(out.scheme == "http");
    CHECK(!out.is_tls);
    CHECK(out.host == "::1");
    CHECK(out.port == 80u);
    CHECK(out.target == "/x");

    CHECK(lighthop::net::parse_url("https://host:443?a=1#frag", out));
    CHECK(out.host == "host");
    CHECK(out.port == 443u);
    CHECK(out.target == "/?a=1");

    CHECK(lighthop::net::parse_url("https://host?q=@evil", out));
    CHECK(out.host == "host");
    CHECK(out.port == 443u);
    CHECK(out.target == "/?q=@evil");

    CHECK(lighthop::net::parse_url("https://host#frag", out));
    CHECK(out.host == "host");
    CHECK(out.port == 443u);
    CHECK(out.target == "/");
}

#if !defined(_WIN32) && !defined(__APPLE__)

std::string base64_encode(const std::uint8_t* data, std::size_t len) {
    const std::size_t cap = ((len + 2u) / 3u) * 4u;
    std::string out(cap + 1u, '\0');
    const int n = ::EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                                    data, static_cast<int>(len));
    if (n <= 0) return {};
    out.resize(static_cast<std::size_t>(n));
    return out;
}

std::array<std::uint8_t, 20> sha1_digest(std::string_view input) {
    std::array<std::uint8_t, 20> out{};
    unsigned int out_len = 0;
    EVP_MD_CTX* ctx = ::EVP_MD_CTX_new();
    if (ctx != nullptr) {
        (void)::EVP_DigestInit_ex(ctx, ::EVP_sha1(), nullptr);
        (void)::EVP_DigestUpdate(ctx, input.data(), input.size());
        (void)::EVP_DigestFinal_ex(ctx, out.data(), &out_len);
        ::EVP_MD_CTX_free(ctx);
    }
    return out;
}

std::string compute_ws_accept(const std::string& client_key) {
    const std::string combined = client_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const auto digest = sha1_digest(combined);
    return base64_encode(digest.data(), digest.size());
}

std::string extract_header(const std::string& req, std::string_view name_lower) {
    std::size_t pos = 0;
    while (pos < req.size()) {
        const std::size_t end = req.find("\r\n", pos);
        if (end == std::string::npos || end == pos) break;
        const std::string line = req.substr(pos, end - pos);
        pos = end + 2u;
        const std::size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string key = line.substr(0, colon);
        for (char& c : key) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        if (key == name_lower) {
            std::string val = line.substr(colon + 1u);
            while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.erase(val.begin());
            while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) val.pop_back();
            return val;
        }
    }
    return {};
}

bool send_all_fd(int fd, const void* data, std::size_t len) {
    const auto* p = static_cast<const std::uint8_t*>(data);
    std::size_t off = 0;
    while (off < len) {
        const ssize_t n = ::send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

bool send_str_fd(int fd, std::string_view sv) {
    return send_all_fd(fd, sv.data(), sv.size());
}

std::string read_http_head_fd(int fd, int timeout_ms = 2000) {
    std::string req;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        struct pollfd pfd{fd, POLLIN, 0};
        const int pr = ::poll(&pfd, 1, 50);
        if (pr <= 0) continue;
        char buf[2048];
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        req.append(buf, static_cast<std::size_t>(n));
        if (req.find("\r\n\r\n") != std::string::npos) break;
    }
    return req;
}

bool read_exact_fd(int fd, std::uint8_t* dst, std::size_t len, int timeout_ms = 2000) {
    std::size_t off = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (off < len) {
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (rem <= 0) return false;
        struct pollfd pfd{fd, POLLIN, 0};
        const int pr = ::poll(&pfd, 1, static_cast<int>(rem));
        if (pr <= 0) return false;
        const ssize_t n = ::recv(fd, dst + off, len - off, 0);
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

bool read_client_ws_frame(int fd, std::uint8_t& opcode, std::vector<std::uint8_t>& payload, int timeout_ms = 2000) {
    std::uint8_t hdr[2]{};
    if (!read_exact_fd(fd, hdr, 2u, timeout_ms)) return false;
    opcode = static_cast<std::uint8_t>(hdr[0] & 0x0Fu);
    const bool masked = (hdr[1] & 0x80u) != 0u;
    std::size_t len = hdr[1] & 0x7Fu;
    if (len == 126u) {
        std::uint8_t ext[2]{};
        if (!read_exact_fd(fd, ext, 2u, timeout_ms)) return false;
        len = (static_cast<std::size_t>(ext[0]) << 8) | ext[1];
    } else if (len == 127u) {
        std::uint8_t ext[8]{};
        if (!read_exact_fd(fd, ext, 8u, timeout_ms)) return false;
        len = 0;
        for (int i = 0; i < 8; ++i) len = (len << 8) | ext[i];
    }
    std::uint8_t mask[4]{};
    if (masked && !read_exact_fd(fd, mask, 4u, timeout_ms)) return false;
    payload.resize(len);
    if (len > 0u && !read_exact_fd(fd, payload.data(), len, timeout_ms)) return false;
    if (masked) {
        for (std::size_t i = 0; i < len; ++i) payload[i] ^= mask[i & 3u];
    }
    return true;
}

void send_server_ws_frame(int fd, bool fin, std::uint8_t rsv_bits, std::uint8_t opcode, std::span<const std::uint8_t> payload) {
    std::vector<std::uint8_t> frame;
    frame.push_back(static_cast<std::uint8_t>((fin ? 0x80u : 0x00u) | (rsv_bits & 0x70u) | (opcode & 0x0Fu)));
    if (payload.size() <= 125u) {
        frame.push_back(static_cast<std::uint8_t>(payload.size()));
    } else {
        frame.push_back(126u);
        frame.push_back(static_cast<std::uint8_t>((payload.size() >> 8) & 0xFFu));
        frame.push_back(static_cast<std::uint8_t>(payload.size() & 0xFFu));
    }
    frame.insert(frame.end(), payload.begin(), payload.end());
    (void)send_all_fd(fd, frame.data(), frame.size());
}

struct TcpServer {
    int listen_fd = -1;
    std::uint16_t port = 0;
    std::thread worker;
    std::atomic<bool> stop{false};

    explicit TcpServer(std::function<void(int, const std::atomic<bool>&)> handler) {
        listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        (void)::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(listen_fd, 4) != 0) {
            std::fprintf(stderr, "FAIL: bind/listen failed\n");
            std::abort();
        }
        socklen_t len = sizeof(addr);
        (void)::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len);
        port = ::ntohs(addr.sin_port);
        worker = std::thread([this, h = std::move(handler)]() {
            struct pollfd pfd{listen_fd, POLLIN, 0};
            while (!stop.load(std::memory_order_acquire)) {
                if (::poll(&pfd, 1, 50) <= 0) continue;
                const int cfd = ::accept(listen_fd, nullptr, nullptr);
                if (cfd < 0) continue;
                h(cfd, stop);
                ::close(cfd);
            }
        });
    }

    ~TcpServer() {
        stop.store(true, std::memory_order_release);
        if (worker.joinable()) worker.join();
        if (listen_fd >= 0) ::close(listen_fd);
    }

    std::string http_url(std::string_view path = "/") const {
        return "http://127.0.0.1:" + std::to_string(port) + std::string(path);
    }
    std::string https_url(std::string_view path = "/") const {
        return "https://127.0.0.1:" + std::to_string(port) + std::string(path);
    }
    std::string ws_url(std::string_view path = "/") const {
        return "ws://127.0.0.1:" + std::to_string(port) + std::string(path);
    }
    std::string wss_url(std::string_view path = "/") const {
        return "wss://127.0.0.1:" + std::to_string(port) + std::string(path);
    }
};

struct SelfSignedTls {
    std::string cert_pem;
    SSL_CTX* server_ctx = nullptr;

    SelfSignedTls() {
        EVP_PKEY_CTX* pctx = ::EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        EVP_PKEY* pkey = nullptr;
        if (pctx != nullptr) {
            (void)::EVP_PKEY_keygen_init(pctx);
            (void)::EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048);
            (void)::EVP_PKEY_keygen(pctx, &pkey);
            ::EVP_PKEY_CTX_free(pctx);
        }
        X509* x509 = ::X509_new();
        ::X509_set_version(x509, 2);
        ::ASN1_INTEGER_set(::X509_get_serialNumber(x509), 1);
        ::X509_gmtime_adj(::X509_get_notBefore(x509), -60);
        ::X509_gmtime_adj(::X509_get_notAfter(x509), 3600);
        ::X509_set_pubkey(x509, pkey);
        X509_NAME* name = ::X509_get_subject_name(x509);
        ::X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>("127.0.0.1"), -1, -1, 0);
        ::X509_set_issuer_name(x509, name);

        X509V3_CTX ctx{};
        X509V3_set_ctx_nodb(&ctx);
        ::X509V3_set_ctx(&ctx, x509, x509, nullptr, nullptr, 0);
        X509_EXTENSION* ext = ::X509V3_EXT_conf_nid(nullptr, &ctx, NID_subject_alt_name, "IP:127.0.0.1");
        if (ext != nullptr) {
            ::X509_add_ext(x509, ext, -1);
            ::X509_EXTENSION_free(ext);
        }
        X509_EXTENSION* bc = ::X509V3_EXT_conf_nid(nullptr, &ctx, NID_basic_constraints, "critical,CA:TRUE");
        if (bc != nullptr) {
            ::X509_add_ext(x509, bc, -1);
            ::X509_EXTENSION_free(bc);
        }
        ::X509_sign(x509, pkey, ::EVP_sha256());

        BIO* bio = ::BIO_new(::BIO_s_mem());
        ::PEM_write_bio_X509(bio, x509);
        BUF_MEM* mem = nullptr;
        ::BIO_get_mem_ptr(bio, &mem);
        cert_pem.assign(mem->data, mem->length);
        ::BIO_free(bio);

        server_ctx = ::SSL_CTX_new(::TLS_server_method());
        ::SSL_CTX_use_certificate(server_ctx, x509);
        ::SSL_CTX_use_PrivateKey(server_ctx, pkey);
        ::X509_free(x509);
        ::EVP_PKEY_free(pkey);
    }

    ~SelfSignedTls() {
        if (server_ctx != nullptr) ::SSL_CTX_free(server_ctx);
    }
};

void wait_until_stop(const std::atomic<bool>& stop, int max_ms = 5000) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(max_ms);
    while (!stop.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < end) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

void do_ws_upgrade_server(int cfd, bool include_valid_accept = true,
                          std::string_view status_line = "HTTP/1.1 101 Switching Protocols",
                          std::string_view upgrade_hdr = "Upgrade: websocket\r\n",
                          std::string_view conn_hdr = "Connection: Upgrade\r\n") {
    const std::string req = read_http_head_fd(cfd);
    const std::string key = extract_header(req, "sec-websocket-key");
    const std::string accept = include_valid_accept ? compute_ws_accept(key) : "WRONG_ACCEPT==";
    std::string resp;
    resp.append(status_line).append("\r\n");
    resp.append(upgrade_hdr);
    resp.append(conn_hdr);
    resp.append("Sec-WebSocket-Accept: ").append(accept).append("\r\n\r\n");
    (void)send_str_fd(cfd, resp);
}

void test_http_parsing_and_truncation() {
    std::fprintf(stderr, "[RUN] test_http_parsing_and_truncation\n");
    std::fflush(stderr);

    auto http = lighthop::net::create_default_http_client();
    lighthop::net::TlsOptions tls{};
    tls.allow_insecure_http = true;
    tls.timeout_ms = 1000;

    auto expect_response = [&](std::string_view raw_resp, lh_error_t expected_rc, std::string_view method = "GET",
                               std::string_view expected_body = "") {
        TcpServer srv([raw_resp](int cfd, const std::atomic<bool>&) {
            (void)read_http_head_fd(cfd);
            (void)send_str_fd(cfd, raw_resp);
        });
        lighthop::net::HttpResponse resp{};
        const lh_error_t rc = http->request(method, srv.http_url(), {}, "", tls, resp);
        CHECK(rc == expected_rc);
        if (expected_rc == LH_OK) {
            CHECK(resp.body == expected_body);
        }
    };

    expect_response("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n12345", LH_ERR_IO);
    expect_response("HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\n12345", LH_ERR_IO);
    expect_response("HTTP/1.1 200 OK\r\nContent-Length: 5abc\r\n\r\n12345", LH_ERR_IO);
    expect_response("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n12345", LH_ERR_IO);
    expect_response("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello", LH_OK, "GET", "hello");
    expect_response("HTTP/1.1 OK 200\r\n\r\n", LH_ERR_IO);
    expect_response("HTTP/1.1 2000 OK\r\n\r\n", LH_ERR_IO);
    expect_response("FOO/1.1 200 OK\r\n\r\n", LH_ERR_IO);
    expect_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", LH_ERR_IO);
    expect_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n", LH_ERR_IO);
    expect_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n", LH_ERR_IO);
    expect_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n", LH_ERR_IO);
    expect_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", LH_OK, "GET", "hello");
    expect_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-End: ok\r\n\r\n", LH_OK, "GET", "hello");
    expect_response("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", LH_OK, "HEAD", "");
}

void test_ws_handshake_and_frame_validation() {
    std::fprintf(stderr, "[RUN] test_ws_handshake_and_frame_validation\n");
    std::fflush(stderr);

    lighthop::net::TlsOptions tls{};
    tls.allow_insecure_http = true;
    tls.timeout_ms = 1000;

    // 1. Fake status line containing " 101 "
    {
        TcpServer srv([](int cfd, const std::atomic<bool>&) {
            do_ws_upgrade_server(cfd, true, "HTTP/1.1 200 101 OK");
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_ERR_IO);
    }
    // 2. Missing Connection: Upgrade
    {
        TcpServer srv([](int cfd, const std::atomic<bool>&) {
            do_ws_upgrade_server(cfd, true, "HTTP/1.1 101 Switching Protocols", "Upgrade: websocket\r\n", "");
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_ERR_IO);
    }
    // 3. Connection header without upgrade token
    {
        TcpServer srv([](int cfd, const std::atomic<bool>&) {
            do_ws_upgrade_server(cfd, true, "HTTP/1.1 101 Switching Protocols", "Upgrade: websocket\r\n",
                                 "Connection: keep-alive\r\n");
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_ERR_IO);
    }
    // 4. Missing Upgrade: websocket
    {
        TcpServer srv([](int cfd, const std::atomic<bool>&) {
            do_ws_upgrade_server(cfd, true, "HTTP/1.1 101 Switching Protocols", "", "Connection: Upgrade\r\n");
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_ERR_IO);
    }
    // 5. Wrong Sec-WebSocket-Accept
    {
        TcpServer srv([](int cfd, const std::atomic<bool>&) {
            do_ws_upgrade_server(cfd, false);
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_ERR_IO);
    }
    // 6. Valid multi-token Connection + case-insensitive Upgrade
    {
        TcpServer srv([](int cfd, const std::atomic<bool>& stop) {
            do_ws_upgrade_server(cfd, true, "HTTP/1.1 101 Switching Protocols",
                                 "upgrade: WebSocket\r\n", "connection: keep-alive, Upgrade\r\n");
            const std::uint8_t msg[] = {'o', 'k'};
            send_server_ws_frame(cfd, true, 0x00u, 0x01u, msg);
            wait_until_stop(stop, 500);
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_OK);
        lighthop::net::WsMessage msg{};
        CHECK(ws->recv(msg, 1000) == LH_OK);
        CHECK(msg.opcode == lighthop::net::WsOpcode::Text);
        CHECK(msg.data.size() == 2u && msg.data[0] == 'o' && msg.data[1] == 'k');
    }
    // 7. Non-zero RSV1, RSV2, RSV3
    for (std::uint8_t rsv : {std::uint8_t{0x40u}, std::uint8_t{0x20u}, std::uint8_t{0x10u}}) {
        TcpServer srv([rsv](int cfd, const std::atomic<bool>& stop) {
            do_ws_upgrade_server(cfd);
            send_server_ws_frame(cfd, true, rsv, 0x02u, {});
            wait_until_stop(stop, 500);
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_OK);
        lighthop::net::WsMessage msg{};
        CHECK(ws->recv(msg, 500) == LH_ERR_IO);
        CHECK(!ws->is_open());
    }
    // 8. Invalid UTF-8 text frames (bad byte, surrogate, overlong)
    const std::vector<std::vector<std::uint8_t>> bad_utf8_cases = {
        {0xFFu, 0xFEu},
        {0xEDu, 0xA0u, 0x80u},
        {0xC0u, 0xAFu},
    };
    for (const auto& payload : bad_utf8_cases) {
        TcpServer srv([payload](int cfd, const std::atomic<bool>& stop) {
            do_ws_upgrade_server(cfd);
            send_server_ws_frame(cfd, true, 0x00u, 0x01u, payload);
            wait_until_stop(stop, 500);
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_OK);
        lighthop::net::WsMessage msg{};
        CHECK(ws->recv(msg, 500) == LH_ERR_IO);
        CHECK(!ws->is_open());
    }
    // 9. Invalid UTF-8 fragmented text frame
    {
        TcpServer srv([](int cfd, const std::atomic<bool>& stop) {
            do_ws_upgrade_server(cfd);
            const std::uint8_t p1[] = {'a', 0xEDu};
            const std::uint8_t p2[] = {0xA0u, 0x80u};
            send_server_ws_frame(cfd, false, 0x00u, 0x01u, p1);
            send_server_ws_frame(cfd, true, 0x00u, 0x00u, p2);
            wait_until_stop(stop, 500);
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_OK);
        lighthop::net::WsMessage msg{};
        CHECK(ws->recv(msg, 500) == LH_ERR_IO);
        CHECK(!ws->is_open());
    }
    // 10. Invalid UTF-8 close reason replies with close code 1007 and fails recv
    {
        std::atomic<int> got_close_code{0};
        TcpServer srv([&got_close_code](int cfd, const std::atomic<bool>&) {
            do_ws_upgrade_server(cfd);
            const std::uint8_t bad_close[] = {0x03u, 0xE8u, 0xFFu, 0xFEu};
            send_server_ws_frame(cfd, true, 0x00u, 0x08u, bad_close);
            std::uint8_t op = 0;
            std::vector<std::uint8_t> reply;
            if (read_client_ws_frame(cfd, op, reply, 500) && op == 0x08u && reply.size() >= 2u) {
                got_close_code.store((static_cast<int>(reply[0]) << 8) | reply[1]);
            }
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_OK);
        lighthop::net::WsMessage msg{};
        CHECK(ws->recv(msg, 500) == LH_ERR_IO);
        CHECK(!ws->is_open());
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        CHECK(got_close_code.load() == 1007);
    }
    // 11. Ping -> Pong preserved
    {
        std::atomic<bool> got_pong{false};
        TcpServer srv([&got_pong](int cfd, const std::atomic<bool>& stop) {
            do_ws_upgrade_server(cfd);
            const std::uint8_t ping[] = {'h', 'i'};
            send_server_ws_frame(cfd, true, 0x00u, 0x09u, ping);
            std::uint8_t op = 0;
            std::vector<std::uint8_t> reply;
            if (read_client_ws_frame(cfd, op, reply, 1000) && op == 0x0Au &&
                reply.size() == 2u && reply[0] == 'h' && reply[1] == 'i') {
                got_pong.store(true);
            }
            const std::uint8_t ok[] = {'o', 'k'};
            send_server_ws_frame(cfd, true, 0x00u, 0x01u, ok);
            wait_until_stop(stop, 500);
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_OK);
        lighthop::net::WsMessage msg{};
        CHECK(ws->recv(msg, 1000) == LH_OK);
        CHECK(msg.data.size() == 2u && msg.data[0] == 'o' && msg.data[1] == 'k');
        CHECK(got_pong.load());
    }
    // 12. Excessive consecutive control frames aborted
    {
        TcpServer srv([](int cfd, const std::atomic<bool>& stop) {
            do_ws_upgrade_server(cfd);
            for (int i = 0; i < 20; ++i) {
                send_server_ws_frame(cfd, true, 0x00u, 0x0Au, {});
            }
            wait_until_stop(stop, 500);
        });
        auto ws = lighthop::net::create_default_ws_client();
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_OK);
        lighthop::net::WsMessage msg{};
        CHECK(ws->recv(msg, 500) == LH_ERR_IO);
        CHECK(!ws->is_open());
    }
}

void test_timeouts_and_concurrency() {
    std::fprintf(stderr, "[RUN] test_timeouts_and_concurrency\n");
    std::fflush(stderr);

    SelfSignedTls cert;

    // 1. Stalled TLS handshake times out cleanly
    {
        std::fprintf(stderr, "  [SUB] stalled TLS handshake\n");
        std::fflush(stderr);
        TcpServer srv([](int, const std::atomic<bool>& stop) {
            wait_until_stop(stop, 3000);
        });
        auto http = lighthop::net::create_default_http_client();
        lighthop::net::TlsOptions tls{};
        tls.ca_cert_pem = cert.cert_pem;
        tls.timeout_ms = 250;
        lighthop::net::HttpResponse resp{};
        const auto t0 = std::chrono::steady_clock::now();
        const lh_error_t rc = http->request("GET", srv.https_url(), {}, "", tls, resp);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        CHECK(rc == LH_ERR_TIMEOUT);
        CHECK(ms < 1500);
    }

    // 2a. Half-open TCP HTTP server sending partial headers
    {
        std::fprintf(stderr, "  [SUB] half-open HTTP partial headers\n");
        std::fflush(stderr);
        TcpServer srv([](int cfd, const std::atomic<bool>& stop) {
            (void)read_http_head_fd(cfd);
            (void)send_str_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Len");
            wait_until_stop(stop, 3000);
        });
        auto http = lighthop::net::create_default_http_client();
        lighthop::net::TlsOptions tls{};
        tls.allow_insecure_http = true;
        tls.timeout_ms = 250;
        lighthop::net::HttpResponse resp{};
        const auto t0 = std::chrono::steady_clock::now();
        const lh_error_t rc = http->request("GET", srv.http_url(), {}, "", tls, resp);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        CHECK(rc == LH_ERR_TIMEOUT);
        CHECK(ms < 1500);
    }

    // 2b. Half-open TCP HTTP server sending partial Content-Length body
    {
        std::fprintf(stderr, "  [SUB] half-open HTTP partial body\n");
        std::fflush(stderr);
        TcpServer srv([](int cfd, const std::atomic<bool>& stop) {
            (void)read_http_head_fd(cfd);
            (void)send_str_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello");
            wait_until_stop(stop, 3000);
        });
        auto http = lighthop::net::create_default_http_client();
        lighthop::net::TlsOptions tls{};
        tls.allow_insecure_http = true;
        tls.timeout_ms = 250;
        lighthop::net::HttpResponse resp{};
        const auto t0 = std::chrono::steady_clock::now();
        const lh_error_t rc = http->request("GET", srv.http_url(), {}, "", tls, resp);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        CHECK(rc == LH_ERR_TIMEOUT);
        CHECK(ms < 1500);
    }

    // 2c. Half-open TLS HTTP server sending 1 byte of a TLS record after handshake
    {
        std::fprintf(stderr, "  [SUB] half-open TLS 1-byte record\n");
        std::fflush(stderr);
        TcpServer srv([&cert](int cfd, const std::atomic<bool>& stop) {
            SSL* ssl = ::SSL_new(cert.server_ctx);
            ::SSL_set_fd(ssl, cfd);
            if (::SSL_accept(ssl) == 1) {
                char req[1024];
                (void)::SSL_read(ssl, req, sizeof(req));
                const std::uint8_t one_byte = 0x17u;
                (void)send_all_fd(cfd, &one_byte, 1u);
                wait_until_stop(stop, 3000);
            }
            ::SSL_set_quiet_shutdown(ssl, 1);
            ::SSL_shutdown(ssl);
            ::SSL_free(ssl);
        });
        auto http = lighthop::net::create_default_http_client();
        lighthop::net::TlsOptions tls{};
        tls.ca_cert_pem = cert.cert_pem;
        tls.timeout_ms = 250;
        lighthop::net::HttpResponse resp{};
        const auto t0 = std::chrono::steady_clock::now();
        const lh_error_t rc = http->request("GET", srv.https_url(), {}, "", tls, resp);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        CHECK(rc == LH_ERR_TIMEOUT);
        CHECK(ms < 1500);
    }

    // 3a. Stalled WS peer -> send_binary times out in ~1.5-2.5s
    {
        std::fprintf(stderr, "  [SUB] stalled WS send_binary timeout\n");
        std::fflush(stderr);
        TcpServer srv([](int cfd, const std::atomic<bool>& stop) {
            do_ws_upgrade_server(cfd);
            wait_until_stop(stop, 5000);
        });
        auto ws = lighthop::net::create_default_ws_client();
        lighthop::net::TlsOptions tls{};
        tls.allow_insecure_http = true;
        tls.timeout_ms = 500;
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_OK);
        std::vector<std::uint8_t> chunk(65536u, 0x42u);
        lh_error_t last_rc = LH_OK;
        std::int64_t fail_ms = 0;
        for (int i = 0; i < 512; ++i) {
            const auto t0 = std::chrono::steady_clock::now();
            last_rc = ws->send_binary(chunk);
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0).count();
            if (last_rc != LH_OK) {
                fail_ms = ms;
                break;
            }
        }
        CHECK(last_rc == LH_ERR_TIMEOUT);
        CHECK(fail_ms >= 1200 && fail_ms <= 2800);
        CHECK(!ws->is_open());
    }

    // 3b. Concurrent WS recv() + send_binary() + close() never deadlock (TLS)
    {
        std::fprintf(stderr, "  [SUB] concurrent WSS recv + send_binary + close\n");
        std::fflush(stderr);
        TcpServer srv([&cert](int cfd, const std::atomic<bool>& stop) {
            SSL* ssl = ::SSL_new(cert.server_ctx);
            ::SSL_set_fd(ssl, cfd);
            if (::SSL_accept(ssl) == 1) {
                char req[2048]{};
                const int n = ::SSL_read(ssl, req, static_cast<int>(sizeof(req) - 1u));
                if (n > 0) {
                    const std::string key = extract_header(std::string(req, static_cast<std::size_t>(n)),
                                                           "sec-websocket-key");
                    const std::string resp =
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        "Sec-WebSocket-Accept: " + compute_ws_accept(key) + "\r\n\r\n";
                    (void)::SSL_write(ssl, resp.data(), static_cast<int>(resp.size()));
                    wait_until_stop(stop, 5000);
                }
            }
            ::SSL_set_quiet_shutdown(ssl, 1);
            ::SSL_shutdown(ssl);
            ::SSL_free(ssl);
        });
        auto ws = lighthop::net::create_default_ws_client();
        lighthop::net::TlsOptions tls{};
        tls.ca_cert_pem = cert.cert_pem;
        tls.timeout_ms = 1000;
        CHECK(ws->connect(srv.wss_url(), {}, tls) == LH_OK);

        std::atomic<bool> recv_done{false};
        std::atomic<bool> send_done{false};
        std::atomic<bool> stop_sending{false};
        std::thread reader([&]() {
            lighthop::net::WsMessage msg{};
            (void)ws->recv(msg, 10000);
            recv_done.store(true);
        });
        std::thread writer([&]() {
            std::vector<std::uint8_t> chunk(65536u, 0x55u);
            while (!stop_sending.load()) {
                if (ws->send_binary(chunk) != LH_OK) break;
            }
            send_done.store(true);
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        const auto t0 = std::chrono::steady_clock::now();
        ws->close();
        stop_sending.store(true);
        reader.join();
        writer.join();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        CHECK(recv_done.load());
        CHECK(send_done.load());
        CHECK(ms < 1500);
        CHECK(!ws->is_open());
    }

    // 3c. Concurrent plaintext WS recv() + send_binary() + close()
    {
        std::fprintf(stderr, "  [SUB] concurrent WS recv + send_binary + close\n");
        std::fflush(stderr);
        TcpServer srv([](int cfd, const std::atomic<bool>& stop) {
            do_ws_upgrade_server(cfd);
            wait_until_stop(stop, 5000);
        });
        auto ws = lighthop::net::create_default_ws_client();
        lighthop::net::TlsOptions tls{};
        tls.allow_insecure_http = true;
        tls.timeout_ms = 1000;
        CHECK(ws->connect(srv.ws_url(), {}, tls) == LH_OK);

        std::atomic<bool> recv_done{false};
        std::atomic<bool> send_done{false};
        std::atomic<bool> stop_sending{false};
        std::thread reader([&]() {
            lighthop::net::WsMessage msg{};
            (void)ws->recv(msg, 10000);
            recv_done.store(true);
        });
        std::thread writer([&]() {
            std::vector<std::uint8_t> chunk(65536u, 0x33u);
            while (!stop_sending.load()) {
                if (ws->send_binary(chunk) != LH_OK) break;
            }
            send_done.store(true);
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(150));
        const auto t0 = std::chrono::steady_clock::now();
        ws->close();
        stop_sending.store(true);
        reader.join();
        writer.join();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        CHECK(recv_done.load());
        CHECK(send_done.load());
        CHECK(ms < 1500);
        CHECK(!ws->is_open());
    }

    // 4. IPv6 loopback Host header bracket formatting (skipped if ::1 unavailable)
    {
        const int lfd = ::socket(AF_INET6, SOCK_STREAM, 0);
        if (lfd >= 0) {
            sockaddr_in6 addr{};
            addr.sin6_family = AF_INET6;
            addr.sin6_addr = in6addr_loopback;
            addr.sin6_port = 0;
            if (::bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 && ::listen(lfd, 2) == 0) {
                std::fprintf(stderr, "  [SUB] IPv6 Host header formatting\n");
                std::fflush(stderr);
                socklen_t alen = sizeof(addr);
                (void)::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &alen);
                const std::uint16_t port = ::ntohs(addr.sin6_port);
                std::string seen_host;
                std::thread srv([lfd, &seen_host]() {
                    const int cfd = ::accept(lfd, nullptr, nullptr);
                    if (cfd >= 0) {
                        const std::string req = read_http_head_fd(cfd);
                        seen_host = extract_header(req, "host");
                        (void)send_str_fd(cfd, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        ::close(cfd);
                    }
                });
                auto http = lighthop::net::create_default_http_client();
                lighthop::net::TlsOptions tls{};
                tls.allow_insecure_http = true;
                tls.timeout_ms = 1000;
                lighthop::net::HttpResponse resp{};
                const std::string url = "http://[::1]:" + std::to_string(port) + "/test";
                CHECK(http->request("GET", url, {}, "", tls, resp) == LH_OK);
                CHECK(resp.body == "ok");
                srv.join();
                CHECK(seen_host == "[::1]:" + std::to_string(port));
            }
            ::close(lfd);
        }
    }
}

#endif

}  // namespace

int main() {
    if (!lighthop::crypto::ensure_initialized()) return 1;
    test_parse_url();
#if !defined(_WIN32) && !defined(__APPLE__)
    test_http_parsing_and_truncation();
    test_ws_handshake_and_frame_validation();
    test_timeouts_and_concurrency();
#endif
    if (g_failures > 0) {
        std::fprintf(stderr, "TOTAL FAILURES: %d\n", g_failures);
        return 1;
    }
    std::fprintf(stderr, "ALL http_ws_test PASSED\n");
    return 0;
}
