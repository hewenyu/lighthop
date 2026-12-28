#include "control_runtime.hpp"
#include "desktop_stream.hpp"
#include "ipc_json.hpp"
#include "json_lite.hpp"
#include "lighthop/control_client.hpp"
#include "lighthop/crypto.hpp"
#include "lighthop_core.h"
#include "rpc_dispatcher.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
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
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

int failures = 0;
int checks = 0;

void check(bool condition, const char* expr, const char* file, int line) {
    ++checks;
    if (!condition) {
        ++failures;
        std::fprintf(stderr, "FAIL %s:%d: %s\n", file, line, expr);
    }
}

#define CHECK(expr) check((expr), #expr, __FILE__, __LINE__)

#ifdef _WIN32
using TestSocket = SOCKET;
constexpr TestSocket kInvalidSock = INVALID_SOCKET;
void close_sock(TestSocket s) { if (s != kInvalidSock) ::closesocket(s); }
void shutdown_write(TestSocket s) { (void)::shutdown(s, SD_SEND); }
#else
using TestSocket = int;
constexpr TestSocket kInvalidSock = -1;
void close_sock(TestSocket s) { if (s != kInvalidSock) ::close(s); }
void shutdown_write(TestSocket s) { (void)::shutdown(s, SHUT_WR); }
#endif

std::string path_to_utf8(const std::filesystem::path& path) {
    const std::u8string u8 = path.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

void set_recv_timeout_ms(TestSocket sock, int ms) {
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(ms);
    (void)::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    (void)::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
}

TestSocket connect_loopback(std::uint16_t port, int timeout_ms = 3000) {
    TestSocket sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == kInvalidSock) return kInvalidSock;
    set_recv_timeout_ms(sock, timeout_ms);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (::connect(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        close_sock(sock);
        return kInvalidSock;
    }
    return sock;
}

bool send_all(TestSocket sock, std::string_view data) {
    std::size_t off = 0;
    while (off < data.size()) {
#ifdef _WIN32
        const int n = ::send(sock, data.data() + off, static_cast<int>(data.size() - off), 0);
#else
        const ssize_t n = ::send(sock, data.data() + off, data.size() - off, 0);
#endif
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

std::string recv_until_header_end(TestSocket sock) {
    std::string buf;
    char tmp[1024];
    while (buf.find("\r\n\r\n") == std::string::npos) {
#ifdef _WIN32
        const int n = ::recv(sock, tmp, static_cast<int>(sizeof(tmp)), 0);
#else
        const ssize_t n = ::recv(sock, tmp, sizeof(tmp), 0);
#endif
        if (n <= 0) break;
        buf.append(tmp, static_cast<std::size_t>(n));
    }
    return buf;
}

std::string make_client_ws_frame(std::uint8_t opcode, std::string_view payload, bool masked = true, bool fin = true) {
    std::string out;
    out.push_back(static_cast<char>((fin ? 0x80u : 0x00u) | (opcode & 0x0fu)));
    const std::uint8_t mask_bit = masked ? 0x80u : 0x00u;
    if (payload.size() <= 125u) {
        out.push_back(static_cast<char>(mask_bit | payload.size()));
    } else if (payload.size() <= 65535u) {
        out.push_back(static_cast<char>(mask_bit | 126u));
        out.push_back(static_cast<char>((payload.size() >> 8) & 0xffu));
        out.push_back(static_cast<char>(payload.size() & 0xffu));
    } else {
        out.push_back(static_cast<char>(mask_bit | 127u));
        const std::uint64_t len64 = static_cast<std::uint64_t>(payload.size());
        for (int shift = 56; shift >= 0; shift -= 8) {
            out.push_back(static_cast<char>((len64 >> static_cast<unsigned>(shift)) & 0xffu));
        }
    }
    const std::array<std::uint8_t, 4> mask{0x37u, 0xfau, 0x21u, 0x3du};
    if (masked) {
        for (std::uint8_t m : mask) out.push_back(static_cast<char>(m));
        for (std::size_t i = 0; i < payload.size(); ++i) {
            out.push_back(static_cast<char>(static_cast<std::uint8_t>(payload[i]) ^ mask[i % 4u]));
        }
    } else {
        out.append(payload);
    }
    return out;
}

struct WsFrame {
    bool ok = false;
    std::uint8_t opcode = 0;
    std::string payload;
};

bool recv_exact(TestSocket sock, std::string& carry, std::size_t needed) {
    char tmp[1024];
    while (carry.size() < needed) {
#ifdef _WIN32
        const int n = ::recv(sock, tmp, static_cast<int>(sizeof(tmp)), 0);
#else
        const ssize_t n = ::recv(sock, tmp, sizeof(tmp), 0);
#endif
        if (n <= 0) return false;
        carry.append(tmp, static_cast<std::size_t>(n));
    }
    return true;
}

WsFrame read_server_ws_frame(TestSocket sock, std::string& carry) {
    WsFrame frame;
    if (!recv_exact(sock, carry, 2u)) return frame;
    const std::uint8_t b0 = static_cast<std::uint8_t>(carry[0]);
    const std::uint8_t b1 = static_cast<std::uint8_t>(carry[1]);
    frame.opcode = static_cast<std::uint8_t>(b0 & 0x0fu);
    std::size_t header_len = 2u;
    std::uint64_t payload_len = static_cast<std::uint64_t>(b1 & 0x7fu);
    if (payload_len == 126u) {
        if (!recv_exact(sock, carry, 4u)) return frame;
        payload_len = (static_cast<std::uint64_t>(static_cast<std::uint8_t>(carry[2])) << 8)
            | static_cast<std::uint64_t>(static_cast<std::uint8_t>(carry[3]));
        header_len = 4u;
    } else if (payload_len == 127u) {
        if (!recv_exact(sock, carry, 10u)) return frame;
        payload_len = 0;
        for (std::size_t i = 0; i < 8u; ++i) {
            payload_len = (payload_len << 8) | static_cast<std::uint64_t>(static_cast<std::uint8_t>(carry[2u + i]));
        }
        header_len = 10u;
    }
    if (!recv_exact(sock, carry, header_len + static_cast<std::size_t>(payload_len))) return frame;
    frame.payload = carry.substr(header_len, static_cast<std::size_t>(payload_len));
    carry.erase(0, header_len + static_cast<std::size_t>(payload_len));
    frame.ok = true;
    return frame;
}

std::uint16_t extract_close_code(const WsFrame& frame) {
    if (!frame.ok || frame.opcode != 0x8u || frame.payload.size() < 2u) return 0u;
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(static_cast<std::uint8_t>(frame.payload[0])) << 8)
        | static_cast<std::uint16_t>(static_cast<std::uint8_t>(frame.payload[1]))
    );
}

std::string read_file_text(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string send_raw_http(std::uint16_t port, std::string_view req) {
    TestSocket sock = connect_loopback(port);
    if (sock == kInvalidSock) return "";
    if (!send_all(sock, req)) {
        close_sock(sock);
        return "";
    }
    std::string resp = recv_until_header_end(sock);
    close_sock(sock);
    return resp;
}

std::string make_upgrade_request(std::uint16_t port, const std::string& token) {
    return "GET /ipc HTTP/1.1\r\n"
        "Host: 127.0.0.1:" + std::to_string(port) + "\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Authorization: Bearer " + token + "\r\n\r\n";
}

bool open_authenticated_ws(std::uint16_t port, const std::string& token, TestSocket& out_sock, std::string& out_carry) {
    TestSocket sock = connect_loopback(port);
    if (sock == kInvalidSock) return false;
    if (!send_all(sock, make_upgrade_request(port, token))) {
        close_sock(sock);
        return false;
    }
    const std::string raw = recv_until_header_end(sock);
    const std::size_t end = raw.find("\r\n\r\n");
    if (end == std::string::npos) {
        close_sock(sock);
        return false;
    }
    const std::string headers = raw.substr(0, end);
    if (headers.find("HTTP/1.1 101 Switching Protocols") != 0
        || headers.find("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == std::string::npos) {
        close_sock(sock);
        return false;
    }
    out_carry = raw.substr(end + 4u);
    out_sock = sock;
    return true;
}

void test_ipc_positive_and_security_matrix() {
    const auto temp_dir = std::filesystem::temp_directory_path()
        / ("lighthop-ipc-test-" + lighthop::crypto::random_hex(8));
    std::filesystem::create_directories(temp_dir);
    const auto endpoint_file = temp_dir / "endpoint.json";

    lh_engine_config_t cfg{};
    cfg.struct_size = static_cast<std::uint32_t>(sizeof(cfg));
    cfg.abi_version = LH_ABI_VERSION;
    lh_engine_t* engine = nullptr;
    CHECK(lh_engine_create(&cfg, &engine) == LH_OK);

#ifndef _WIN32
    {
        const auto decoy = temp_dir / "decoy.txt";
        {
            std::ofstream out(decoy);
            out << "keep-me";
        }
        const auto symlink_target = temp_dir / "symlink-endpoint.json";
        std::filesystem::create_symlink(decoy, symlink_target);
        std::uint16_t bad_port = 0;
        CHECK(lh_ipc_start(engine, path_to_utf8(symlink_target).c_str(), &bad_port) == LH_ERR_IO);
        CHECK(bad_port == 0u);
        CHECK(read_file_text(decoy) == "keep-me");
        std::filesystem::remove(symlink_target);
        std::filesystem::remove(decoy);
    }
#endif

    std::uint16_t port = 0;
    CHECK(lh_ipc_start(engine, path_to_utf8(endpoint_file).c_str(), &port) == LH_OK);
    CHECK(port > 0u);
    CHECK(std::filesystem::exists(endpoint_file));

#ifndef _WIN32
    {
        struct stat st{};
        CHECK(::lstat(path_to_utf8(endpoint_file).c_str(), &st) == 0);
        CHECK((st.st_mode & 0777) == 0600);
    }
#endif

    const auto ep_doc = json_lite::parse(read_file_text(endpoint_file));
    const std::string token = ep_doc.at("token").as_string();
    CHECK(token.size() == 64u);
    CHECK(static_cast<std::uint16_t>(ep_doc.at("port").as_number()) == port);
    CHECK(ep_doc.at("url").as_string() == "ws://127.0.0.1:" + std::to_string(port) + "/ipc");

    {
        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, ws, carry));

        CHECK(send_all(ws, make_client_ws_frame(0x9u, "ping-body")));
        const auto pong = read_server_ws_frame(ws, carry);
        CHECK(pong.ok && pong.opcode == 0xAu && pong.payload == "ping-body");

        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":1,"method":"engine.status"})")));
        const auto status_frame = read_server_ws_frame(ws, carry);
        CHECK(status_frame.ok && status_frame.opcode == 0x1u);
        const auto status_json = json_lite::parse(status_frame.payload);
        CHECK(static_cast<int>(status_json.at("result").at("abiVersion").as_number()) == 1);
        CHECK(static_cast<int>(status_json.at("result").at("activeSessions").as_number()) == 0);
        CHECK(status_json.at("result").at("hostSupported").is_bool());
        CHECK(status_json.at("result").at("canShareDesktop").is_bool());
        CHECK(status_json.at("result").at("screenCaptureOk").is_bool());
        CHECK(status_json.at("result").at("accessibilityOk").is_bool());
        CHECK(status_json.at("result").at("screenCaptureRestartRequired").is_bool());

        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":101,"method":"permissions.status"})")));
        const auto perm_frame = read_server_ws_frame(ws, carry);
        CHECK(perm_frame.ok && perm_frame.opcode == 0x1u);
        const auto perm_json = json_lite::parse(perm_frame.payload);
        CHECK(perm_json.at("result").at("hostSupported").is_bool());
        CHECK(perm_json.at("result").at("canShareDesktop").is_bool());
        CHECK(perm_json.at("result").at("screenCaptureOk").is_bool());
        CHECK(perm_json.at("result").at("accessibilityOk").is_bool());
        CHECK(perm_json.at("result").at("screenCaptureRestartRequired").is_bool());

        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":102,"method":"permissions.open_settings","params":{"target":"invalid"}})")));
        const auto open_err_frame = read_server_ws_frame(ws, carry);
        CHECK(open_err_frame.ok && open_err_frame.opcode == 0x1u);
        const auto open_err_json = json_lite::parse(open_err_frame.payload);
        CHECK(open_err_json.find("error") != nullptr);

        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":2,"method":"session.create"})")));
        const auto legacy_frame = read_server_ws_frame(ws, carry);
        CHECK(legacy_frame.ok && legacy_frame.opcode == 0x1u);
        const auto legacy_json = json_lite::parse(legacy_frame.payload);
        CHECK(static_cast<int>(legacy_json.at("error").at("code").as_number()) == LH_ERR_INVALID_ARG);

        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":3,"method":"session.request_keyframe"})")));
        const auto kf_frame = read_server_ws_frame(ws, carry);
        CHECK(kf_frame.ok && kf_frame.opcode == 0x1u);
        const auto kf_json = json_lite::parse(kf_frame.payload);
        CHECK(kf_json.find("error") != nullptr);

        close_sock(ws);
    }

    const std::string base_ws_headers =
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n";
    const std::string valid_host = "Host: 127.0.0.1:" + std::to_string(port) + "\r\n";

    CHECK(send_raw_http(port, "GET /ipc HTTP/1.1\r\n" + valid_host + base_ws_headers + "\r\n")
        .find("HTTP/1.1 401") == 0);

    CHECK(send_raw_http(port, "GET /ipc HTTP/1.1\r\n" + valid_host + base_ws_headers + "Authorization: Bearer deadbeef\r\n\r\n")
        .find("HTTP/1.1 401") == 0);

    CHECK(send_raw_http(port, "GET /ipc?token=" + token + " HTTP/1.1\r\n" + valid_host + base_ws_headers + "\r\n")
        .find("HTTP/1.1 401") == 0);

    CHECK(send_raw_http(port, "GET /ipc HTTP/1.1\r\n" + valid_host + base_ws_headers
        + "Authorization: Bearer " + token + "\r\nAuthorization: Bearer " + token + "\r\n\r\n")
        .find("HTTP/1.1 401") == 0);

    CHECK(send_raw_http(port, "GET /ipc HTTP/1.1\r\n" + valid_host + base_ws_headers
        + "Origin: https://attacker.invalid\r\nAuthorization: Bearer " + token + "\r\n\r\n")
        .find("HTTP/1.1 403") == 0);

    CHECK(send_raw_http(port, "GET /ipc HTTP/1.1\r\n" + valid_host + base_ws_headers
        + "Origin : https://evil.example\r\nAuthorization: Bearer " + token + "\r\n\r\n")
        .find("HTTP/1.1 400") == 0);

    CHECK(send_raw_http(port, "GET /ipc HTTP/1.1\r\n" + valid_host + base_ws_headers
        + "Sec-Fetch-Mode: websocket\r\nAuthorization: Bearer " + token + "\r\n\r\n")
        .find("HTTP/1.1 403") == 0);

    CHECK(send_raw_http(port, "GET /ipc HTTP/1.1\r\nHost: evil.local:" + std::to_string(port) + "\r\n" + base_ws_headers
        + "Authorization: Bearer " + token + "\r\n\r\n")
        .find("HTTP/1.1 403") == 0);
    CHECK(send_raw_http(port, "GET /ipc HTTP/1.1\r\nHost: localhost:" + std::to_string(port) + "\r\n" + base_ws_headers
        + "Authorization: Bearer " + token + "\r\n\r\n")
        .find("HTTP/1.1 403") == 0);

    {
        TestSocket ws = connect_loopback(port);
        CHECK(ws != kInvalidSock);
        const std::string pad(10240u, 'x');
        const std::string rpc = R"({"v":1,"id":41,"method":"engine.status","params":{"pad":")" + pad + R"("}})";
        const std::string combined = make_upgrade_request(port, token) + make_client_ws_frame(0x1u, rpc);
        CHECK(send_all(ws, combined));

        const std::string raw = recv_until_header_end(ws);
        const std::size_t end = raw.find("\r\n\r\n");
        CHECK(end != std::string::npos);
        CHECK(raw.find("HTTP/1.1 101 Switching Protocols") == 0);
        std::string carry = raw.substr(end + 4u);
        const auto resp = read_server_ws_frame(ws, carry);
        CHECK(resp.ok && resp.opcode == 0x1u);
        const auto j = json_lite::parse(resp.payload);
        CHECK(static_cast<int>(j.at("id").as_number()) == 41);
        CHECK(static_cast<int>(j.at("result").at("abiVersion").as_number()) == 1);
        close_sock(ws);
    }

    {
        TestSocket ws = connect_loopback(port);
        CHECK(ws != kInvalidSock);
        const std::string combined = make_upgrade_request(port, token)
            + make_client_ws_frame(0x1u, R"({"v":1,"id":42,"method":"engine.status"})");
        CHECK(send_all(ws, combined));
        shutdown_write(ws);

        const std::string raw = recv_until_header_end(ws);
        const std::size_t end = raw.find("\r\n\r\n");
        CHECK(end != std::string::npos);
        CHECK(raw.find("HTTP/1.1 101 Switching Protocols") == 0);
        std::string carry = raw.substr(end + 4u);
        const auto resp = read_server_ws_frame(ws, carry);
        CHECK(resp.ok && resp.opcode == 0x1u);
        CHECK(static_cast<int>(json_lite::parse(resp.payload).at("id").as_number()) == 42);
        close_sock(ws);
    }

    {
        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, ws, carry));
        const std::string pad(200000u, 'p');
        std::string burst;
        for (int id = 101; id <= 103; ++id) {
            const std::string rpc = R"({"v":1,"id":)" + std::to_string(id)
                + R"(,"method":"engine.status","params":{"pad":")" + pad + R"("}})";
            burst += make_client_ws_frame(0x1u, rpc);
        }
        CHECK(send_all(ws, burst));
        for (int id = 101; id <= 103; ++id) {
            const auto resp = read_server_ws_frame(ws, carry);
            CHECK(resp.ok && resp.opcode == 0x1u);
            const auto j = json_lite::parse(resp.payload);
            CHECK(static_cast<int>(j.at("id").as_number()) == id);
            CHECK(static_cast<int>(j.at("result").at("abiVersion").as_number()) == 1);
        }
        close_sock(ws);
    }

    {
        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, ws, carry));
        CHECK(send_all(ws, make_client_ws_frame(0x1u, "{\"v\":1,\"id\":\"\\uD83D\\uDE00\",\"method\":\"engine.status\"}")));
        const auto ok_resp = read_server_ws_frame(ws, carry);
        CHECK(ok_resp.ok && ok_resp.opcode == 0x1u);
        CHECK(ok_resp.payload.find("\xF0\x9F\x98\x80") != std::string::npos);

        CHECK(send_all(ws, make_client_ws_frame(0x1u, "{\"v\":1,\"id\":\"\\uD83D\",\"method\":\"engine.status\"}")));
        const auto bad_hi = read_server_ws_frame(ws, carry);
        CHECK(bad_hi.ok && bad_hi.opcode == 0x1u);
        CHECK(static_cast<int>(json_lite::parse(bad_hi.payload).at("error").at("code").as_number()) == LH_ERR_INVALID_ARG);

        CHECK(send_all(ws, make_client_ws_frame(0x1u, "{\"v\":1,\"id\":\"\\uDE00\",\"method\":\"engine.status\"}")));
        const auto bad_lo = read_server_ws_frame(ws, carry);
        CHECK(bad_lo.ok && bad_lo.opcode == 0x1u);
        CHECK(static_cast<int>(json_lite::parse(bad_lo.payload).at("error").at("code").as_number()) == LH_ERR_INVALID_ARG);
        close_sock(ws);
    }

    {
        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, ws, carry));
        const std::string invalid_utf8 = "{\"v\":1,\"id\":\"\xED\xA0\x80\",\"method\":\"engine.status\"}";
        CHECK(send_all(ws, make_client_ws_frame(0x1u, invalid_utf8)));
        const auto close_frame = read_server_ws_frame(ws, carry);
        CHECK(extract_close_code(close_frame) == 1007u);
        close_sock(ws);
    }

    {
        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, ws, carry));
        CHECK(send_all(ws, make_client_ws_frame(0x8u, std::string_view("\x03", 1u))));
        const auto close_frame = read_server_ws_frame(ws, carry);
        CHECK(extract_close_code(close_frame) == 1002u);
        close_sock(ws);
    }

    {
        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, ws, carry));
        const char bad_code_1005[2] = {static_cast<char>(0x03), static_cast<char>(0xED)};
        CHECK(send_all(ws, make_client_ws_frame(0x8u, std::string_view(bad_code_1005, 2u))));
        const auto close_frame = read_server_ws_frame(ws, carry);
        CHECK(extract_close_code(close_frame) == 1002u);
        close_sock(ws);
    }

    {
        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, ws, carry));
        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":1,"method":"engine.status"})", false)));
        const auto close_frame = read_server_ws_frame(ws, carry);
        CHECK(extract_close_code(close_frame) == 1002u);
        close_sock(ws);
    }

    {
        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, ws, carry));
        std::string huge(512u * 1024u + 64u, 'a');
        (void)send_all(ws, make_client_ws_frame(0x1u, huge, true));
        const auto close_frame = read_server_ws_frame(ws, carry);
        CHECK(extract_close_code(close_frame) == 1009u);
        close_sock(ws);
    }

    {
        TestSocket slow = connect_loopback(port, 4000);
        CHECK(slow != kInvalidSock);
        CHECK(send_all(slow, "GET /ipc HTTP/1.1\r\nHost: 127.0.0.1:"));

        TestSocket fast = kInvalidSock;
        std::string carry;
        const auto t0 = std::chrono::steady_clock::now();
        CHECK(open_authenticated_ws(port, token, fast, carry));
        CHECK(send_all(fast, make_client_ws_frame(0x1u, R"({"v":1,"id":9,"method":"engine.status"})")));
        const auto resp = read_server_ws_frame(fast, carry);
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0);
        CHECK(resp.ok && elapsed.count() < 1000);
        close_sock(fast);

        char buf[32];
#ifdef _WIN32
        const int slow_n = ::recv(slow, buf, static_cast<int>(sizeof(buf)), 0);
#else
        const ssize_t slow_n = ::recv(slow, buf, sizeof(buf), 0);
#endif
        CHECK(slow_n == 0);
        close_sock(slow);
    }

    {
        const std::string bad = std::string("ok") + "\xC3" + "\x80" + "\xED\xA0\x80" + "\xFF" + "!";
        const std::string esc = lighthop::ipc_json::escape_string(bad);
        CHECK(esc == "\"ok\xC3\x80\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD!\"");
        CHECK(lighthop::ipc_json::parse("1e9999") == std::nullopt);
        CHECK(lighthop::ipc_json::parse("1.5").has_value());
    }

    CHECK(lh_ipc_stop(engine) == LH_OK);
    CHECK(!std::filesystem::exists(endpoint_file));
    CHECK(lh_engine_destroy(engine) == LH_OK);

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

void test_ipc_json_and_rpc_regressions() {
    CHECK(lighthop::ipc_json::parse("{\"s\":\"\xED\xA0\x80\"}") == std::nullopt);
    CHECK(lighthop::ipc_json::parse("{\"s\":\"\xFF\"}") == std::nullopt);
    CHECK(lighthop::ipc_json::parse("{\"s\":\"\xC3\"}") == std::nullopt);
    CHECK(lighthop::ipc_json::parse("{\"s\":\"a\x01b\"}") == std::nullopt);

    const auto dup = lighthop::ipc_json::parse(R"({"k":"first","k":"second"})");
    CHECK(dup.has_value());
    if (dup.has_value()) {
        const auto* kv = dup->find("k");
        CHECK(kv != nullptr && kv->is_string() && kv->as_string() == "second");
    }

    const auto big_id_doc = lighthop::ipc_json::parse(R"({"v":1,"id":99999999999999999999,"method":"engine.status"})");
    CHECK(big_id_doc.has_value());
    if (big_id_doc.has_value()) {
        CHECK(lighthop::RpcDispatcher::serialize_id(big_id_doc->find("id")) == "99999999999999999999");
    }

    CHECK(lighthop::RpcDispatcher::is_async_control_method("auth.status"));
    CHECK(!lighthop::RpcDispatcher::is_async_control_method("host.start"));
    CHECK(!lighthop::RpcDispatcher::is_async_control_method("relays.get_policy"));
}

void test_ipc_disconnect_fastlane_and_close_deadline() {
    const auto temp_dir = std::filesystem::temp_directory_path()
        / ("lighthop-ipc-reg-" + lighthop::crypto::random_hex(8));
    std::filesystem::create_directories(temp_dir);
    const auto endpoint_file = temp_dir / "endpoint.json";

    lh_engine_config_t cfg{};
    cfg.struct_size = static_cast<std::uint32_t>(sizeof(cfg));
    cfg.abi_version = LH_ABI_VERSION;
    lh_engine_t* engine = nullptr;
    CHECK(lh_engine_create(&cfg, &engine) == LH_OK);
    std::uint16_t port = 0;
    CHECK(lh_ipc_start(engine, path_to_utf8(endpoint_file).c_str(), &port) == LH_OK);
    const auto ep_doc = json_lite::parse(read_file_text(endpoint_file));
    const std::string token = ep_doc.at("token").as_string();

    // Echo large numeric id > INT64_MAX over real IPC server.
    {
        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, ws, carry));
        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":18446744073709551615,"method":"engine.status"})")));
        const auto resp = read_server_ws_frame(ws, carry);
        CHECK(resp.ok && resp.opcode == 0x1u);
        CHECK(resp.payload.find("\"id\":18446744073709551615,") != std::string::npos);

        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":7,"method":"engine.status"})")));
        const auto st_resp = read_server_ws_frame(ws, carry);
        CHECK(st_resp.ok && st_resp.opcode == 0x1u);
        const auto st_json = lighthop::ipc_json::parse(st_resp.payload);
        CHECK(st_json.has_value());
        const auto* st_res = st_json ? st_json->find("result") : nullptr;
        const auto* hs = st_res ? st_res->find("hostSupported") : nullptr;
#if LH_HAS_DESKTOP_HOST
        CHECK(hs != nullptr && hs->is_bool() && hs->as_bool() == true);
#else
        CHECK(hs != nullptr && hs->is_bool() && hs->as_bool() == false);
#endif
        close_sock(ws);
    }

    // Fast-lane session.disconnect must bypass a saturated 64-slot async queue.
    {
        TestSocket blocker_listen = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(blocker_listen != kInvalidSock);
        sockaddr_in baddr{};
        baddr.sin_family = AF_INET;
        baddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        baddr.sin_port = 0;
        CHECK(::bind(blocker_listen, reinterpret_cast<const sockaddr*>(&baddr), sizeof(baddr)) == 0);
        CHECK(::listen(blocker_listen, 4) == 0);
#ifdef _WIN32
        int blen = sizeof(baddr);
#else
        socklen_t blen = sizeof(baddr);
#endif
        CHECK(::getsockname(blocker_listen, reinterpret_cast<sockaddr*>(&baddr), &blen) == 0);
        const std::uint16_t bport = ntohs(baddr.sin_port);

        std::atomic<bool> release_blocker{false};
        std::atomic<bool> accepted_blocker{false};
        std::thread blocker_thread([&]() {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            TestSocket c = kInvalidSock;
            while (!release_blocker.load(std::memory_order_acquire)
                && std::chrono::steady_clock::now() < deadline) {
#ifdef _WIN32
                WSAPOLLFD pfd{blocker_listen, POLLRDNORM, 0};
                const int pr = ::WSAPoll(&pfd, 1, 50);
#else
                struct pollfd pfd{blocker_listen, POLLIN, 0};
                const int pr = ::poll(&pfd, 1, 50);
#endif
                if (pr > 0) {
                    c = ::accept(blocker_listen, nullptr, nullptr);
                    break;
                }
                if (pr < 0) break;
            }
            if (c != kInvalidSock) {
                accepted_blocker.store(true, std::memory_order_release);
                while (!release_blocker.load(std::memory_order_acquire)) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                }
                close_sock(c);
            }
        });

        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, ws, carry));
        const std::string state_dir = path_to_utf8(temp_dir / "state");
        const std::string cfg_req = std::string(R"({"v":1,"id":1,"method":"server.configure","params":{"url":"http://127.0.0.1:)")
            + std::to_string(bport) + R"(","allowInsecureHttp":true,"stateDir":)"
            + lighthop::ipc_json::escape_string(state_dir) + "}}";
        CHECK(send_all(ws, make_client_ws_frame(0x1u, cfg_req)));
        const auto cfg_resp = read_server_ws_frame(ws, carry);
        CHECK(cfg_resp.ok && cfg_resp.payload.find("\"result\"") != std::string::npos);

        // Hold control_thread on auth.login waiting for our local TCP listener.
        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":2,"method":"auth.login","params":{"username":"a","password":"b"}})")));
        for (int i = 0; i < 100 && !accepted_blocker.load(std::memory_order_acquire); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        CHECK(accepted_blocker.load(std::memory_order_acquire));

        // Fill all 64 async queue slots.
        std::string burst;
        for (int id = 100; id < 164; ++id) {
            burst += make_client_ws_frame(0x1u, R"({"v":1,"id":)" + std::to_string(id) + R"(,"method":"devices.list"})");
        }
        CHECK(send_all(ws, burst));
        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":164,"method":"devices.list"})")));
        const auto full_resp = read_server_ws_frame(ws, carry);
        CHECK(full_resp.ok && full_resp.payload.find("control request queue full") != std::string::npos);

        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":999,"method":"session.disconnect"})")));
        const auto disc_resp = read_server_ws_frame(ws, carry);
        CHECK(disc_resp.ok);
        CHECK(disc_resp.payload.find("\"id\":999") != std::string::npos);
        CHECK(disc_resp.payload.find("\"disconnected\":true") != std::string::npos);

        release_blocker.store(true, std::memory_order_release);
        close_sock(ws);
        blocker_thread.join();
        close_sock(blocker_listen);
    }

    // Half-closed / non-reading clients after queue_ws_close must be reaped within ~500ms.
    {
        std::vector<TestSocket> socks;
        socks.reserve(64);
        for (int i = 0; i < 64; ++i) {
            TestSocket s = kInvalidSock;
            std::string c;
            if (!open_authenticated_ws(port, token, s, c)) break;
            // Send unmasked frame to trigger queue_ws_close(conn, 1002); intentionally never read/close.
            (void)send_all(s, make_client_ws_frame(0x1u, R"({"v":1,"id":1,"method":"engine.status"})", false));
            socks.push_back(s);
        }
        CHECK(socks.size() == 64u);
        std::this_thread::sleep_for(std::chrono::milliseconds(750));

        TestSocket fresh = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, token, fresh, carry));
        if (fresh != kInvalidSock) {
            CHECK(send_all(fresh, make_client_ws_frame(0x1u, R"({"v":1,"id":5,"method":"engine.status"})")));
            const auto r = read_server_ws_frame(fresh, carry);
            CHECK(r.ok && r.payload.find("\"id\":5") != std::string::npos);
            close_sock(fresh);
        }
        for (TestSocket s : socks) close_sock(s);
    }

    CHECK(lh_ipc_stop(engine) == LH_OK);
    CHECK(lh_engine_destroy(engine) == LH_OK);
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

void test_control_and_stream_regressions() {
    using namespace lighthop;

    struct MockHttp final : net::IHttpClient {
        std::function<lh_error_t(std::string_view, std::string_view, net::HttpResponse&)> handler;
        lh_error_t request(
            std::string_view method,
            std::string_view url,
            const std::map<std::string, std::string>&,
            std::string_view,
            const net::TlsOptions&,
            net::HttpResponse& out
        ) override {
            return handler(method, url, out);
        }
    };

    struct MockWs final : net::IWsClient {
        std::mutex mu;
        std::atomic<bool> open{false};
        std::atomic<int> connect_calls{0};
        std::vector<std::string> pending_rx;
        std::function<lh_error_t(int)> on_connect;
        lh_error_t connect(std::string_view, const std::map<std::string, std::string>&, const net::TlsOptions&) override {
            const int n = ++connect_calls;
            const lh_error_t rc = on_connect ? on_connect(n) : LH_OK;
            open.store(rc == LH_OK, std::memory_order_release);
            return rc;
        }
        lh_error_t send_text(std::string_view text) override {
            if (!open.load(std::memory_order_acquire)) return LH_ERR_IO;
            if (text.find("ping") != std::string_view::npos) {
                std::lock_guard<std::mutex> lock(mu);
                pending_rx.push_back(R"({"type":"pong"})");
            }
            return LH_OK;
        }
        lh_error_t send_binary(std::span<const std::uint8_t>) override { return LH_OK; }
        lh_error_t recv(net::WsMessage& out, int timeout_ms) override {
            if (!open.load(std::memory_order_acquire)) return LH_ERR_IO;
            {
                std::lock_guard<std::mutex> lock(mu);
                if (!pending_rx.empty()) {
                    const std::string msg = std::move(pending_rx.front());
                    pending_rx.erase(pending_rx.begin());
                    out.opcode = net::WsOpcode::Text;
                    out.data.assign(msg.begin(), msg.end());
                    return LH_OK;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(timeout_ms > 0 ? std::min(timeout_ms, 20) : 1));
            return LH_ERR_TIMEOUT;
        }
        void close() noexcept override { open.store(false, std::memory_order_release); }
        bool is_open() const noexcept override { return open.load(std::memory_order_acquire); }
    };

    // P1-12: auth_epoch_ prevents in-flight refresh from resurrecting credentials after logout,
    // and empty refresh tokens must be rejected without committing.
    {
        auto http = std::make_unique<MockHttp>();
        auto* http_raw = http.get();
        auto ws = std::make_unique<MockWs>();
        crypto::InMemoryKeyStore ks;
        std::mutex sync_mu;
        std::condition_variable sync_cv;
        bool in_refresh = false;
        bool allow_refresh_finish = false;
        std::atomic<int> mode{0};

        http_raw->handler = [&](std::string_view, std::string_view url, net::HttpResponse& out) -> lh_error_t {
            if (url.find("/auth/login") != std::string_view::npos) {
                out.status = 200;
                out.body = R"({"user":{"id":"u1","username":"alice"},"access_token":"a1","refresh_token":"r1","access_expires_at_ms":100,"refresh_expires_at_ms":200})";
                return LH_OK;
            }
            if (url.find("/auth/refresh") != std::string_view::npos) {
                if (mode.load() == 1) {
                    out.status = 200;
                    out.body = R"({"user":{"id":"u1","username":"alice"},"access_token":"","refresh_token":"r2"})";
                    return LH_OK;
                }
                {
                    std::lock_guard<std::mutex> lock(sync_mu);
                    in_refresh = true;
                }
                sync_cv.notify_all();
                std::unique_lock<std::mutex> lock(sync_mu);
                sync_cv.wait(lock, [&]() { return allow_refresh_finish; });
                out.status = 200;
                out.body = R"({"user":{"id":"u1","username":"alice"},"access_token":"a2","refresh_token":"r2","access_expires_at_ms":300,"refresh_expires_at_ms":400})";
                return LH_OK;
            }
            out.status = 200;
            out.body = "{}";
            return LH_OK;
        };

        control::ControlClient client(ks, std::move(http), std::move(ws));
        net::TlsOptions tls{};
        tls.allow_insecure_http = true;
        CHECK(client.configure_server("http://127.0.0.1:9", tls) == LH_OK);
        CHECK(client.login("alice", "pw") == LH_OK);

        mode.store(1);
        CHECK(client.refresh_tokens() == LH_ERR_IO);
        CHECK(client.is_logged_in());

        mode.store(2);
        std::thread refresher([&]() { (void)client.refresh_tokens(); });
        {
            std::unique_lock<std::mutex> lock(sync_mu);
            sync_cv.wait(lock, [&]() { return in_refresh; });
        }
        CHECK(client.logout() == LH_OK);
        CHECK(!client.is_logged_in());
        {
            std::lock_guard<std::mutex> lock(sync_mu);
            allow_refresh_finish = true;
        }
        sync_cv.notify_all();
        refresher.join();
        CHECK(!client.is_logged_in());
    }

    // P1-12: ws_thread_ must retry with backoff on transient refresh I/O error.
    {
        auto http = std::make_unique<MockHttp>();
        auto* http_raw = http.get();
        auto ws = std::make_unique<MockWs>();
        auto* ws_raw = ws.get();
        crypto::InMemoryKeyStore ks;
        crypto::Ed25519KeyPair id;
        CHECK(ks.load_or_create_device_identity("d", id) == LH_OK);
        std::atomic<int> refresh_calls{0};
        http_raw->handler = [&](std::string_view, std::string_view url, net::HttpResponse& out) -> lh_error_t {
            if (url.find("/auth/login") != std::string_view::npos) {
                out.status = 200;
                out.body = R"({"user":{"id":"u1","username":"alice"},"access_token":"a1","refresh_token":"r1"})";
                return LH_OK;
            }
            if (url.find("/auth/refresh") != std::string_view::npos) {
                const int n = ++refresh_calls;
                if (n == 1) return LH_ERR_IO;
                out.status = 200;
                out.body = R"({"user":{"id":"u1","username":"alice"},"access_token":"a2","refresh_token":"r2"})";
                return LH_OK;
            }
            out.status = 200;
            out.body = "{}";
            return LH_OK;
        };
        ws_raw->on_connect = [&](int call) -> lh_error_t {
            if (call == 2 || call == 3) return LH_ERR_AUTH_FAILED;
            return LH_OK;
        };

        control::ControlClient client(ks, std::move(http), std::move(ws));
        net::TlsOptions tls{};
        tls.allow_insecure_http = true;
        CHECK(client.configure_server("http://127.0.0.1:9", tls) == LH_OK);
        CHECK(client.login("alice", "pw") == LH_OK);
        CHECK(client.start_presence_ws("dev-1", id) == LH_OK);
        CHECK(client.ws_connected());

        // Force disconnect to trigger reconnect #2 (auth fail -> transient refresh IO -> retry #3 -> refresh OK -> #4 OK).
        ws_raw->close();
        for (int i = 0; i < 80 && refresh_calls.load() < 2; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        CHECK(refresh_calls.load() >= 2);
        for (int i = 0; i < 30 && !client.ws_connected(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        CHECK(client.ws_connected());
        client.stop_presence_ws();
    }

    // P1-14 & P2-08: resolve_tofu checks pending_tofu_device_id_, and default can_host follows cfg.desktop.
    {
        const auto rt_dir = std::filesystem::temp_directory_path()
            / ("lighthop-rt-reg-" + crypto::random_hex(8));
        ControlRuntime rt({});
        ControlRuntimeConfig cfg{};
        cfg.server_url = "https://example.invalid";
        cfg.state_dir = path_to_utf8(rt_dir);
        cfg.desktop = false;
        RuntimeStatus st{};
        CHECK(rt.configure_server(cfg, st) == LH_OK);
        CHECK(!st.can_host);
        const std::string valid_pk(64u, 'a');
        CHECK(rt.resolve_tofu("other-device", true, valid_pk) == LH_ERR_INVALID_STATE);
        std::error_code ec;
        std::filesystem::remove_all(rt_dir, ec);
    }

    // P1-13: DesktopStream decouples pli_requested_ from decoder_needs_keyframe_.
    {
        crypto::Ed25519KeyPair id;
        CHECK(crypto::Ed25519KeyPair::generate(id) == LH_OK);
        std::array<std::uint8_t, 16> sid{};
        sid[0] = 1;
        e2ee::SessionContext ctx{sid, "u1", "c1", "h1", "https://example.invalid"};
        transport::TransportConfig tcfg{};
        tcfg.role = e2ee::Role::Controller;
        transport::TransportSession ts(tcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, ctx, id));
        VideoSink sink;
        int delivered = 0;
        sink.set([&](const av::VideoFrame&, std::uint32_t, std::uint32_t) { ++delivered; });

        DesktopStream stream(ts, sink, false, false);
        CHECK(stream.tick(100000u, false, false));

        auto wrap_frag = [](const std::vector<std::uint8_t>& frag) {
            e2ee::DecryptedFrame df{};
            df.inner_type = e2ee::kInnerVideoFragment;
            df.payload.resize(4u + frag.size());
            df.payload[0] = 0;
            df.payload[1] = 64;
            df.payload[2] = 0;
            df.payload[3] = 64;
            std::copy(frag.begin(), frag.end(), df.payload.begin() + 4);
            return df;
        };

        av::VideoFragmenter frag{64};
        av::VideoFrame kf{};
        kf.frame_id = 1;
        kf.pts_us = 100000u;
        kf.codec = av::VideoCodec::H264_420;
        kf.keyframe = true;
        kf.bitstream = {0, 0, 0, 1, 0x67, 0x42};
        for (const auto& p : frag.fragment(kf)) CHECK(stream.receive(wrap_frag(p), 100000u));
        CHECK(delivered == 1);

        // Requesting a PLI must NOT cause healthy P-frames to be dropped.
        stream.request_keyframe();
        av::VideoFrame pf{};
        pf.frame_id = 2;
        pf.pts_us = 150000u;
        pf.codec = av::VideoCodec::H264_420;
        pf.keyframe = false;
        pf.bitstream = {0, 0, 0, 1, 0x41, 0x9A};
        for (const auto& p : frag.fragment(pf)) CHECK(stream.receive(wrap_frag(p), 150000u));
        CHECK(delivered == 2);
    }

    // P0-09: ControlClient retains shared_ptr<IKeyStore> after caller drops its reference.
    {
        auto http = std::make_unique<MockHttp>();
        http->handler = [](std::string_view, std::string_view, net::HttpResponse& out) -> lh_error_t {
            out.status = 200;
            out.body = R"({"user":{"id":"u1","username":"alice"},"access_token":"a1","refresh_token":"r1"})";
            return LH_OK;
        };
        auto ws = std::make_unique<MockWs>();
        auto ks = std::make_shared<crypto::InMemoryKeyStore>();
        control::ControlClient client(ks, std::move(http), std::move(ws));
        ks.reset();
        net::TlsOptions tls{};
        tls.allow_insecure_http = true;
        CHECK(client.configure_server("http://127.0.0.1:9", tls) == LH_OK);
        CHECK(client.login("alice", "pw") == LH_OK);
        CHECK(client.logout() == LH_OK);
    }

    // Regression: signal.bye during handshake maps handshake_timeout -> LH_ERR_TIMEOUT,
    // and peer_disconnected -> LH_ERR_HANDSHAKE_FAILED + ERR_PEER_DISCONNECTED.
    {
        auto sha1_accept = [](const std::string& client_key) -> std::string {
            const std::string msg = client_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
            std::vector<std::uint8_t> data(msg.begin(), msg.end());
            const std::uint64_t bit_len = static_cast<std::uint64_t>(data.size()) * 8u;
            data.push_back(0x80u);
            while ((data.size() % 64u) != 56u) data.push_back(0u);
            for (int i = 7; i >= 0; --i) {
                data.push_back(static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xFFu));
            }
            std::uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu, h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
            auto rotl = [](std::uint32_t v, unsigned s) noexcept { return (v << s) | (v >> (32u - s)); };
            for (std::size_t off = 0; off < data.size(); off += 64u) {
                std::uint32_t w[80]{};
                for (std::size_t i = 0; i < 16u; ++i) {
                    w[i] = (static_cast<std::uint32_t>(data[off + i * 4u]) << 24)
                        | (static_cast<std::uint32_t>(data[off + i * 4u + 1u]) << 16)
                        | (static_cast<std::uint32_t>(data[off + i * 4u + 2u]) << 8)
                        | static_cast<std::uint32_t>(data[off + i * 4u + 3u]);
                }
                for (int i = 16; i < 80; ++i) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
                std::uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
                for (int i = 0; i < 80; ++i) {
                    std::uint32_t f = 0, k = 0;
                    if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
                    else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
                    else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
                    else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
                    const std::uint32_t tmp = rotl(a, 5) + f + e + k + w[i];
                    e = d; d = c; c = rotl(b, 30); b = a; a = tmp;
                }
                h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
            }
            std::uint8_t digest[20]{};
            const std::uint32_t hs[5] = {h0, h1, h2, h3, h4};
            for (int i = 0; i < 5; ++i) {
                digest[i * 4] = static_cast<std::uint8_t>((hs[i] >> 24) & 0xFFu);
                digest[i * 4 + 1] = static_cast<std::uint8_t>((hs[i] >> 16) & 0xFFu);
                digest[i * 4 + 2] = static_cast<std::uint8_t>((hs[i] >> 8) & 0xFFu);
                digest[i * 4 + 3] = static_cast<std::uint8_t>(hs[i] & 0xFFu);
            }
            static constexpr char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            std::string b64;
            for (std::size_t i = 0; i < 20u; i += 3u) {
                const std::uint32_t v = (static_cast<std::uint32_t>(digest[i]) << 16)
                    | ((i + 1u < 20u) ? (static_cast<std::uint32_t>(digest[i + 1u]) << 8) : 0u)
                    | ((i + 2u < 20u) ? static_cast<std::uint32_t>(digest[i + 2u]) : 0u);
                b64.push_back(kB64[(v >> 18) & 0x3Fu]);
                b64.push_back(kB64[(v >> 12) & 0x3Fu]);
                b64.push_back((i + 1u < 20u) ? kB64[(v >> 6) & 0x3Fu] : '=');
                b64.push_back((i + 2u < 20u) ? kB64[v & 0x3Fu] : '=');
            }
            return b64;
        };

        auto make_server_ws_text = [](std::string_view text) -> std::string {
            std::string out;
            out.push_back(static_cast<char>(0x81u));
            if (text.size() < 126u) {
                out.push_back(static_cast<char>(text.size()));
            } else {
                out.push_back(static_cast<char>(126u));
                out.push_back(static_cast<char>((text.size() >> 8) & 0xFFu));
                out.push_back(static_cast<char>(text.size() & 0xFFu));
            }
            out.append(text.data(), text.size());
            return out;
        };

        auto run_bye_case = [&](const std::string& bye_reason, lh_error_t want_rc, const std::string& want_code) {
            TestSocket srv = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            CHECK(srv != kInvalidSock);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            CHECK(::bind(srv, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
            CHECK(::listen(srv, 8) == 0);
#ifdef _WIN32
            int alen = sizeof(addr);
#else
            socklen_t alen = sizeof(addr);
#endif
            CHECK(::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
            const std::uint16_t srv_port = ntohs(addr.sin_port);

            std::atomic<bool> stop_srv{false};
            std::string registered_dev_id;
            std::mutex srv_mu;
            std::vector<std::thread> handlers;

            std::thread accept_th([&]() {
                while (!stop_srv.load(std::memory_order_acquire)) {
#ifdef _WIN32
                    WSAPOLLFD pfd{srv, POLLRDNORM, 0};
                    const int pr = ::WSAPoll(&pfd, 1, 50);
#else
                    struct pollfd pfd{srv, POLLIN, 0};
                    const int pr = ::poll(&pfd, 1, 50);
#endif
                    if (pr <= 0) continue;
                    TestSocket conn = ::accept(srv, nullptr, nullptr);
                    if (conn == kInvalidSock) continue;
                    handlers.emplace_back([&, conn]() {
                        set_recv_timeout_ms(conn, 200);
                        std::string req;
                        char buf[2048];
                        while (req.find("\r\n\r\n") == std::string::npos && !stop_srv.load(std::memory_order_acquire)) {
                            const auto n = ::recv(conn, buf, sizeof(buf), 0);
                            if (n <= 0) break;
                            req.append(buf, static_cast<std::size_t>(n));
                        }
                        const auto line_end = req.find("\r\n");
                        if (line_end == std::string::npos) { close_sock(conn); return; }
                        const std::string req_line = req.substr(0, line_end);
                        std::size_t content_len = 0;
                        const auto cl_pos = req.find("Content-Length:");
                        const auto cl_pos_l = req.find("content-length:");
                        const auto clp = (cl_pos != std::string::npos) ? cl_pos : cl_pos_l;
                        if (clp != std::string::npos) {
                            content_len = static_cast<std::size_t>(std::strtoull(req.c_str() + clp + 15, nullptr, 10));
                        }
                        const auto hdr_end = req.find("\r\n\r\n");
                        while (hdr_end != std::string::npos && req.size() < hdr_end + 4u + content_len
                            && !stop_srv.load(std::memory_order_acquire)) {
                            const auto n = ::recv(conn, buf, sizeof(buf), 0);
                            if (n <= 0) break;
                            req.append(buf, static_cast<std::size_t>(n));
                        }
                        const std::string body = (hdr_end != std::string::npos) ? req.substr(hdr_end + 4u) : std::string{};
                        auto send_http = [&](const std::string& json_body) {
                            const std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
                                + std::to_string(json_body.size()) + "\r\n\r\n" + json_body;
                            (void)send_all(conn, resp);
                        };

                        if (req_line.find("POST /api/v1/auth/login ") == 0u) {
                            send_http(R"({"user":{"id":"u1","username":"alice"},"access_token":"a1","refresh_token":"r1","access_expires_at_ms":9999999999999,"refresh_expires_at_ms":9999999999999})");
                            close_sock(conn);
                            return;
                        }
                        if (req_line.find("POST /api/v1/devices/register ") == 0u) {
                            if (const auto doc = ipc_json::parse(body); doc && doc->is_object()) {
                                if (const auto* id = doc->find("device_id"); id && id->is_string()) {
                                    std::lock_guard<std::mutex> lock(srv_mu);
                                    registered_dev_id = id->as_string();
                                }
                            }
                            send_http(R"({"device":{"id":"ok"}})");
                            close_sock(conn);
                            return;
                        }
                        if (req_line.find("GET /api/v1/devices ") == 0u) {
                            std::string self_id;
                            {
                                std::lock_guard<std::mutex> lock(srv_mu);
                                self_id = registered_dev_id;
                            }
                            const std::string host_pk(64u, '1');
                            send_http(std::string(R"({"devices":[{"id":)") + ipc_json::escape_string(self_id)
                                + R"(,"name":"Ctrl","platform":"linux","can_host":false,"online":true,"busy":false},{"id":"host-1","name":"Host","platform":"linux","can_host":true,"online":true,"busy":false,"identity_pubkey_hex":")"
                                + host_pk + R"("}]})");
                            close_sock(conn);
                            return;
                        }
                        if (req_line.find("GET /api/v1/ws") == 0u) {
                            std::string ws_key;
                            std::istringstream iss(req.substr(line_end + 2u, hdr_end - line_end - 2u));
                            std::string hline;
                            while (std::getline(iss, hline)) {
                                if (!hline.empty() && hline.back() == '\r') hline.pop_back();
                                if (hline.size() > 18u && (hline.rfind("Sec-WebSocket-Key:", 0) == 0 || hline.rfind("sec-websocket-key:", 0) == 0)) {
                                    ws_key = hline.substr(18u);
                                    while (!ws_key.empty() && ws_key.front() == ' ') ws_key.erase(ws_key.begin());
                                }
                            }
                            const std::string hs = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                                + sha1_accept(ws_key) + "\r\n\r\n";
                            if (!send_all(conn, hs)) { close_sock(conn); return; }
                            std::string ws_buf = body;
                            while (!stop_srv.load(std::memory_order_acquire)) {
                                while (ws_buf.size() < 2u && !stop_srv.load(std::memory_order_acquire)) {
                                    const auto n = ::recv(conn, buf, sizeof(buf), 0);
                                    if (n > 0) ws_buf.append(buf, static_cast<std::size_t>(n));
                                    else if (n == 0) { close_sock(conn); return; }
                                }
                                if (stop_srv.load(std::memory_order_acquire) || ws_buf.size() < 2u) break;
                                const auto op = static_cast<std::uint8_t>(ws_buf[0]) & 0x0Fu;
                                const bool masked = (static_cast<std::uint8_t>(ws_buf[1]) & 0x80u) != 0u;
                                std::size_t plen = static_cast<std::uint8_t>(ws_buf[1]) & 0x7Fu;
                                std::size_t hdr_len = 2u;
                                if (plen == 126u) {
                                    while (ws_buf.size() < 4u && !stop_srv.load(std::memory_order_acquire)) {
                                        const auto n = ::recv(conn, buf, sizeof(buf), 0);
                                        if (n > 0) ws_buf.append(buf, static_cast<std::size_t>(n));
                                        else if (n == 0) { close_sock(conn); return; }
                                    }
                                    if (ws_buf.size() < 4u) break;
                                    plen = (static_cast<std::size_t>(static_cast<std::uint8_t>(ws_buf[2])) << 8)
                                        | static_cast<std::size_t>(static_cast<std::uint8_t>(ws_buf[3]));
                                    hdr_len = 4u;
                                }
                                const std::size_t total = hdr_len + (masked ? 4u : 0u) + plen;
                                while (ws_buf.size() < total && !stop_srv.load(std::memory_order_acquire)) {
                                    const auto n = ::recv(conn, buf, sizeof(buf), 0);
                                    if (n > 0) ws_buf.append(buf, static_cast<std::size_t>(n));
                                    else if (n == 0) { close_sock(conn); return; }
                                }
                                if (ws_buf.size() < total) break;
                                std::string payload(plen, '\0');
                                const std::size_t data_off = hdr_len + (masked ? 4u : 0u);
                                for (std::size_t i = 0; i < plen; ++i) {
                                    const auto b = static_cast<std::uint8_t>(ws_buf[data_off + i]);
                                    const auto m = masked ? static_cast<std::uint8_t>(ws_buf[hdr_len + (i & 3u)]) : 0u;
                                    payload[i] = static_cast<char>(b ^ m);
                                }
                                ws_buf.erase(0, total);
                                if (op == 0x8u) break;
                                if (op != 0x1u) continue;
                                const auto doc = ipc_json::parse(payload);
                                if (!doc || !doc->is_object()) continue;
                                const auto* type_v = doc->find("type");
                                if (!type_v || !type_v->is_string()) continue;
                                if (type_v->as_string() == "ping") {
                                    (void)send_all(conn, make_server_ws_text(R"({"type":"pong"})"));
                                } else if (type_v->as_string() == "signal.connect") {
                                    const auto* sid_v = doc->find("session_id");
                                    if (!sid_v || !sid_v->is_string()) continue;
                                    const std::string sid = sid_v->as_string();
                                    const std::string acc = std::string(R"({"type":"signal.accept","session_id":)")
                                        + ipc_json::escape_string(sid)
                                        + R"(,"from_device_id":"host-1","payload":"{\"udp_ip\":\"\",\"udp_port\":0,\"candidates\":[]}"})";
                                    (void)send_all(conn, make_server_ws_text(acc));
                                    std::this_thread::sleep_for(std::chrono::milliseconds(80));
                                    const std::string bye = std::string(R"({"type":"signal.bye","session_id":)")
                                        + ipc_json::escape_string(sid)
                                        + R"(,"from_device_id":"host-1","reason":)" + ipc_json::escape_string(bye_reason) + "}";
                                    (void)send_all(conn, make_server_ws_text(bye));
                                }
                            }
                            close_sock(conn);
                            return;
                        }
                        send_http("{}");
                        close_sock(conn);
                    });
                }
            });

            const auto rt_dir = std::filesystem::temp_directory_path()
                / ("lighthop-bye-reg-" + crypto::random_hex(8));
            {
                ControlRuntime rt({});
                ControlRuntimeConfig cfg{};
                cfg.server_url = "http://127.0.0.1:" + std::to_string(srv_port);
                cfg.allow_insecure_http = true;
                cfg.state_dir = path_to_utf8(rt_dir);
                cfg.desktop = false;
                RuntimeStatus st{};
                CHECK(rt.configure_server(cfg, st) == LH_OK);
                CHECK(rt.auth_login("alice", "pw", st) == LH_OK);
                CHECK(rt.set_relay_policy("p2p_only") == LH_OK);
                SessionMetrics m{};
                std::string err_code;
                const lh_error_t rc = rt.connect_device("host-1", "office", m, err_code, 0u, true);
                CHECK(rc == want_rc);
                CHECK(err_code == want_code);
            }

            stop_srv.store(true, std::memory_order_release);
            accept_th.join();
            for (auto& th : handlers) {
                if (th.joinable()) th.join();
            }
            close_sock(srv);
            std::error_code ec;
            std::filesystem::remove_all(rt_dir, ec);
        };

        run_bye_case("handshake_timeout", LH_ERR_TIMEOUT, "ERR_TIMEOUT");
        run_bye_case("peer_disconnected", LH_ERR_HANDSHAKE_FAILED, "ERR_PEER_DISCONNECTED");

#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
        // Regression: back-to-back signal.bye(sid1) + signal.connect(sid2) with 0ms gap must wait
        // for the cancelled host offer thread to unwind instead of rejecting sid2 with ERR_HOST_BUSY.
        {
            TestSocket srv = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            CHECK(srv != kInvalidSock);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            CHECK(::bind(srv, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
            CHECK(::listen(srv, 8) == 0);
#ifdef _WIN32
            int alen = sizeof(addr);
#else
            socklen_t alen = sizeof(addr);
#endif
            CHECK(::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) == 0);
            const std::uint16_t srv_port = ntohs(addr.sin_port);

            const std::string ctrl_pk_hex(64u, '2');
            const std::string sid1 = "01010101010101010101010101010101";
            const std::string sid2 = "02020202020202020202020202020202";

            std::atomic<bool> stop_srv{false};
            std::mutex res_mu;
            std::condition_variable res_cv;
            bool done = false;
            std::string sid2_reply_type;
            std::string sid2_reply_code;
            std::vector<std::thread> handlers;

            std::thread accept_th([&]() {
                while (!stop_srv.load(std::memory_order_acquire)) {
#ifdef _WIN32
                    WSAPOLLFD pfd{srv, POLLRDNORM, 0};
                    const int pr = ::WSAPoll(&pfd, 1, 50);
#else
                    struct pollfd pfd{srv, POLLIN, 0};
                    const int pr = ::poll(&pfd, 1, 50);
#endif
                    if (pr <= 0) continue;
                    TestSocket conn = ::accept(srv, nullptr, nullptr);
                    if (conn == kInvalidSock) continue;
                    handlers.emplace_back([&, conn]() {
                        set_recv_timeout_ms(conn, 200);
                        std::string req;
                        char buf[2048];
                        while (req.find("\r\n\r\n") == std::string::npos && !stop_srv.load(std::memory_order_acquire)) {
                            const auto n = ::recv(conn, buf, sizeof(buf), 0);
                            if (n <= 0) break;
                            req.append(buf, static_cast<std::size_t>(n));
                        }
                        const auto line_end = req.find("\r\n");
                        if (line_end == std::string::npos) { close_sock(conn); return; }
                        const std::string req_line = req.substr(0, line_end);
                        std::size_t content_len = 0;
                        const auto cl_pos = req.find("Content-Length:");
                        const auto cl_pos_l = req.find("content-length:");
                        const auto clp = (cl_pos != std::string::npos) ? cl_pos : cl_pos_l;
                        if (clp != std::string::npos) {
                            content_len = static_cast<std::size_t>(std::strtoull(req.c_str() + clp + 15, nullptr, 10));
                        }
                        const auto hdr_end = req.find("\r\n\r\n");
                        while (hdr_end != std::string::npos && req.size() < hdr_end + 4u + content_len
                            && !stop_srv.load(std::memory_order_acquire)) {
                            const auto n = ::recv(conn, buf, sizeof(buf), 0);
                            if (n <= 0) break;
                            req.append(buf, static_cast<std::size_t>(n));
                        }
                        const std::string body = (hdr_end != std::string::npos) ? req.substr(hdr_end + 4u) : std::string{};
                        auto send_http = [&](const std::string& json_body) {
                            const std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
                                + std::to_string(json_body.size()) + "\r\n\r\n" + json_body;
                            (void)send_all(conn, resp);
                        };

                        if (req_line.find("POST /api/v1/auth/login ") == 0u) {
                            send_http(R"({"user":{"id":"u1","username":"alice"},"access_token":"a1","refresh_token":"r1","access_expires_at_ms":9999999999999,"refresh_expires_at_ms":9999999999999})");
                            close_sock(conn);
                            return;
                        }
                        if (req_line.find("POST /api/v1/devices/register ") == 0u) {
                            send_http(R"({"device":{"id":"ok"}})");
                            close_sock(conn);
                            return;
                        }
                        if (req_line.find("GET /api/v1/ws") == 0u) {
                            std::string ws_key;
                            std::istringstream iss(req.substr(line_end + 2u, hdr_end - line_end - 2u));
                            std::string hline;
                            while (std::getline(iss, hline)) {
                                if (!hline.empty() && hline.back() == '\r') hline.pop_back();
                                if (hline.size() > 18u && (hline.rfind("Sec-WebSocket-Key:", 0) == 0 || hline.rfind("sec-websocket-key:", 0) == 0)) {
                                    ws_key = hline.substr(18u);
                                    while (!ws_key.empty() && ws_key.front() == ' ') ws_key.erase(ws_key.begin());
                                }
                            }
                            const std::string hs = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                                + sha1_accept(ws_key) + "\r\n\r\n";
                            if (!send_all(conn, hs)) { close_sock(conn); return; }

                            const std::string conn1 = std::string(R"({"type":"signal.connect","session_id":)")
                                + ipc_json::escape_string(sid1)
                                + R"(,"from_device_id":"ctrl-1","from_pubkey_hex":)" + ipc_json::escape_string(ctrl_pk_hex)
                                + R"(,"payload":"{\"profile\":\"office\",\"candidates\":[]}"})";
                            (void)send_all(conn, make_server_ws_text(conn1));

                            std::string ws_buf = body;
                            bool sent_burst = false;
                            while (!stop_srv.load(std::memory_order_acquire)) {
                                while (ws_buf.size() < 2u && !stop_srv.load(std::memory_order_acquire)) {
                                    const auto n = ::recv(conn, buf, sizeof(buf), 0);
                                    if (n > 0) ws_buf.append(buf, static_cast<std::size_t>(n));
                                    else if (n == 0) { close_sock(conn); return; }
                                }
                                if (stop_srv.load(std::memory_order_acquire) || ws_buf.size() < 2u) break;
                                const auto op = static_cast<std::uint8_t>(ws_buf[0]) & 0x0Fu;
                                const bool masked = (static_cast<std::uint8_t>(ws_buf[1]) & 0x80u) != 0u;
                                std::size_t plen = static_cast<std::uint8_t>(ws_buf[1]) & 0x7Fu;
                                std::size_t hdr_len = 2u;
                                if (plen == 126u) {
                                    while (ws_buf.size() < 4u && !stop_srv.load(std::memory_order_acquire)) {
                                        const auto n = ::recv(conn, buf, sizeof(buf), 0);
                                        if (n > 0) ws_buf.append(buf, static_cast<std::size_t>(n));
                                        else if (n == 0) { close_sock(conn); return; }
                                    }
                                    if (ws_buf.size() < 4u) break;
                                    plen = (static_cast<std::size_t>(static_cast<std::uint8_t>(ws_buf[2])) << 8)
                                        | static_cast<std::size_t>(static_cast<std::uint8_t>(ws_buf[3]));
                                    hdr_len = 4u;
                                }
                                const std::size_t total = hdr_len + (masked ? 4u : 0u) + plen;
                                while (ws_buf.size() < total && !stop_srv.load(std::memory_order_acquire)) {
                                    const auto n = ::recv(conn, buf, sizeof(buf), 0);
                                    if (n > 0) ws_buf.append(buf, static_cast<std::size_t>(n));
                                    else if (n == 0) { close_sock(conn); return; }
                                }
                                if (ws_buf.size() < total) break;
                                std::string payload(plen, '\0');
                                const std::size_t data_off = hdr_len + (masked ? 4u : 0u);
                                for (std::size_t i = 0; i < plen; ++i) {
                                    const auto b = static_cast<std::uint8_t>(ws_buf[data_off + i]);
                                    const auto m = masked ? static_cast<std::uint8_t>(ws_buf[hdr_len + (i & 3u)]) : 0u;
                                    payload[i] = static_cast<char>(b ^ m);
                                }
                                ws_buf.erase(0, total);
                                if (op == 0x8u) break;
                                if (op != 0x1u) continue;
                                const auto doc = ipc_json::parse(payload);
                                if (!doc || !doc->is_object()) continue;
                                const auto* type_v = doc->find("type");
                                if (!type_v || !type_v->is_string()) continue;
                                const auto* sid_v = doc->find("session_id");
                                const std::string rsid = (sid_v && sid_v->is_string()) ? sid_v->as_string() : std::string{};
                                if (type_v->as_string() == "ping") {
                                    (void)send_all(conn, make_server_ws_text(R"({"type":"pong"})"));
                                } else if (!sent_burst && type_v->as_string() == "signal.accept" && rsid == sid1) {
                                    sent_burst = true;
                                    const std::string bye1 = std::string(R"({"type":"signal.bye","session_id":)")
                                        + ipc_json::escape_string(sid1) + R"(,"from_device_id":"ctrl-1"})";
                                    const std::string conn2 = std::string(R"({"type":"signal.connect","session_id":)")
                                        + ipc_json::escape_string(sid2)
                                        + R"(,"from_device_id":"ctrl-1","from_pubkey_hex":)" + ipc_json::escape_string(ctrl_pk_hex)
                                        + R"(,"payload":"{\"profile\":\"office\",\"candidates\":[]}"})";
                                    (void)send_all(conn, make_server_ws_text(bye1) + make_server_ws_text(conn2));
                                } else if (sent_burst && rsid == sid2
                                    && (type_v->as_string() == "signal.accept" || type_v->as_string() == "signal.reject")) {
                                    const auto* code_v = doc->find("code");
                                    {
                                        std::lock_guard<std::mutex> lock(res_mu);
                                        sid2_reply_type = type_v->as_string();
                                        sid2_reply_code = (code_v && code_v->is_string()) ? code_v->as_string() : std::string{};
                                        done = true;
                                    }
                                    res_cv.notify_all();
                                    const std::string bye2 = std::string(R"({"type":"signal.bye","session_id":)")
                                        + ipc_json::escape_string(sid2) + R"(,"from_device_id":"ctrl-1"})";
                                    (void)send_all(conn, make_server_ws_text(bye2));
                                    break;
                                }
                            }
                            close_sock(conn);
                            return;
                        }
                        send_http("{}");
                        close_sock(conn);
                    });
                }
            });

            const auto rt_dir = std::filesystem::temp_directory_path()
                / ("lighthop-offer-race-" + crypto::random_hex(8));
            {
                ControlRuntime rt({});
                ControlRuntimeConfig cfg{};
                cfg.server_url = "http://127.0.0.1:" + std::to_string(srv_port);
                cfg.allow_insecure_http = true;
                cfg.state_dir = path_to_utf8(rt_dir);
                cfg.desktop = false;
                cfg.can_host = true;
                RuntimeStatus st{};
                CHECK(rt.configure_server(cfg, st) == LH_OK);
                CHECK(rt.auth_login("alice", "pw", st) == LH_OK);
                std::unique_lock<std::mutex> lock(res_mu);
                const bool ok = res_cv.wait_for(lock, std::chrono::seconds(4), [&]() { return done; });
                CHECK(ok);
                CHECK(sid2_reply_type == "signal.accept");
                CHECK(sid2_reply_code.empty());
            }

            stop_srv.store(true, std::memory_order_release);
            accept_th.join();
            for (auto& th : handlers) {
                if (th.joinable()) th.join();
            }
            close_sock(srv);
            std::error_code ec;
            std::filesystem::remove_all(rt_dir, ec);
        }
#endif
    }

    // P2-06: state_dir_utf8 passed in lh_engine_config_t is honored by ControlRuntime without setenv.
    {
        const auto tmp = std::filesystem::temp_directory_path()
            / ("lighthop-statedir-test-" + crypto::random_hex(8));
        const auto state_dir = tmp / "custom-state";
        const auto ep_file = tmp / "ep.json";
        std::filesystem::create_directories(tmp);
        const std::string state_utf8 = path_to_utf8(state_dir);

        lh_engine_config_t cfg{};
        cfg.struct_size = static_cast<std::uint32_t>(sizeof(cfg));
        cfg.abi_version = LH_ABI_VERSION;
        cfg.state_dir_utf8 = state_utf8.c_str();
        lh_engine_t* engine = nullptr;
        CHECK(lh_engine_create(&cfg, &engine) == LH_OK);
        std::uint16_t port = 0;
        CHECK(lh_ipc_start(engine, path_to_utf8(ep_file).c_str(), &port) == LH_OK);
        const auto ep_doc = json_lite::parse(read_file_text(ep_file));
        TestSocket ws = kInvalidSock;
        std::string carry;
        CHECK(open_authenticated_ws(port, ep_doc.at("token").as_string(), ws, carry));
        CHECK(send_all(ws, make_client_ws_frame(0x1u, R"({"v":1,"id":1,"method":"auth.status"})")));
        const auto resp = read_server_ws_frame(ws, carry);
        CHECK(resp.ok && resp.payload.find("\"result\"") != std::string::npos);
        close_sock(ws);
        CHECK(lh_ipc_stop(engine) == LH_OK);
        CHECK(lh_engine_destroy(engine) == LH_OK);
        CHECK(std::filesystem::exists(state_dir));
        CHECK(!std::filesystem::is_empty(state_dir));
        std::error_code ec;
        std::filesystem::remove_all(tmp, ec);
    }
}

}

int main() {
#ifdef _WIN32
    (void)_putenv_s("LIGHTHOP_DISABLE_OS_KEYCHAIN", "1");
    WSADATA wsa{};
    if (::WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
#else
    (void)::setenv("LIGHTHOP_DISABLE_OS_KEYCHAIN", "1", 1);
#endif

    test_ipc_positive_and_security_matrix();
    test_ipc_json_and_rpc_regressions();
    test_ipc_disconnect_fastlane_and_close_deadline();
    test_control_and_stream_regressions();

#ifdef _WIN32
    ::WSACleanup();
#endif

    if (failures != 0) {
        std::fprintf(stderr, "ipc_server_test: %d failure(s) across %d checks\n", failures, checks);
        return 1;
    }
    std::printf("ipc_server_test: %d checks passed\n", checks);
    return 0;
}
