#include "lighthop/platform.hpp"
#include "lighthop_core.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using Sock = SOCKET;
static constexpr Sock kBadSock = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
using Sock = int;
static constexpr Sock kBadSock = -1;
#endif

#define CHECK(expr)                                                                             \
    do {                                                                                        \
        if (!(expr)) {                                                                          \
            std::fprintf(stderr, "controller_only_role_test: CHECK failed at %s:%d: %s\n",      \
                __FILE__, __LINE__, #expr);                                                     \
            std::exit(1);                                                                       \
        }                                                                                       \
    } while (0)

namespace {

std::string extract_json_string(const std::string& json, const std::string& key) {
    const std::string pat = "\"" + key + "\":\"";
    const auto pos = json.find(pat);
    if (pos == std::string::npos) return {};
    const auto start = pos + pat.size();
    const auto end = json.find('"', start);
    if (end == std::string::npos) return {};
    return json.substr(start, end - start);
}

std::uint16_t extract_json_port(const std::string& json) {
    const std::string pat = "\"port\":";
    const auto pos = json.find(pat);
    if (pos == std::string::npos) return 0u;
    return static_cast<std::uint16_t>(std::atoi(json.c_str() + pos + pat.size()));
}

void send_all(Sock s, const std::string& data) {
#ifdef _WIN32
    const int sent = ::send(s, data.data(), static_cast<int>(data.size()), 0);
    CHECK(sent == static_cast<int>(data.size()));
#else
    const ssize_t sent = ::send(s, data.data(), data.size(), 0);
    CHECK(sent == static_cast<ssize_t>(data.size()));
#endif
}

void send_masked_text_frame(Sock s, const std::string& msg) {
    std::string frame;
    frame.push_back(static_cast<char>(0x81));
    const std::size_t n = msg.size();
    CHECK(n < 126u);
    frame.push_back(static_cast<char>(0x80u | n));
    const char mask[4] = {0x12, 0x34, 0x56, 0x78};
    frame.append(mask, 4);
    for (std::size_t i = 0; i < n; ++i) {
        frame.push_back(static_cast<char>(msg[i] ^ mask[i & 3u]));
    }
    send_all(s, frame);
}

std::string recv_rpc_reply(Sock s, int expected_id) {
    std::string rx;
    const std::string id_pat = "\"id\":" + std::to_string(expected_id);
    while (true) {
        char buf[4096];
        const auto n = ::recv(s, buf, sizeof(buf), 0);
        CHECK(n > 0);
        rx.append(buf, static_cast<std::size_t>(n));
        while (rx.size() >= 2u) {
            const std::size_t len = static_cast<std::size_t>(static_cast<unsigned char>(rx[1]) & 0x7Fu);
            std::size_t off = 2u;
            std::size_t actual_len = len;
            if (len == 126u) {
                if (rx.size() < 4u) break;
                actual_len = (static_cast<std::size_t>(static_cast<unsigned char>(rx[2])) << 8)
                    | static_cast<std::size_t>(static_cast<unsigned char>(rx[3]));
                off = 4u;
            }
            if (rx.size() < off + actual_len) break;
            std::string payload = rx.substr(off, actual_len);
            rx.erase(0, off + actual_len);
            if (payload.find(id_pat) != std::string::npos) {
                return payload;
            }
        }
    }
}

void close_sock(Sock s) {
#ifdef _WIN32
    ::closesocket(s);
#else
    ::close(s);
#endif
}

}

int main() {
    using namespace lighthop;
    CHECK(platform::check_role_supported(LH_ROLE_CONTROLLER) == LH_OK);
#if defined(LH_CONTROLLER_ONLY) && LH_CONTROLLER_ONLY
    CHECK(platform::kControllerOnlyBuild);
    CHECK(platform::check_role_supported(LH_ROLE_HOST) == LH_ERR_UNSUPPORTED_ROLE);
#else
    CHECK(!platform::kControllerOnlyBuild);
    CHECK(platform::check_role_supported(LH_ROLE_HOST) == LH_OK);
#endif

#ifdef _WIN32
    WSADATA wsa{};
    CHECK(::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif

    const auto tmp_dir = std::filesystem::temp_directory_path() / "lighthop-role-ipc-test";
    std::filesystem::create_directories(tmp_dir);
    const auto ep_path = (tmp_dir / "ep.json").string();

    lh_engine_config_t cfg{};
    cfg.struct_size = static_cast<std::uint32_t>(sizeof(cfg));
    cfg.abi_version = LH_ABI_VERSION;
    lh_engine_t* engine = nullptr;
    CHECK(lh_engine_create(&cfg, &engine) == LH_OK && engine != nullptr);

    std::uint16_t bound_port = 0;
    CHECK(lh_ipc_start(engine, ep_path.c_str(), &bound_port) == LH_OK && bound_port > 0u);

    std::ifstream ifs(ep_path);
    std::stringstream ss;
    ss << ifs.rdbuf();
    const std::string ep_json = ss.str();
    const std::string token = extract_json_string(ep_json, "token");
    const std::uint16_t port = extract_json_port(ep_json);
    CHECK(!token.empty() && port == bound_port);

    Sock s = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s != kBadSock);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::connect(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);

    const std::string req = "GET /ipc HTTP/1.1\r\n"
        "Host: 127.0.0.1:" + std::to_string(port) + "\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Authorization: Bearer " + token + "\r\n\r\n";
    send_all(s, req);
    char hbuf[1024];
    const auto hn = ::recv(s, hbuf, sizeof(hbuf), 0);
    CHECK(hn > 0 && std::string(hbuf, static_cast<std::size_t>(hn)).find("101") != std::string::npos);

    send_masked_text_frame(s, "{\"v\":1,\"id\":1,\"method\":\"input.reset\",\"params\":{}}");
    const std::string r_reset = recv_rpc_reply(s, 1);
    CHECK(r_reset.find("\"reset\":true") != std::string::npos);

    send_masked_text_frame(s, "{\"v\":1,\"id\":2,\"method\":\"host.start\",\"params\":{}}");
    const std::string r_host_start = recv_rpc_reply(s, 2);
    CHECK(r_host_start.find("\"error\"") != std::string::npos);
    CHECK(r_host_start.find("unknown method") != std::string::npos);

    send_masked_text_frame(s, "{\"v\":1,\"id\":3,\"method\":\"host.enable\",\"params\":{\"enabled\":true}}");
    const std::string r_host_enable = recv_rpc_reply(s, 3);
    CHECK(r_host_enable.find("\"error\"") != std::string::npos);
    CHECK(r_host_enable.find("unknown method") != std::string::npos);

    send_masked_text_frame(s, "{\"v\":1,\"id\":4,\"method\":\"engine.status\",\"params\":{}}");
    const std::string r_status = recv_rpc_reply(s, 4);
    const bool host_supported = r_status.find("\"hostSupported\":true") != std::string::npos;
#ifdef LH_CONTROLLER_ONLY
    CHECK(!host_supported);
#endif

    send_masked_text_frame(s, "{\"v\":1,\"id\":5,\"method\":\"devices.set_host_enabled\",\"params\":{\"enabled\":true}}");
    const std::string r_set_host = recv_rpc_reply(s, 5);
    CHECK(r_set_host.find("\"error\"") != std::string::npos);
    if (!host_supported) {
        CHECK(r_set_host.find("-17") != std::string::npos);
    } else {
        CHECK(r_set_host.find("-8") != std::string::npos);
    }

    close_sock(s);
    CHECK(lh_ipc_stop(engine) == LH_OK);
    CHECK(lh_engine_destroy(engine) == LH_OK);
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
#ifdef _WIN32
    ::WSACleanup();
#endif
    std::cout << "controller_only_role_test: all checks passed\n";
    return 0;
}
