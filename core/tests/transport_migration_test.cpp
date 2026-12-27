#include "lighthop/control_client.hpp"
#include "lighthop/e2ee.hpp"
#include "lighthop/keystore.hpp"
#include "lighthop/stun.hpp"
#include "lighthop/transport.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <csignal>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

using namespace lighthop;

namespace {

std::uint16_t pick_free_port(bool udp) {
#ifdef _WIN32
    WSADATA wsa{};
    (void)::WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET s = ::socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 0;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (::bind(s, reinterpret_cast<const sockaddr*>(&a), sizeof(a)) != 0) {
        ::closesocket(s);
        return 0;
    }
    int len = sizeof(a);
    (void)::getsockname(s, reinterpret_cast<sockaddr*>(&a), &len);
    const std::uint16_t p = ntohs(a.sin_port);
    ::closesocket(s);
    return p;
#else
    int s = ::socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (s < 0) return 0;
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (::bind(s, reinterpret_cast<const sockaddr*>(&a), sizeof(a)) != 0) {
        ::close(s);
        return 0;
    }
    socklen_t len = sizeof(a);
    (void)::getsockname(s, reinterpret_cast<sockaddr*>(&a), &len);
    const std::uint16_t p = ntohs(a.sin_port);
    ::close(s);
    return p;
#endif
}

struct ChildProc {
#ifdef _WIN32
    HANDLE proc = nullptr;
#else
    pid_t pid = -1;
#endif
    void stop() {
#ifdef _WIN32
        if (proc != nullptr) {
            ::TerminateProcess(proc, 0);
            ::WaitForSingleObject(proc, 3000);
            ::CloseHandle(proc);
            proc = nullptr;
        }
#else
        if (pid > 0) {
            ::kill(pid, SIGTERM);
            int status = 0;
            (void)::waitpid(pid, &status, 0);
            pid = -1;
        }
#endif
    }
    ~ChildProc() { stop(); }
};

bool spawn_binary(const std::string& bin, const std::vector<std::string>& args, ChildProc& out) {
#ifdef _WIN32
    std::string cmd = "\"" + bin + "\"";
    for (const auto& a : args) cmd += " \"" + a + "\"";
    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!::CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    ::CloseHandle(pi.hThread);
    out.proc = pi.hProcess;
    return true;
#else
    pid_t pid = ::fork();
    if (pid < 0) return false;
    if (pid == 0) {
        std::vector<char*> argv;
        argv.push_back(const_cast<char*>(bin.c_str()));
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execv(bin.c_str(), argv.data());
        _exit(127);
    }
    out.pid = pid;
    return true;
#endif
}

bool wait_for_http_health(const std::string& url, int timeout_ms = 5000) {
    auto http = net::create_default_http_client();
    net::TlsOptions tls{};
    tls.allow_insecure_http = true;
    tls.timeout_ms = 400;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        net::HttpResponse resp{};
        if (http->request("GET", url, {}, "", tls, resp) == LH_OK && resp.status == 200) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
    return false;
}

class FaultUdpProxy {
public:
    FaultUdpProxy(std::uint16_t target_port, bool capture = false)
        : target_port_(target_port), capture_(capture) {}
    ~FaultUdpProxy() { stop(); }

    bool start() {
        if (sock_.bind_any(0) != LH_OK) return false;
        running_.store(true);
        th_ = std::thread([this]() { run(); });
        return true;
    }

    std::uint16_t port() const noexcept { return sock_.local_port(); }
    void set_drop(bool d) noexcept { drop_.store(d); }
    void set_delay_ms(int ms) noexcept { delay_ms_.store(ms); }

    bool captured_contains(std::string_view needle) const {
        std::lock_guard<std::mutex> lock(cap_mu_);
        for (const auto& pkt : captured_) {
            const std::string s(pkt.begin(), pkt.end());
            if (s.find(needle) != std::string::npos) return true;
        }
        return false;
    }

    std::size_t forwarded_count() const noexcept { return fwd_.load(); }

    void stop() {
        running_.store(false);
        if (th_.joinable()) th_.join();
        sock_.close();
    }

private:
    void run() {
        std::uint8_t buf[2048];
        while (running_.load()) {
            std::string sip;
            std::uint16_t sport = 0;
            const int n = sock_.recv_from(buf, sizeof(buf), sip, sport, 20);
            if (n <= 0) continue;
            if (drop_.load()) continue;
            const int delay = delay_ms_.load();
            if (delay > 0) std::this_thread::sleep_for(std::chrono::milliseconds(delay));

            std::uint16_t dst_port = 0;
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (sport == target_port_) {
                    dst_port = last_client_port_;
                } else {
                    last_client_port_ = sport;
                    dst_port = target_port_;
                }
            }
            if (dst_port == 0) continue;
            std::span<const std::uint8_t> pkt(buf, static_cast<std::size_t>(n));
            if (capture_) {
                std::lock_guard<std::mutex> lock(cap_mu_);
                captured_.emplace_back(pkt.begin(), pkt.end());
            }
            if (sock_.send_to("127.0.0.1", dst_port, pkt) == LH_OK) {
                fwd_.fetch_add(1);
            }
        }
    }

    std::uint16_t target_port_;
    bool capture_;
    transport::UdpSocket sock_;
    std::atomic<bool> running_{false};
    std::atomic<bool> drop_{false};
    std::atomic<int> delay_ms_{0};
    std::atomic<std::size_t> fwd_{0};
    std::mutex mu_;
    std::uint16_t last_client_port_ = 0;
    mutable std::mutex cap_mu_;
    std::vector<std::vector<std::uint8_t>> captured_;
    std::thread th_;
};

class StatefulFirewallUdpProxy {
public:
    explicit StatefulFirewallUdpProxy(std::uint16_t protected_port)
        : protected_port_(protected_port) {}

    ~StatefulFirewallUdpProxy() { stop(); }

    bool start() {
        if (sock_.bind_any(0) != LH_OK) return false;
        running_.store(true);
        th_ = std::thread([this]() { run(); });
        return true;
    }

    std::uint16_t port() const noexcept { return sock_.local_port(); }
    bool pinhole_opened() const noexcept { return opened_.load(); }

    void stop() {
        running_.store(false);
        if (th_.joinable()) th_.join();
        sock_.close();
    }

private:
    void run() {
        std::uint8_t buf[2048];
        while (running_.load()) {
            std::string sip;
            std::uint16_t sport = 0;
            const int n = sock_.recv_from(buf, sizeof(buf), sip, sport, 20);
            if (n <= 0) continue;
            const std::span<const std::uint8_t> pkt(buf, static_cast<std::size_t>(n));
            if (sport == protected_port_) {
                opened_.store(true);
                const std::uint16_t peer = peer_port_.load();
                if (peer > 0u) (void)sock_.send_to("127.0.0.1", peer, pkt);
            } else {
                peer_port_.store(sport);
                if (!opened_.load()) continue;
                (void)sock_.send_to("127.0.0.1", protected_port_, pkt);
            }
        }
    }

    std::uint16_t protected_port_;
    transport::UdpSocket sock_;
    std::atomic<bool> running_{false};
    std::atomic<bool> opened_{false};
    std::atomic<std::uint16_t> peer_port_{0};
    std::thread th_;
};

std::string find_go_binary(const char* env_name, const std::string& bin_name, const std::string& pkg_path) {
    std::string env_val;
#ifdef _MSC_VER
    char* raw_env = nullptr;
    std::size_t raw_len = 0;
    if (_dupenv_s(&raw_env, &raw_len, env_name) == 0 && raw_env != nullptr) {
        env_val = raw_env;
        std::free(raw_env);
    }
#else
    if (const char* env = std::getenv(env_name); env != nullptr) {
        env_val = env;
    }
#endif
    if (!env_val.empty() && std::filesystem::exists(env_val)) {
        return env_val;
    }
    const auto repo_root = std::filesystem::path(LIGHTHOP_SOURCE_DIR).parent_path();
#ifdef _WIN32
    const std::string ext = ".exe";
#else
    const std::string ext;
#endif
    const auto cached = repo_root / "build" / "bin" / (bin_name + ext);
    if (std::filesystem::exists(cached)) return cached.string();
    std::filesystem::create_directories(cached.parent_path());
    const std::string cmd = "go build -C \"" + repo_root.string() + "\" -o \"" + cached.string() + "\" " + pkg_path;
    if (std::system(cmd.c_str()) == 0 && std::filesystem::exists(cached)) {
        return cached.string();
    }
    return {};
}

std::string relay_forwarded_business_bytes(std::uint16_t http_port) {
    auto http = net::create_default_http_client();
    net::TlsOptions tls{};
    tls.allow_insecure_http = true;
    net::HttpResponse resp{};
    if (http->request("GET", "http://127.0.0.1:" + std::to_string(http_port) + "/healthz", {}, "", tls, resp) != LH_OK) {
        return {};
    }
    return resp.body;
}

bool health_has_zero_business_bytes(const std::string& json) {
    return json.find("\"forwarded_business_bytes\":0") != std::string::npos;
}

std::array<std::uint8_t, 16> rand_session_id() {
    std::array<std::uint8_t, 16> id{};
    (void)crypto::random_bytes(id.data(), id.size());
    id[0] |= 1u;
    return id;
}

std::vector<std::uint8_t> bytes_of(std::string_view s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

}

int main() {
    const std::string server_bin = find_go_binary("LIGHTHOP_SERVER_BIN", "lighthop-server", "./cmd/lighthop-server");
    const std::string relay_bin = find_go_binary("LIGHTHOP_RELAY_BIN", "lighthop-relay", "./cmd/lighthop-relay");
    CHECK(!server_bin.empty());
    CHECK(!relay_bin.empty());

    const auto tmp = std::filesystem::temp_directory_path() / ("lighthop-tmig-" + crypto::random_hex(6));
    std::filesystem::create_directories(tmp);
    const std::uint16_t server_port = pick_free_port(false);
    const std::uint16_t relay_http_port = pick_free_port(false);
    const std::uint16_t relay_udp_port = pick_free_port(true);
    CHECK(server_port > 0 && relay_http_port > 0 && relay_udp_port > 0);

    const auto db_path = tmp / "server.db";
    const auto run_dir = tmp / "run";
    const auto server_cfg_path = tmp / "server.json";
    {
        std::ofstream ofs(server_cfg_path);
        ofs << "{\"listen_addr\":\"127.0.0.1:" << server_port << "\","
            << "\"database\":{\"driver\":\"sqlite\",\"path\":\"" << db_path.generic_string() << "\"},"
            << "\"auth\":{\"allow_registration\":true},"
            << "\"admin\":{\"runtime_dir\":\"" << run_dir.generic_string() << "\"},"
            << "\"relays\":[{\"id\":\"r1\",\"name\":\"R1\",\"udp_addr\":\"127.0.0.1:" << relay_udp_port
            << "\",\"wss_url\":\"ws://127.0.0.1:" << relay_http_port << "/relay/v1/ws\",\"mode\":\"public\",\"enabled\":true}]}\n";
    }
    ChildProc server_proc, relay_proc;
    CHECK(spawn_binary(server_bin, {"serve", "--config", server_cfg_path.string()}, server_proc));
    CHECK(wait_for_http_health("http://127.0.0.1:" + std::to_string(server_port) + "/healthz"));

    // ControlClient end-to-end registration & presence against real lighthop-server.
    crypto::InMemoryKeyStore ctrl_ks, host_ks;
    crypto::Ed25519KeyPair ctrl_id, host_id;
    CHECK(ctrl_ks.load_or_create_device_identity("ctrl", ctrl_id) == LH_OK);
    CHECK(host_ks.load_or_create_device_identity("host", host_id) == LH_OK);

    const std::string server_url = "http://127.0.0.1:" + std::to_string(server_port);
    net::TlsOptions http_tls{};
    http_tls.allow_insecure_http = true;
    {
        auto reg_http = net::create_default_http_client();
        net::HttpResponse rresp{};
        CHECK(reg_http->request("POST", server_url + "/api/v1/auth/register",
            {{"Content-Type", "application/json"}}, "{\"username\":\"alice\",\"password\":\"StrongPass!123\"}", http_tls, rresp) == LH_OK);
        CHECK(rresp.status == 201);
    }

    control::ControlClient ctrl_client(ctrl_ks);
    CHECK(ctrl_client.configure_server(server_url, http_tls) == LH_OK);
    CHECK(ctrl_client.login("alice", "StrongPass!123") == LH_OK);
    CHECK(ctrl_client.register_device("ctrl-dev", "Controller", "linux", true, ctrl_id) == LH_OK);
    CHECK(ctrl_client.register_device("host-dev", "Host", "linux", true, host_id) == LH_OK);
    std::vector<control::DeviceInfo> devs;
    CHECK(ctrl_client.list_devices(devs) == LH_OK && devs.size() == 2u);
    std::vector<control::RelayEntry> relays;
    std::string verify_key;
    CHECK(ctrl_client.list_relays(relays, verify_key) == LH_OK);
    const auto relay_cfg_path = tmp / "relay.json";
    {
        std::ofstream ofs(relay_cfg_path);
        ofs << "{\"listen_addr\":\"127.0.0.1:" << relay_http_port << "\","
            << "\"udp_listen_addr\":\"127.0.0.1:" << relay_udp_port << "\","
            << "\"relay_id\":\"r1\",\"public_mode\":true,\"private_mode\":true,\"ticket_verify_pubkey_hex\":\"" << verify_key << "\",\"idle_timeout_ms\":1500}\n";
    }

    CHECK(ctrl_client.start_presence_ws("ctrl-dev", ctrl_id) == LH_OK);
    CHECK(ctrl_client.list_devices(devs) == LH_OK);
    CHECK(std::any_of(devs.begin(), devs.end(), [](const auto& d) { return d.id == "ctrl-dev" && d.online; }));

    for (const bool retransmit : {false, true}) {
        using namespace std::chrono_literals;
        e2ee::SessionContext ctx{rand_session_id(), ctrl_client.current_user_id(), "ctrl-dev", "host-dev", server_url};
        e2ee::HostSessionAuthorizer auth;
        auth.preauthorize(ctx, ctrl_id.pk);
        transport::TransportConfig cfg{};
        cfg.role = e2ee::Role::Host;
        transport::TransportSession host(cfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, ctx, host_id));
        CHECK(host.open_udp() == LH_OK);
        transport::UdpSocket socket;
        CHECK(socket.bind_any(0) == LH_OK);
        e2ee::E2eeSession controller(e2ee::Role::Controller, ctx, ctrl_id);
        std::vector<std::uint8_t> hello, ready;
        CHECK(controller.create_handshake_msg1(hello) == LH_OK);

        auto result = std::async(std::launch::async, [&] { return host.perform_handshake_host(auth, 900); });
        if (!retransmit) std::this_thread::sleep_for(600ms);
        CHECK(socket.send_to("127.0.0.1", host.local_udp_port(), hello) == LH_OK);
        std::uint8_t reply[2048];
        std::string ip;
        std::uint16_t port{};
        const int n = socket.recv_from(reply, sizeof(reply), ip, port, 2000);
        CHECK(n > 0 && port == host.local_udp_port());
        crypto::TofuResult tofu{};
        CHECK(controller.process_handshake_msg2({reply, static_cast<std::size_t>(n)}, ctrl_ks, tofu, ready) == LH_OK);
        std::this_thread::sleep_for(600ms);
        if (retransmit) {
            CHECK(socket.send_to(ip, port, hello) == LH_OK);
            CHECK(socket.recv_from(reply, sizeof(reply), ip, port, 2000) == n);
            std::this_thread::sleep_for(600ms);
        }
        CHECK(socket.send_to(ip, port, ready) == LH_OK);
        CHECK(result.get() == (retransmit ? LH_ERR_TIMEOUT : LH_OK));
    }

    enum class Fallback { PublicUdp, PrivateUdp, PrivateWss };
    for (auto mode : {Fallback::PublicUdp, Fallback::PrivateUdp, Fallback::PrivateWss}) {
        relay_proc.stop();
        CHECK(spawn_binary(relay_bin, {"serve", "--config", relay_cfg_path.string()}, relay_proc));
        CHECK(wait_for_http_health("http://127.0.0.1:" + std::to_string(relay_http_port) + "/healthz"));
        using namespace std::chrono_literals;
        using Clock = std::chrono::steady_clock;
        const auto sid = rand_session_id();
        e2ee::SessionContext sctx{sid, ctrl_client.current_user_id(), "ctrl-dev", "host-dev", server_url};
        e2ee::HostSessionAuthorizer auth;
        auth.preauthorize(sctx, ctrl_id.pk);

        transport::TransportConfig ccfg{};
        ccfg.role = e2ee::Role::Controller;
        ccfg.ping_interval = 100ms;
        ccfg.path_timeout = 400ms;
        ccfg.relay = {true, false, "127.0.0.1", relay_udp_port, "", {}, {}, {}};
        transport::TransportConfig hcfg = ccfg;
        hcfg.role = e2ee::Role::Host;

        const bool private_mode = mode != Fallback::PublicUdp;
        const bool wss = mode == Fallback::PrivateWss;
        int ctrl_renewals = 0, host_renewals = 0;
        if (private_mode) {
            auto configure = [&](transport::TransportConfig& cfg, int& renewals) {
                const bool host = cfg.role == e2ee::Role::Host;
                const auto issue = [&, host]() -> transport::RelayTicket {
                    control::RelayTicket ticket;
                    if (ctrl_client.issue_relay_ticket("r1", crypto::bytes_to_hex(sid),
                        host ? "host-dev" : "ctrl-dev", host ? "ctrl-dev" : "host-dev",
                        host ? "host" : "controller", ticket) != LH_OK) return {};
                    return {ticket.ticket, ticket.exp_ms};
                };
                cfg.relay.private_mode = true;
                cfg.relay.wss_url = "ws://127.0.0.1:" + std::to_string(relay_http_port) + "/relay/v1/ws";
                cfg.relay.wss_tls.allow_insecure_http = true;
                cfg.relay.ticket = issue();
                if (!host || wss) {
                    cfg.relay.ticket.exp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        (std::chrono::system_clock::now() + 1s).time_since_epoch()).count();
                }
                cfg.relay.renew_ticket = [&, issue, host]() {
                    const bool unavailable = ++renewals == 1 && !host && !wss;
                    return std::async(std::launch::async, [issue, unavailable]() {
                        return unavailable ? transport::RelayTicket{} : issue();
                    });
                };
            };
            configure(ccfg, ctrl_renewals);
            configure(hcfg, host_renewals);
        }

        transport::TransportSession ctrl_t(ccfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, sctx, ctrl_id));
        transport::TransportSession host_t(hcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, sctx, host_id));
        CHECK(ctrl_t.open_udp() == LH_OK && host_t.open_udp() == LH_OK);
        stun::Endpoint mapped{};
        CHECK(ctrl_t.discover_stun_endpoint(mapped) == LH_OK && mapped.port == ctrl_t.local_udp_port());
        if (wss) {
            CHECK(ctrl_t.prewarm_wss_relay() == LH_OK && host_t.prewarm_wss_relay() == LH_OK);
        } else {
            CHECK(ctrl_t.prewarm_udp_relay() == LH_OK && host_t.prewarm_udp_relay() == LH_OK);
        }
        ctrl_t.set_p2p_peer("127.0.0.1", host_t.local_udp_port());
        host_t.set_p2p_peer("127.0.0.1", ctrl_t.local_udp_port());

        lh_error_t h_rc = LH_ERR_INTERNAL;
        std::thread ht([&]() { h_rc = host_t.perform_handshake_host(auth, 2000); });
        crypto::TofuResult tofu{};
        const lh_error_t c_rc = ctrl_t.perform_handshake_controller(ctrl_ks, tofu, 2000);
        ht.join();
        CHECK(c_rc == LH_OK);
        CHECK(h_rc == LH_OK);
        CHECK(ctrl_t.active_path() == transport::PathKind::P2P);
        CHECK(ctrl_t.send_app_data(e2ee::kInnerAppData, bytes_of("p2p-ping")) == LH_OK);
        bool got_p2p = false;
        for (int i = 0; i < 20 && !got_p2p; ++i) {
            host_t.poll_once([&](const e2ee::DecryptedFrame& f, transport::PathKind pk) {
                if (pk == transport::PathKind::P2P && std::string(f.payload.begin(), f.payload.end()) == "p2p-ping") got_p2p = true;
            }, 30);
        }
        CHECK(got_p2p);
        auto health = relay_forwarded_business_bytes(relay_http_port);
        CHECK(health.find("\"active_sessions\":1") != std::string::npos);
        const auto expiry = Clock::now() + 5s;
        while (health.find("\"active_sessions\":0") == std::string::npos && Clock::now() < expiry) {
            for (int i = 0; i < 5; ++i) {
                ctrl_t.poll_once(nullptr, 10);
                host_t.poll_once(nullptr, 10);
            }
            health = relay_forwarded_business_bytes(relay_http_port);
        }
        CHECK(health.find("\"active_sessions\":0") != std::string::npos);
        CHECK(health_has_zero_business_bytes(health));
        CHECK(ctrl_t.active_path() == transport::PathKind::P2P && host_t.active_path() == transport::PathKind::P2P);
        CHECK(ctrl_renewals == 0 && host_renewals == 0);
        ctrl_t.clear_p2p_peer();
        host_t.clear_p2p_peer();
        const auto relay = wss ? transport::PathKind::WssRelay : transport::PathKind::UdpRelay;
        const auto recovery = Clock::now() + 6s;
        while ((ctrl_t.active_path() != relay || host_t.active_path() != relay) && Clock::now() < recovery) {
            ctrl_t.poll_once(nullptr, 10);
            host_t.poll_once(nullptr, 10);
        }
        if (private_mode) {
            CHECK(ctrl_renewals == (wss ? 1 : 2));
            CHECK(host_renewals == (wss ? 1 : 0));
        }
        CHECK(ctrl_t.active_path() == relay && host_t.active_path() == relay);
        CHECK(ctrl_t.send_app_data(e2ee::kInnerAppData, bytes_of("after-expiry")) == LH_OK);
        CHECK(host_t.send_app_data(e2ee::kInnerAppData, bytes_of("after-expiry-reply")) == LH_OK);
        bool got_request = false, got_reply = false;
        const auto delivery = Clock::now() + 2s;
        while ((!got_request || !got_reply) && Clock::now() < delivery) {
            host_t.poll_once([&](const auto& f, auto path) {
                if (path == relay && f.payload == bytes_of("after-expiry")) got_request = true;
            }, 10);
            ctrl_t.poll_once([&](const auto& f, auto path) {
                if (path == relay && f.payload == bytes_of("after-expiry-reply")) got_reply = true;
            }, 10);
        }
        CHECK(got_request && got_reply);
    }

    // Cases 2, 4, 5: UDP Relay fallback (80ms delay) -> encrypted PATH_CHALLENGE hot upgrade to P2P (2ms) -> spoof defense -> mid-session P2P cut failover.
    {
        FaultUdpProxy ctrl_relay_proxy(relay_udp_port, true);
        FaultUdpProxy host_relay_proxy(relay_udp_port, true);
        ctrl_relay_proxy.set_delay_ms(40);
        host_relay_proxy.set_delay_ms(40);
        CHECK(ctrl_relay_proxy.start() && host_relay_proxy.start());

        const auto sid = rand_session_id();
        e2ee::SessionContext sctx{sid, ctrl_client.current_user_id(), "ctrl-dev", "host-dev", server_url};
        e2ee::HostSessionAuthorizer auth;
        auth.preauthorize(sctx, ctrl_id.pk);

        transport::TransportConfig ccfg{};
        ccfg.role = e2ee::Role::Controller;
        ccfg.direct_first_window = std::chrono::milliseconds(150);
        ccfg.path_timeout = std::chrono::milliseconds(350);
        ccfg.ping_interval = std::chrono::milliseconds(100);
        ccfg.relay = {true, false, "127.0.0.1", ctrl_relay_proxy.port(), "", {}, {}, {}};
        transport::TransportConfig hcfg = ccfg;
        hcfg.role = e2ee::Role::Host;
        hcfg.relay.udp_port = host_relay_proxy.port();

        transport::TransportSession ctrl_t(ccfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, sctx, ctrl_id));
        transport::TransportSession host_t(hcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, sctx, host_id));
        CHECK(ctrl_t.open_udp() == LH_OK && host_t.open_udp() == LH_OK);
        CHECK(ctrl_t.prewarm_udp_relay() == LH_OK && host_t.prewarm_udp_relay() == LH_OK);

        // No P2P candidate yet -> falls back seamlessly to UDP Relay.
        lh_error_t h_rc = LH_ERR_INTERNAL;
        std::thread ht([&]() { h_rc = host_t.perform_handshake_host(auth, 3000); });
        crypto::TofuResult tofu{};
        const lh_error_t c_rc = ctrl_t.perform_handshake_controller(ctrl_ks, tofu, 3000);
        ht.join();
        CHECK(c_rc == LH_OK);
        CHECK(h_rc == LH_OK);
        CHECK(ctrl_t.active_path() == transport::PathKind::UdpRelay);

        // Send canary secret over Relay and verify 0 plaintext hits on captured Relay UDP bytes.
        const std::string canary = "CANARY_SECRET_NO_PLAINTEXT_8842";
        CHECK(ctrl_t.send_app_data(e2ee::kInnerAppData, bytes_of(canary)) == LH_OK);
        bool got_canary = false;
        for (int i = 0; i < 30 && !got_canary; ++i) {
            host_t.poll_once([&](const e2ee::DecryptedFrame& f, transport::PathKind) {
                if (std::string(f.payload.begin(), f.payload.end()) == canary) got_canary = true;
            }, 30);
        }
        CHECK(got_canary);
        CHECK(!ctrl_relay_proxy.captured_contains(canary));
        CHECK(!host_relay_proxy.captured_contains(canary));

        // Case 5: spoofed third-party UDP source without PATH_CHALLENGE cannot hijack TX path.
        transport::UdpSocket spoofer;
        CHECK(spoofer.bind_any(0) == LH_OK);
        std::vector<std::uint8_t> junk(64, 0x5Au);
        junk[0] = 0x4C; junk[1] = 0x48; junk[2] = 0x01; junk[3] = 0x20;
        std::copy(sid.begin(), sid.end(), junk.begin() + 4);
        CHECK(spoofer.send_to("127.0.0.1", ctrl_t.local_udp_port(), junk) == LH_OK);
        ctrl_t.poll_once(nullptr, 40);
        CHECK(ctrl_t.active_path() == transport::PathKind::UdpRelay);
        CHECK(ctrl_t.stats().ignored_unvalidated_spoofs > 0u);

        // Case 4: hot upgrade UDP Relay -> P2P via bidirectional encrypted PATH_CHALLENGE/RESPONSE.
        ctrl_t.set_p2p_peer("127.0.0.1", host_t.local_udp_port());
        host_t.set_p2p_peer("127.0.0.1", ctrl_t.local_udp_port());
        CHECK(ctrl_t.send_path_challenge(transport::PathKind::P2P) == LH_OK);
        CHECK(host_t.send_path_challenge(transport::PathKind::P2P) == LH_OK);
        std::atomic<bool> stop_host{false};
        std::atomic<int> received_seq{0};
        std::thread host_loop([&]() {
            while (!stop_host.load()) {
                host_t.poll_once([&](const e2ee::DecryptedFrame& f, transport::PathKind) {
                    if (f.inner_type == e2ee::kInnerAppData && f.payload.size() == 8u &&
                        std::string(f.payload.begin(), f.payload.begin() + 4) == "mig-") {
                        received_seq.fetch_add(1);
                    }
                }, 10);
            }
        });
        struct HostLoopGuard {
            std::atomic<bool>& stop;
            std::thread& th;
            ~HostLoopGuard() {
                stop.store(true);
                if (th.joinable()) th.join();
            }
        } guard{stop_host, host_loop};
        for (int i = 0; i < 60 && (ctrl_t.active_path() != transport::PathKind::P2P ||
                                   host_t.active_path() != transport::PathKind::P2P); ++i) {
            ctrl_t.poll_once(nullptr, 15);
            const std::string tag = "mig-000" + std::to_string(i % 10);
            (void)ctrl_t.send_app_data(e2ee::kInnerAppData, bytes_of(tag));
        }
        CHECK(ctrl_t.active_path() == transport::PathKind::P2P);
        CHECK(host_t.active_path() == transport::PathKind::P2P);
        const int baseline_seq = received_seq.load();
        for (int i = 0; i < 5; ++i) {
            CHECK(ctrl_t.send_app_data(e2ee::kInnerAppData, bytes_of("mig-ok0" + std::to_string(i))) == LH_OK);
        }
        for (int i = 0; i < 30 && received_seq.load() < baseline_seq + 5; ++i) {
            ctrl_t.poll_once(nullptr, 10);
        }
        CHECK(received_seq.load() >= baseline_seq + 5);

        ctrl_relay_proxy.set_drop(true);
        ctrl_t.clear_p2p_peer();
        host_t.clear_p2p_peer();
        const auto blocked = std::chrono::steady_clock::now() + std::chrono::milliseconds(600);
        while (std::chrono::steady_clock::now() < blocked) ctrl_t.poll_once(nullptr, 10);
        CHECK(ctrl_t.active_path() != transport::PathKind::UdpRelay);
        ctrl_relay_proxy.set_drop(false);
        const auto recovery = std::chrono::steady_clock::now() + std::chrono::seconds(4);
        while (ctrl_t.active_path() != transport::PathKind::UdpRelay && std::chrono::steady_clock::now() < recovery) {
            ctrl_t.poll_once(nullptr, 10);
        }
        CHECK(ctrl_t.active_path() == transport::PathKind::UdpRelay);
        const auto before = received_seq.load();
        CHECK(ctrl_t.send_app_data(e2ee::kInnerAppData, bytes_of("mig-back")) == LH_OK);
        for (int i = 0; i < 100 && received_seq.load() == before; ++i) ctrl_t.poll_once(nullptr, 10);
        CHECK(received_seq.load() > before);
    }

    // Case 3: all UDP blocked -> automatic WSS Relay E2EE fallback.
    {
        const auto sid = rand_session_id();
        e2ee::SessionContext sctx{sid, ctrl_client.current_user_id(), "ctrl-dev", "host-dev", server_url};
        e2ee::HostSessionAuthorizer auth;
        auth.preauthorize(sctx, ctrl_id.pk);

        const std::string wss_url = "ws://127.0.0.1:" + std::to_string(relay_http_port) + "/relay/v1/ws";
        net::TlsOptions wtls{};
        wtls.allow_insecure_http = true;
        transport::TransportConfig ccfg{};
        ccfg.role = e2ee::Role::Controller;
        ccfg.direct_first_window = std::chrono::milliseconds(50);
        ccfg.relay = {true, false, "", 0, wss_url, wtls, {}, {}};
        transport::TransportConfig hcfg = ccfg;
        hcfg.role = e2ee::Role::Host;

        transport::TransportSession ctrl_t(ccfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, sctx, ctrl_id));
        transport::TransportSession host_t(hcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, sctx, host_id));
        CHECK(ctrl_t.prewarm_wss_relay() == LH_OK && host_t.prewarm_wss_relay() == LH_OK);

        lh_error_t h_rc = LH_ERR_INTERNAL;
        std::thread ht([&]() { h_rc = host_t.perform_handshake_host(auth, 3000); });
        crypto::TofuResult tofu{};
        const lh_error_t c_rc = ctrl_t.perform_handshake_controller(ctrl_ks, tofu, 3000);
        ht.join();
        CHECK(c_rc == LH_OK);
        CHECK(h_rc == LH_OK);
        CHECK(ctrl_t.active_path() == transport::PathKind::WssRelay);
        CHECK(ctrl_t.send_app_data(e2ee::kInnerAppData, bytes_of("wss-ok")) == LH_OK);
        bool got_wss = false;
        for (int i = 0; i < 30 && !got_wss; ++i) {
            host_t.poll_once([&](const e2ee::DecryptedFrame& f, transport::PathKind pk) {
                if (pk == transport::PathKind::WssRelay && std::string(f.payload.begin(), f.payload.end()) == "wss-ok") got_wss = true;
            }, 30);
        }
        CHECK(got_wss);
    }

    {
        std::vector<stun::Endpoint> ranked = {
            {"198.51.100.20", 40001u, false},
            {"127.0.0.1", 40002u, false},
            {"169.254.10.20", 40003u, false},
            {"10.240.99.5", 40004u, false},
            {"198.51.100.20", 40001u, false},
        };
        const auto locals = stun::enumerate_local_candidates(40005u);
        std::string lan_ip;
        for (const auto& ep : locals) {
            if (ep.ip.rfind("127.", 0) != 0 && ep.ip.rfind("169.254.", 0) != 0) {
                lan_ip = ep.ip;
                ranked.push_back(ep);
                break;
            }
        }
        const std::size_t local_count = stun::prioritize_local_candidates(ranked);
        const std::size_t expected_locals = lan_ip.empty() ? 1u : 2u;
        CHECK(local_count == expected_locals);
        CHECK(ranked.size() == expected_locals + 3u);
        if (!lan_ip.empty()) CHECK(ranked[0].ip == lan_ip);
        CHECK(ranked[expected_locals - 1u].ip == "10.240.99.5");
        CHECK(ranked[expected_locals].ip == "198.51.100.20");
        CHECK(ranked[expected_locals + 1u].ip == "169.254.10.20");
        CHECK(ranked[expected_locals + 2u].ip == "127.0.0.1");
    }

    {
        using namespace std::chrono_literals;
        const auto sid = rand_session_id();
        e2ee::SessionContext sctx{sid, ctrl_client.current_user_id(), "ctrl-dev", "host-dev", server_url};
        e2ee::HostSessionAuthorizer auth;
        auth.preauthorize(sctx, ctrl_id.pk);

        const std::string wss_url = "ws://127.0.0.1:" + std::to_string(relay_http_port) + "/relay/v1/ws";
        net::TlsOptions wtls{};
        wtls.allow_insecure_http = true;
        transport::TransportConfig ccfg{};
        ccfg.role = e2ee::Role::Controller;
        ccfg.direct_first_window = 350ms;
        ccfg.ping_interval = 100ms;
        ccfg.path_timeout = 350ms;
        ccfg.relay = {true, false, "127.0.0.1", relay_udp_port, wss_url, wtls, {}, {}};
        transport::TransportConfig hcfg = ccfg;
        hcfg.role = e2ee::Role::Host;

        transport::TransportSession ctrl_t(ccfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, sctx, ctrl_id));
        transport::TransportSession host_t(hcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, sctx, host_id));
        CHECK(ctrl_t.open_udp() == LH_OK && host_t.open_udp() == LH_OK);
        CHECK(ctrl_t.prewarm_udp_relay() == LH_OK && host_t.prewarm_udp_relay() == LH_OK);

        transport::UdpSocket dead_hole;
        CHECK(dead_hole.bind_any(0) == LH_OK);
        StatefulFirewallUdpProxy fw(host_t.local_udp_port());
        CHECK(fw.start());
        ctrl_t.add_p2p_candidates({{"198.51.100.1", dead_hole.local_port(), false}, {"127.0.0.1", fw.port(), false}});
        host_t.add_p2p_candidates({{"198.51.100.2", dead_hole.local_port(), false}, {"127.0.0.1", fw.port(), false}});

        const auto before_health = relay_forwarded_business_bytes(relay_http_port);
        lh_error_t h_rc = LH_ERR_INTERNAL;
        std::thread ht([&]() { h_rc = host_t.perform_handshake_host(auth, 3000); });
        crypto::TofuResult tofu{};
        const lh_error_t c_rc = ctrl_t.perform_handshake_controller(ctrl_ks, tofu, 3000);
        ht.join();
        CHECK(c_rc == LH_OK && h_rc == LH_OK);
        CHECK(fw.pinhole_opened());
        CHECK(ctrl_t.active_path() == transport::PathKind::P2P);
        CHECK(host_t.active_path() == transport::PathKind::P2P);
        CHECK(ctrl_t.stats().ignored_unvalidated_spoofs == 0u);
        CHECK(relay_forwarded_business_bytes(relay_http_port).find("\"forwarded_business_bytes\":") != std::string::npos);
        const auto pos1 = before_health.find("\"forwarded_business_bytes\":");
        const auto after_health = relay_forwarded_business_bytes(relay_http_port);
        const auto pos2 = after_health.find("\"forwarded_business_bytes\":");
        CHECK(pos1 != std::string::npos && pos2 != std::string::npos);
        CHECK(std::stoull(after_health.substr(pos2 + 27u)) == std::stoull(before_health.substr(pos1 + 27u)));
    }

    {
        using namespace std::chrono_literals;
        using Clock = std::chrono::steady_clock;
        FaultUdpProxy ctrl_udp_relay_proxy(relay_udp_port, false);
        FaultUdpProxy host_udp_relay_proxy(relay_udp_port, false);
        CHECK(ctrl_udp_relay_proxy.start() && host_udp_relay_proxy.start());

        const auto sid = rand_session_id();
        e2ee::SessionContext sctx{sid, ctrl_client.current_user_id(), "ctrl-dev", "host-dev", server_url};
        e2ee::HostSessionAuthorizer auth;
        auth.preauthorize(sctx, ctrl_id.pk);

        const std::string wss_url = "ws://127.0.0.1:" + std::to_string(relay_http_port) + "/relay/v1/ws";
        net::TlsOptions wtls{};
        wtls.allow_insecure_http = true;
        transport::TransportConfig ccfg{};
        ccfg.role = e2ee::Role::Controller;
        ccfg.direct_first_window = 150ms;
        ccfg.ping_interval = 100ms;
        ccfg.path_timeout = 350ms;
        ccfg.relay = {true, false, "127.0.0.1", ctrl_udp_relay_proxy.port(), wss_url, wtls, {}, {}};
        transport::TransportConfig hcfg = ccfg;
        hcfg.role = e2ee::Role::Host;
        hcfg.relay.udp_port = host_udp_relay_proxy.port();

        transport::TransportSession ctrl_t(ccfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, sctx, ctrl_id));
        transport::TransportSession host_t(hcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, sctx, host_id));
        CHECK(ctrl_t.open_udp() == LH_OK && host_t.open_udp() == LH_OK);
        CHECK(ctrl_t.prewarm_udp_relay() == LH_OK && host_t.prewarm_udp_relay() == LH_OK);

        transport::UdpSocket dead_hole;
        CHECK(dead_hole.bind_any(0) == LH_OK);
        FaultUdpProxy direct_proxy(host_t.local_udp_port(), false);
        direct_proxy.set_drop(true);
        CHECK(direct_proxy.start());
        ctrl_t.add_p2p_candidates({{"198.51.100.3", dead_hole.local_port(), false}, {"127.0.0.1", direct_proxy.port(), false}});
        host_t.add_p2p_candidates({{"198.51.100.4", dead_hole.local_port(), false}, {"127.0.0.1", direct_proxy.port(), false}});

        lh_error_t h_rc = LH_ERR_INTERNAL;
        std::thread ht([&]() { h_rc = host_t.perform_handshake_host(auth, 3000); });
        crypto::TofuResult tofu{};
        const lh_error_t c_rc = ctrl_t.perform_handshake_controller(ctrl_ks, tofu, 3000);
        ht.join();
        CHECK(c_rc == LH_OK && h_rc == LH_OK);
        CHECK(ctrl_t.active_path() == transport::PathKind::UdpRelay);

        direct_proxy.set_drop(false);
        const auto p2p_recover_deadline = Clock::now() + 5s;
        while ((ctrl_t.active_path() != transport::PathKind::P2P || host_t.active_path() != transport::PathKind::P2P)
               && Clock::now() < p2p_recover_deadline) {
            ctrl_t.poll_once(nullptr, 15);
            host_t.poll_once(nullptr, 15);
        }
        CHECK(ctrl_t.active_path() == transport::PathKind::P2P && host_t.active_path() == transport::PathKind::P2P);

        direct_proxy.set_drop(true);
        const auto udp_failover_deadline = Clock::now() + 5s;
        while ((ctrl_t.active_path() != transport::PathKind::UdpRelay || host_t.active_path() != transport::PathKind::UdpRelay)
               && Clock::now() < udp_failover_deadline) {
            ctrl_t.poll_once(nullptr, 15);
            host_t.poll_once(nullptr, 15);
        }
        CHECK(ctrl_t.active_path() == transport::PathKind::UdpRelay && host_t.active_path() == transport::PathKind::UdpRelay);

        ctrl_udp_relay_proxy.set_drop(true);
        host_udp_relay_proxy.set_drop(true);
        const auto wss_failover_deadline = Clock::now() + 6s;
        while ((ctrl_t.active_path() != transport::PathKind::WssRelay || host_t.active_path() != transport::PathKind::WssRelay)
               && Clock::now() < wss_failover_deadline) {
            ctrl_t.poll_once(nullptr, 15);
            host_t.poll_once(nullptr, 15);
        }
        CHECK(ctrl_t.active_path() == transport::PathKind::WssRelay && host_t.active_path() == transport::PathKind::WssRelay);
        CHECK(ctrl_t.send_app_data(e2ee::kInnerAppData, bytes_of("mid-wss-ok")) == LH_OK);
        bool got_mid_wss = false;
        const auto wss_rx_deadline = Clock::now() + 2s;
        while (!got_mid_wss && Clock::now() < wss_rx_deadline) {
            host_t.poll_once([&](const e2ee::DecryptedFrame& f, transport::PathKind pk) {
                if (pk == transport::PathKind::WssRelay && f.payload == bytes_of("mid-wss-ok")) got_mid_wss = true;
            }, 15);
            ctrl_t.poll_once(nullptr, 10);
        }
        CHECK(got_mid_wss);

        direct_proxy.set_drop(false);
        const auto back_to_p2p_deadline = Clock::now() + 6s;
        while ((ctrl_t.active_path() != transport::PathKind::P2P || host_t.active_path() != transport::PathKind::P2P)
               && Clock::now() < back_to_p2p_deadline) {
            ctrl_t.poll_once(nullptr, 15);
            host_t.poll_once(nullptr, 15);
        }
        CHECK(ctrl_t.active_path() == transport::PathKind::P2P && host_t.active_path() == transport::PathKind::P2P);
    }

    {
        using namespace std::chrono_literals;
        const auto sid = rand_session_id();
        e2ee::SessionContext sctx{sid, ctrl_client.current_user_id(), "ctrl-dev", "host-dev", server_url};
        e2ee::HostSessionAuthorizer auth;
        auth.preauthorize(sctx, ctrl_id.pk);
        transport::TransportConfig ccfg{};
        ccfg.role = e2ee::Role::Controller;
        ccfg.direct_first_window = 150ms;
        ccfg.relay.enabled = false;
        transport::TransportConfig hcfg = ccfg;
        hcfg.role = e2ee::Role::Host;
        transport::TransportSession ctrl_t(ccfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, sctx, ctrl_id));
        transport::TransportSession host_t(hcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, sctx, host_id));
        CHECK(ctrl_t.open_udp() == LH_OK && host_t.open_udp() == LH_OK);
        transport::UdpSocket dead_hole;
        CHECK(dead_hole.bind_any(0) == LH_OK);
        ctrl_t.set_p2p_peer("127.0.0.1", dead_hole.local_port());
        lh_error_t h_rc = LH_ERR_INTERNAL;
        std::thread ht([&]() { h_rc = host_t.perform_handshake_host(auth, 300); });
        crypto::TofuResult tofu{};
        const lh_error_t c_rc = ctrl_t.perform_handshake_controller(ctrl_ks, tofu, 300);
        ht.join();
        CHECK(c_rc == LH_ERR_TIMEOUT && h_rc == LH_ERR_TIMEOUT);
    }

    ctrl_client.stop_presence_ws();
    server_proc.stop();
    relay_proc.stop();
    std::error_code ec;
    std::filesystem::remove_all(tmp, ec);
    std::puts("transport_migration_test: ok");
    return 0;
}
