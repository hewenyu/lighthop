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

std::uint16_t read_u16_be_test(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | static_cast<unsigned>(p[1]));
}

std::uint32_t read_u32_be_test(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24)
        | (static_cast<std::uint32_t>(p[1]) << 16)
        | (static_cast<std::uint32_t>(p[2]) << 8)
        | static_cast<std::uint32_t>(p[3]);
}

void write_u32_be_test(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

// Independent FIPS 180-4 SHA-256 for verifying Wave 1A slot_secret derivation without private sodium headers.
std::array<std::uint8_t, 32> sha256_test(std::span<const std::uint8_t> msg) {
    static constexpr std::uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };
    auto rotr = [](std::uint32_t x, int n) noexcept { return (x >> n) | (x << (32 - n)); };
    std::vector<std::uint8_t> padded(msg.begin(), msg.end());
    padded.push_back(0x80u);
    while ((padded.size() % 64u) != 56u) padded.push_back(0u);
    const std::uint64_t bit_len = static_cast<std::uint64_t>(msg.size()) * 8u;
    for (int i = 7; i >= 0; --i) padded.push_back(static_cast<std::uint8_t>((bit_len >> (i * 8)) & 0xFFu));

    std::uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    for (std::size_t off = 0; off < padded.size(); off += 64u) {
        std::uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) w[i] = read_u32_be_test(padded.data() + off + i * 4);
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ ((~e) & g);
            const std::uint32_t t1 = hh + s1 + ch + k[i] + w[i];
            const std::uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = s0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    std::array<std::uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) write_u32_be_test(out.data() + i * 4, h[i]);
    return out;
}

class BidirectionalProxy {
public:
    BidirectionalProxy(std::uint16_t a_port, std::uint16_t b_port)
        : a_port_(a_port), b_port_(b_port) {}
    ~BidirectionalProxy() { stop(); }

    bool start() {
        if (sock_for_a_.bind_any(0) != LH_OK || sock_for_b_.bind_any(0) != LH_OK) return false;
        running_.store(true);
        th_a_ = std::thread([this]() { pump(sock_for_a_, sock_for_b_, b_port_, true); });
        th_b_ = std::thread([this]() { pump(sock_for_b_, sock_for_a_, a_port_, false); });
        return true;
    }

    std::uint16_t port_for_a() const noexcept { return sock_for_a_.local_port(); }
    std::uint16_t port_for_b() const noexcept { return sock_for_b_.local_port(); }
    void set_drop(bool d) noexcept { drop_.store(d); }
    void set_max_bytes(std::size_t n) noexcept { max_bytes_.store(n); }
    void set_allow_b_to_a(int n) noexcept { allow_b_to_a_.store(n); }
    void reset_counts() noexcept {
        a_rx_.store(0);
        a_max_.store(0);
        b_max_.store(0);
    }
    std::size_t a_rx_count() const noexcept { return a_rx_.load(); }
    std::size_t a_max_bytes() const noexcept { return a_max_.load(); }
    std::size_t b_max_bytes() const noexcept { return b_max_.load(); }

    void stop() {
        running_.store(false);
        if (th_a_.joinable()) th_a_.join();
        if (th_b_.joinable()) th_b_.join();
        sock_for_a_.close();
        sock_for_b_.close();
    }

private:
    void pump(transport::UdpSocket& in_sock, transport::UdpSocket& out_sock, std::uint16_t dst_port, bool from_a) {
        std::uint8_t buf[2048];
        while (running_.load()) {
            std::string sip;
            std::uint16_t sport = 0;
            const int n = in_sock.recv_from(buf, sizeof(buf), sip, sport, 15);
            if (n <= 0) continue;
            const auto sz = static_cast<std::size_t>(n);
            if (from_a) {
                a_rx_.fetch_add(1);
                std::size_t prev = a_max_.load();
                while (sz > prev && !a_max_.compare_exchange_weak(prev, sz)) {}
            } else {
                std::size_t prev = b_max_.load();
                while (sz > prev && !b_max_.compare_exchange_weak(prev, sz)) {}
            }
            if (drop_.load()) continue;
            const std::size_t limit = max_bytes_.load();
            if (limit > 0u && sz > limit) continue;
            if (!from_a) {
                int quota = allow_b_to_a_.load();
                if (quota == 0) continue;
                if (quota > 0) allow_b_to_a_.fetch_sub(1);
            }
            (void)out_sock.send_to("127.0.0.1", dst_port, {buf, sz});
        }
    }

    std::uint16_t a_port_;
    std::uint16_t b_port_;
    transport::UdpSocket sock_for_a_;
    transport::UdpSocket sock_for_b_;
    std::atomic<bool> running_{false};
    std::atomic<bool> drop_{false};
    std::atomic<std::size_t> max_bytes_{0};
    std::atomic<int> allow_b_to_a_{-1};
    std::atomic<std::size_t> a_rx_{0};
    std::atomic<std::size_t> a_max_{0};
    std::atomic<std::size_t> b_max_{0};
    std::thread th_a_;
    std::thread th_b_;
};

class MockRelayWsClient final : public net::IWsClient {
public:
    explicit MockRelayWsClient(bool sleep_for_race_check = false)
        : sleep_for_race_check_(sleep_for_race_check) {}

    lh_error_t connect(std::string_view, const std::map<std::string, std::string>&, const net::TlsOptions&) override {
        enter();
        if (sleep_for_race_check_) std::this_thread::sleep_for(std::chrono::milliseconds(5));
        open_.store(true);
        leave();
        return LH_OK;
    }

    lh_error_t send_text(std::string_view) override {
        enter();
        leave();
        return LH_OK;
    }

    lh_error_t send_binary(std::span<const std::uint8_t> data) override {
        enter();
        if (sleep_for_race_check_) std::this_thread::sleep_for(std::chrono::milliseconds(2));
        std::vector<std::uint8_t> raw(data.begin(), data.end());
        {
            std::lock_guard<std::mutex> lock(mu_);
            sent_.push_back(raw);
            wire::Frame f{};
            if (wire::decode_frame(raw, f) == wire::WireError::Ok) {
                if (f.header.type == wire::MessageType::BindInit && f.payload.size() >= 96u) {
                    last_ts_sec_ = static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count());
                    (void)crypto::random_bytes(last_cookie_.data(), last_cookie_.size());
                    wire::Frame ck{};
                    ck.header.type = wire::MessageType::BindCookie;
                    ck.header.session_tag = f.header.session_tag;
                    ck.payload.assign(54u, 0u);
                    ck.payload[0] = f.payload[0];
                    ck.payload[1] = f.payload[1];
                    std::copy_n(f.payload.begin() + 2, 16u, ck.payload.begin() + 2);
                    write_u32_be_test(ck.payload.data() + 18, last_ts_sec_);
                    std::copy(last_cookie_.begin(), last_cookie_.end(), ck.payload.begin() + 22);
                    std::vector<std::uint8_t> out;
                    (void)wire::encode_frame(ck, out);
                    inbox_.push_back(std::move(out));
                } else if (f.header.type == wire::MessageType::BindProof && f.payload.size() >= 70u) {
                    wire::Frame ack{};
                    ack.header.type = wire::MessageType::BindAck;
                    ack.header.session_tag = f.header.session_tag;
                    ack.payload = {0u, f.payload[1], 0u, 0u};
                    std::vector<std::uint8_t> out;
                    (void)wire::encode_frame(ack, out);
                    inbox_.push_back(std::move(out));
                }
            }
        }
        leave();
        return open_.load() ? LH_OK : LH_ERR_IO;
    }

    lh_error_t recv(net::WsMessage& out, int timeout_ms) override {
        enter();
        if (sleep_for_race_check_ && timeout_ms > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(std::min(timeout_ms, 5)));
        }
        lh_error_t rc = LH_ERR_TIMEOUT;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!open_.load()) {
                rc = LH_ERR_IO;
            } else if (!inbox_.empty()) {
                out.opcode = net::WsOpcode::Binary;
                out.data = std::move(inbox_.front());
                inbox_.erase(inbox_.begin());
                rc = LH_OK;
            }
        }
        leave();
        return rc;
    }

    void close() noexcept override {
        enter();
        open_.store(false);
        leave();
    }

    bool is_open() const noexcept override { return open_.load(); }

    bool had_overlap() const noexcept { return overlap_.load(); }
    std::vector<std::vector<std::uint8_t>> sent_frames() const {
        std::lock_guard<std::mutex> lock(mu_);
        return sent_;
    }
    std::uint32_t last_ts_sec() const {
        std::lock_guard<std::mutex> lock(mu_);
        return last_ts_sec_;
    }
    std::array<std::uint8_t, 32> last_cookie() const {
        std::lock_guard<std::mutex> lock(mu_);
        return last_cookie_;
    }

private:
    void enter() const noexcept {
        if (active_.fetch_add(1, std::memory_order_acq_rel) > 0) {
            overlap_.store(true, std::memory_order_release);
        }
    }
    void leave() const noexcept { active_.fetch_sub(1, std::memory_order_acq_rel); }

    bool sleep_for_race_check_;
    std::atomic<bool> open_{false};
    mutable std::atomic<int> active_{0};
    mutable std::atomic<bool> overlap_{false};
    mutable std::mutex mu_;
    std::vector<std::vector<std::uint8_t>> sent_;
    std::vector<std::vector<std::uint8_t>> inbox_;
    std::uint32_t last_ts_sec_ = 0;
    std::array<std::uint8_t, 32> last_cookie_{};
};

int test_p1_02_wss_signed_bind_proof() {
    crypto::Ed25519KeyPair ctrl_id{};
    CHECK(crypto::Ed25519KeyPair::generate(ctrl_id) == LH_OK);
    for (const bool priv : {false, true}) {
        for (const std::string& ticket : priv ? std::vector<std::string>{"tok-123", ""} : std::vector<std::string>{""}) {
            const auto sid = rand_session_id();
            e2ee::SessionContext ctx{sid, "u1", "ctrl-dev", "host-dev", "http://127.0.0.1"};
            transport::TransportConfig cfg{};
            cfg.role = e2ee::Role::Controller;
            cfg.relay = {true, priv, "", 0, "ws://127.0.0.1/relay/v1/ws", {}, {ticket, 0}, {}};
            cfg.relay.wss_tls.allow_insecure_http = true;
            auto mock_ws = std::make_unique<MockRelayWsClient>();
            auto* raw_ws = mock_ws.get();
            transport::TransportSession sess(cfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, ctx, ctrl_id), std::move(mock_ws));
            CHECK(sess.prewarm_wss_relay(500) == LH_OK);
            const auto sent = raw_ws->sent_frames();
            CHECK(sent.size() == 2u);
            wire::Frame init{}, proof{};
            CHECK(wire::decode_frame(sent[0], init) == wire::WireError::Ok);
            CHECK(init.header.type == wire::MessageType::BindInit);
            CHECK(sent[0].size() >= 128u);
            CHECK(init.payload[0] == (priv ? 2u : 1u));
            CHECK(init.payload[1] == static_cast<std::uint8_t>(e2ee::Role::Controller));
            CHECK(wire::decode_frame(sent[1], proof) == wire::WireError::Ok);
            CHECK(proof.header.type == wire::MessageType::BindProof);
            CHECK(proof.header.session_tag == sid);
            const std::size_t expected_len = priv ? (72u + ticket.size() + 96u) : 166u;
            CHECK(proof.payload.size() == expected_len);
            CHECK(proof.payload[0] == (priv ? 2u : 1u));
            CHECK(proof.payload[1] == static_cast<std::uint8_t>(e2ee::Role::Controller));
            CHECK(std::equal(init.payload.begin() + 2, init.payload.begin() + 18, proof.payload.begin() + 2));
            CHECK(read_u32_be_test(proof.payload.data() + 18) == raw_ws->last_ts_sec());
            const auto ck = raw_ws->last_cookie();
            CHECK(std::equal(ck.begin(), ck.end(), proof.payload.begin() + 22));
            if (priv) {
                CHECK(read_u16_be_test(proof.payload.data() + 70) == ticket.size());
                CHECK(std::equal(ticket.begin(), ticket.end(), proof.payload.begin() + 72));
            }
            const std::size_t proof_off = priv ? (72u + ticket.size()) : 70u;
            std::array<std::uint8_t, 32> slot_pk{};
            std::array<std::uint8_t, 64> slot_sig{};
            std::copy_n(proof.payload.begin() + static_cast<std::ptrdiff_t>(proof_off), 32u, slot_pk.begin());
            std::copy_n(proof.payload.begin() + static_cast<std::ptrdiff_t>(proof_off + 32u), 64u, slot_sig.begin());
            std::vector<std::uint8_t> sec_in;
            const std::string_view pk_dom("lh-slot-pk-v1\0", 14u);
            sec_in.insert(sec_in.end(), pk_dom.begin(), pk_dom.end());
            sec_in.insert(sec_in.end(), slot_pk.begin(), slot_pk.end());
            const auto want_sec = sha256_test(sec_in);
            CHECK(std::equal(want_sec.begin(), want_sec.begin() + 16, proof.payload.begin() + 54));
            std::vector<std::uint8_t> sig_in;
            const std::string_view bp_dom("lh-bind-proof-v1\0", 17u);
            sig_in.insert(sig_in.end(), bp_dom.begin(), bp_dom.end());
            sig_in.insert(sig_in.end(), sid.begin(), sid.end());
            sig_in.insert(sig_in.end(), proof.payload.begin(), proof.payload.begin() + 70);
            CHECK(sig_in.size() == 103u);
            CHECK(crypto::ed25519_verify(slot_pk, sig_in, slot_sig));
        }
    }
    return 0;
}

int test_p1_15_ipv6_candidates() {
    std::vector<stun::Endpoint> peers = {
        {"2001:db8::10", 40001u, false},
        {"2001:db8::10", 40001u, true},
        {"fd00::42", 40002u, false},
        {"fe80::1", 40003u, false},
        {"::1", 40004u, false},
        {"::ffff:127.0.0.1", 40005u, false},
    };
    const std::size_t local_count = stun::prioritize_local_candidates(peers);
    CHECK(local_count == 1u);
    CHECK(peers.size() == 5u);
    CHECK(peers[0].ip == "fd00::42" && peers[0].is_ipv6);
    CHECK(peers[1].ip == "2001:db8::10" && peers[1].is_ipv6);
    CHECK(peers[2].ip == "fe80::1" && peers[2].is_ipv6);
    CHECK((peers[3].ip == "::1" && peers[4].ip == "::ffff:127.0.0.1")
          || (peers[3].ip == "::ffff:127.0.0.1" && peers[4].ip == "::1"));
    CHECK(peers[3].is_ipv6 && peers[4].is_ipv6);
    return 0;
}

int test_p1_15_mtu_probes_two_confirm_backoff(std::uint16_t relay_udp_port, const std::string& server_url, const std::string& uid) {
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    crypto::InMemoryKeyStore ctrl_ks;
    crypto::Ed25519KeyPair ctrl_id, host_id;
    CHECK(ctrl_ks.load_or_create_device_identity("ctrl", ctrl_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(host_id) == LH_OK);
    const auto sid = rand_session_id();
    e2ee::SessionContext sctx{sid, uid, "ctrl-dev", "host-dev", server_url};
    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(sctx, ctrl_id.pk);

    transport::TransportConfig ccfg{};
    ccfg.role = e2ee::Role::Controller;
    ccfg.direct_first_window = 100ms;
    ccfg.ping_interval = 100ms;
    ccfg.path_timeout = 350ms;
    ccfg.relay = {true, false, "127.0.0.1", relay_udp_port, "", {}, {}, {}};
    transport::TransportConfig hcfg = ccfg;
    hcfg.role = e2ee::Role::Host;

    transport::TransportSession ctrl_t(ccfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, sctx, ctrl_id));
    transport::TransportSession host_t(hcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, sctx, host_id));
    CHECK(ctrl_t.open_udp() == LH_OK && host_t.open_udp() == LH_OK);
    CHECK(ctrl_t.prewarm_udp_relay() == LH_OK && host_t.prewarm_udp_relay() == LH_OK);
    lh_error_t h_rc = LH_ERR_INTERNAL;
    std::thread ht([&]() { h_rc = host_t.perform_handshake_host(auth, 2000); });
    crypto::TofuResult tofu{};
    CHECK(ctrl_t.perform_handshake_controller(ctrl_ks, tofu, 2000) == LH_OK);
    ht.join();
    CHECK(h_rc == LH_OK);
    CHECK(ctrl_t.active_path() == transport::PathKind::UdpRelay);

    BidirectionalProxy p2p(ctrl_t.local_udp_port(), host_t.local_udp_port());
    CHECK(p2p.start());
    p2p.set_max_bytes(500u);
    ctrl_t.set_p2p_peer("127.0.0.1", p2p.port_for_a());
    host_t.set_p2p_peer("127.0.0.1", p2p.port_for_b());

    std::atomic<bool> stop_host{false};
    std::thread host_th([&]() {
        while (!stop_host.load()) host_t.poll_once(nullptr, 10);
    });
    struct JoinGuard {
        std::atomic<bool>& stop;
        std::thread& th;
        ~JoinGuard() { stop.store(true); if (th.joinable()) th.join(); }
    } jg{stop_host, host_th};

    CHECK(ctrl_t.send_path_challenge(transport::PathKind::P2P) == LH_OK);
    const auto blackhole_end = Clock::now() + 700ms;
    while (Clock::now() < blackhole_end) ctrl_t.poll_once(nullptr, 10);
    CHECK(p2p.a_max_bytes() >= 1173u);
    CHECK(ctrl_t.active_path() == transport::PathKind::UdpRelay);

    // Permit a single 1173B PathResponse; promotion requires 2 consecutive probes.
    p2p.set_max_bytes(0u);
    p2p.set_allow_b_to_a(1);
    CHECK(ctrl_t.send_path_challenge(transport::PathKind::P2P) == LH_OK);
    const auto single_end = Clock::now() + 350ms;
    while (Clock::now() < single_end) ctrl_t.poll_once(nullptr, 10);
    CHECK(p2p.b_max_bytes() >= 1173u);
    CHECK(ctrl_t.active_path() == transport::PathKind::UdpRelay);

    // Open full path: 2 consecutive validated probes promote to P2P.
    p2p.set_allow_b_to_a(-1);
    const auto promote_end = Clock::now() + 3s;
    while (ctrl_t.active_path() != transport::PathKind::P2P && Clock::now() < promote_end) {
        ctrl_t.poll_once(nullptr, 10);
    }
    CHECK(ctrl_t.active_path() == transport::PathKind::P2P);

    // Measure exponential flap backoff after 1st and 2nd P2P timeouts.
    auto measure_flap_backoff = [&]() -> std::chrono::milliseconds {
        p2p.set_drop(true);
        const auto fall_end = Clock::now() + 2s;
        while (ctrl_t.active_path() == transport::PathKind::P2P && Clock::now() < fall_end) {
            ctrl_t.poll_once(nullptr, 10);
        }
        if (ctrl_t.active_path() != transport::PathKind::UdpRelay) return -1ms;
        const auto t_fail = Clock::now();
        p2p.reset_counts();
        const auto probe_end = Clock::now() + 4s;
        while (p2p.a_rx_count() == 0u && Clock::now() < probe_end) {
            ctrl_t.poll_once(nullptr, 10);
        }
        return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t_fail);
    };
    const auto flap1 = measure_flap_backoff();
    CHECK(flap1 >= 700ms);
    p2p.set_drop(false);
    const auto recover_end = Clock::now() + 3s;
    while (ctrl_t.active_path() != transport::PathKind::P2P && Clock::now() < recover_end) {
        ctrl_t.poll_once(nullptr, 10);
    }
    CHECK(ctrl_t.active_path() == transport::PathKind::P2P);
    const auto flap2 = measure_flap_backoff();
    CHECK(flap2 >= 1600ms && flap2 > flap1 + 500ms);
    return 0;
}

int test_p1_15_wss_to_udp_recovery(std::uint16_t relay_udp_port, std::uint16_t relay_http_port, const std::string& server_url, const std::string& uid) {
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    FaultUdpProxy ctrl_proxy(relay_udp_port);
    FaultUdpProxy host_proxy(relay_udp_port);
    CHECK(ctrl_proxy.start() && host_proxy.start());

    crypto::InMemoryKeyStore ctrl_ks;
    crypto::Ed25519KeyPair ctrl_id, host_id;
    CHECK(ctrl_ks.load_or_create_device_identity("ctrl", ctrl_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(host_id) == LH_OK);
    const auto sid = rand_session_id();
    e2ee::SessionContext sctx{sid, uid, "ctrl-dev", "host-dev", server_url};
    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(sctx, ctrl_id.pk);
    const std::string wss_url = "ws://127.0.0.1:" + std::to_string(relay_http_port) + "/relay/v1/ws";
    net::TlsOptions wtls{};
    wtls.allow_insecure_http = true;
    transport::TransportConfig ccfg{};
    ccfg.role = e2ee::Role::Controller;
    ccfg.direct_first_window = 100ms;
    ccfg.ping_interval = 100ms;
    ccfg.path_timeout = 350ms;
    ccfg.relay = {true, false, "127.0.0.1", ctrl_proxy.port(), wss_url, wtls, {}, {}};
    transport::TransportConfig hcfg = ccfg;
    hcfg.role = e2ee::Role::Host;
    hcfg.relay.udp_port = host_proxy.port();

    transport::TransportSession ctrl_t(ccfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, sctx, ctrl_id));
    transport::TransportSession host_t(hcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, sctx, host_id));
    CHECK(ctrl_t.open_udp() == LH_OK && host_t.open_udp() == LH_OK);
    CHECK(ctrl_t.prewarm_udp_relay() == LH_OK && host_t.prewarm_udp_relay() == LH_OK);
    lh_error_t h_rc = LH_ERR_INTERNAL;
    std::thread ht([&]() { h_rc = host_t.perform_handshake_host(auth, 2000); });
    crypto::TofuResult tofu{};
    CHECK(ctrl_t.perform_handshake_controller(ctrl_ks, tofu, 2000) == LH_OK);
    ht.join();
    CHECK(h_rc == LH_OK);

    ctrl_proxy.set_drop(true);
    host_proxy.set_drop(true);
    const auto wss_end = Clock::now() + 5s;
    while ((ctrl_t.active_path() != transport::PathKind::WssRelay || host_t.active_path() != transport::PathKind::WssRelay)
           && Clock::now() < wss_end) {
        ctrl_t.poll_once(nullptr, 15);
        host_t.poll_once(nullptr, 15);
    }
    CHECK(ctrl_t.active_path() == transport::PathKind::WssRelay && host_t.active_path() == transport::PathKind::WssRelay);

    // Restore UDP relay: both sides must automatically recover off WssRelay back to UdpRelay.
    ctrl_proxy.set_drop(false);
    host_proxy.set_drop(false);
    const auto udp_end = Clock::now() + 10s;
    while ((ctrl_t.active_path() != transport::PathKind::UdpRelay || host_t.active_path() != transport::PathKind::UdpRelay)
           && Clock::now() < udp_end) {
        ctrl_t.poll_once(nullptr, 15);
        host_t.poll_once(nullptr, 15);
    }
    if (ctrl_t.active_path() != transport::PathKind::UdpRelay || host_t.active_path() != transport::PathKind::UdpRelay) {
        const auto cs = ctrl_t.stats();
        const auto hs = host_t.stats();
        std::fprintf(stderr, "diag wss_to_udp: ctrl=%d (rx=%llu tx_u=%llu tx_w=%llu) host=%d (rx=%llu tx_u=%llu tx_w=%llu)\n",
            static_cast<int>(ctrl_t.active_path()),
            static_cast<unsigned long long>(cs.rx_frames),
            static_cast<unsigned long long>(cs.tx_frames_udp_relay),
            static_cast<unsigned long long>(cs.tx_frames_wss_relay),
            static_cast<int>(host_t.active_path()),
            static_cast<unsigned long long>(hs.rx_frames),
            static_cast<unsigned long long>(hs.tx_frames_udp_relay),
            static_cast<unsigned long long>(hs.tx_frames_wss_relay));
    }
    CHECK(ctrl_t.active_path() == transport::PathKind::UdpRelay && host_t.active_path() == transport::PathKind::UdpRelay);
    return 0;
}

int test_p1_15_ticket_clock_skew_no_storm(
    control::ControlClient& ctrl_client,
    std::uint16_t relay_udp_port,
    const std::string& server_url,
    const crypto::Ed25519KeyPair& ctrl_id,
    const crypto::Ed25519KeyPair& host_id
) {
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    crypto::InMemoryKeyStore ctrl_ks;
    const auto sid = rand_session_id();
    e2ee::SessionContext sctx{sid, ctrl_client.current_user_id(), "ctrl-dev", "host-dev", server_url};
    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(sctx, ctrl_id.pk);
    auto issue_skewed = [&](const char* caller, const char* peer, const char* role) -> transport::RelayTicket {
        control::RelayTicket t{};
        if (ctrl_client.issue_relay_ticket("r1", crypto::bytes_to_hex(sid), caller, peer, role, t) != LH_OK) return {};
        const auto skewed_exp = std::chrono::duration_cast<std::chrono::milliseconds>(
            (std::chrono::system_clock::now() - 65s).time_since_epoch()).count();
        return {t.ticket, skewed_exp};
    };

    std::atomic<int> renew_calls{0};
    const auto skewed_ctrl = issue_skewed("ctrl-dev", "host-dev", "controller");
    CHECK(!skewed_ctrl.value.empty());
    transport::TransportConfig ccfg{};
    ccfg.role = e2ee::Role::Controller;
    ccfg.direct_first_window = 50ms;
    ccfg.ping_interval = 100ms;
    ccfg.path_timeout = 350ms;
    ccfg.relay = {true, true, "127.0.0.1", relay_udp_port, "", {}, {}, {}};
    ccfg.relay.renew_ticket = [&]() {
        renew_calls.fetch_add(1);
        return std::async(std::launch::async, [skewed_ctrl]() { return skewed_ctrl; });
    };
    transport::TransportConfig hcfg = ccfg;
    hcfg.role = e2ee::Role::Host;
    hcfg.relay.ticket = issue_skewed("host-dev", "ctrl-dev", "host");
    hcfg.relay.renew_ticket = {};

    transport::TransportSession ctrl_t(ccfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, sctx, ctrl_id));
    transport::TransportSession host_t(hcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, sctx, host_id));
    CHECK(ctrl_t.open_udp() == LH_OK && host_t.open_udp() == LH_OK);
    // Host has non-empty skewed ticket: must attempt bind at least once and succeed.
    CHECK(host_t.prewarm_udp_relay() == LH_OK);
    // Controller starts with empty ticket and gets a skewed ticket from renewal: must install it, bind, and not storm.
    ctrl_t.set_p2p_peer("127.0.0.1", host_t.local_udp_port());
    host_t.set_p2p_peer("127.0.0.1", ctrl_t.local_udp_port());
    lh_error_t h_rc = LH_ERR_INTERNAL;
    std::thread ht([&]() { h_rc = host_t.perform_handshake_host(auth, 2000); });
    crypto::TofuResult tofu{};
    CHECK(ctrl_t.perform_handshake_controller(ctrl_ks, tofu, 2000) == LH_OK);
    ht.join();
    CHECK(h_rc == LH_OK);
    ctrl_t.clear_p2p_peer();
    host_t.clear_p2p_peer();
    const auto end = Clock::now() + 4500ms;
    while (Clock::now() < end) {
        ctrl_t.poll_once(nullptr, 15);
        host_t.poll_once(nullptr, 15);
    }
    CHECK(ctrl_t.active_path() == transport::PathKind::UdpRelay);
    CHECK(renew_calls.load() == 1);
    return 0;
}

int test_p1_15_wss_concurrency_no_overlap() {
    crypto::InMemoryKeyStore ctrl_ks;
    crypto::Ed25519KeyPair ctrl_id, host_id;
    CHECK(ctrl_ks.load_or_create_device_identity("ctrl", ctrl_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(host_id) == LH_OK);
    const auto sid = rand_session_id();
    e2ee::SessionContext ctx{sid, "u1", "ctrl-dev", "host-dev", "http://127.0.0.1"};
    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(ctx, ctrl_id.pk);
    auto ctrl_e2ee = std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, ctx, ctrl_id);
    e2ee::E2eeSession host_e2ee(e2ee::Role::Host, ctx, host_id);
    std::vector<std::uint8_t> m1, m2, ready;
    crypto::TofuResult tofu{};
    CHECK(ctrl_e2ee->create_handshake_msg1(m1) == LH_OK);
    CHECK(host_e2ee.accept_handshake_msg1_and_create_msg2(m1, auth, m2) == LH_OK);
    CHECK(ctrl_e2ee->process_handshake_msg2(m2, ctrl_ks, tofu, ready) == LH_OK);

    transport::TransportConfig cfg{};
    cfg.role = e2ee::Role::Controller;
    cfg.path_timeout = std::chrono::milliseconds(50);
    cfg.relay = {true, false, "", 0, "ws://127.0.0.1/relay/v1/ws", {}, {}, {}};
    cfg.relay.wss_tls.allow_insecure_http = true;
    auto mock_ws = std::make_unique<MockRelayWsClient>(true);
    auto* raw_ws = mock_ws.get();
    transport::TransportSession sess(cfg, std::move(ctrl_e2ee), std::move(mock_ws));
    CHECK(sess.prewarm_wss_relay(500) == LH_OK);

    std::atomic<bool> stop{false};
    std::thread sender([&]() {
        while (!stop.load()) (void)sess.send_raw_on_path(transport::PathKind::WssRelay, ready);
    });
    for (int i = 0; i < 15; ++i) sess.poll_once(nullptr, 5);
    stop.store(true);
    sender.join();
    sess.close();
    CHECK(!raw_ws->had_overlap());
    return 0;
}

int test_p2_10_stun_source_validation(std::uint16_t relay_udp_port, const std::string& server_url) {
    transport::UdpSocket relay_proxy, spoofer;
    CHECK(relay_proxy.bind_any(0) == LH_OK && spoofer.bind_any(0) == LH_OK);
    // Forward client<->relay cleanly with saved client port while spoofer races ahead with a fake XOR-MAPPED-ADDRESS.
    std::atomic<bool> stop{false};
    std::atomic<std::uint16_t> client_port{0};
    std::thread proxy_th([&]() {
        std::uint8_t buf[2048];
        while (!stop.load()) {
            std::string sip;
            std::uint16_t sport = 0;
            const int n = relay_proxy.recv_from(buf, sizeof(buf), sip, sport, 20);
            if (n <= 0) continue;
            if (sport == relay_udp_port) {
                const auto cp = client_port.load();
                if (cp > 0u) (void)relay_proxy.send_to("127.0.0.1", cp, {buf, static_cast<std::size_t>(n)});
            } else if (n >= 20) {
                client_port.store(sport);
                std::uint8_t fake[32]{};
                fake[0] = 0x01u; fake[1] = 0x01u; fake[2] = 0x00u; fake[3] = 12u;
                std::copy_n(buf + 4, 16u, fake + 4);
                fake[20] = 0x00u; fake[21] = 0x20u; fake[22] = 0x00u; fake[23] = 8u;
                fake[25] = 0x01u;
                const std::uint16_t xp = static_cast<std::uint16_t>(9999u ^ 0x2112u);
                fake[26] = static_cast<std::uint8_t>(xp >> 8);
                fake[27] = static_cast<std::uint8_t>(xp & 0xFFu);
                const std::uint8_t fake_ip[4] = {198u, 51u, 100u, 99u};
                const std::uint8_t cookie[4] = {0x21u, 0x12u, 0xA4u, 0x42u};
                for (int i = 0; i < 4; ++i) fake[28 + i] = static_cast<std::uint8_t>(fake_ip[i] ^ cookie[i]);
                (void)spoofer.send_to("127.0.0.1", sport, fake);
                std::this_thread::sleep_for(std::chrono::milliseconds(80));
                (void)relay_proxy.send_to("127.0.0.1", relay_udp_port, {buf, static_cast<std::size_t>(n)});
            }
        }
    });
    crypto::Ed25519KeyPair id{};
    CHECK(crypto::Ed25519KeyPair::generate(id) == LH_OK);
    e2ee::SessionContext ctx{rand_session_id(), "u1", "ctrl-dev", "host-dev", server_url};
    transport::TransportConfig cfg{};
    cfg.relay = {true, false, "127.0.0.1", relay_proxy.local_port(), "", {}, {}, {}};
    transport::TransportSession sess(cfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, ctx, id));
    CHECK(sess.open_udp() == LH_OK);
    stun::Endpoint mapped{};
    const auto rc = sess.discover_stun_endpoint(mapped, 1000);
    stop.store(true);
    proxy_th.join();
    CHECK(rc == LH_OK);
    CHECK(mapped.ip != "198.51.100.99");
    CHECK(mapped.port == relay_proxy.local_port());
    return 0;
}

int test_p2_10_host_preserves_initial_data_frame(const std::string& server_url) {
    crypto::InMemoryKeyStore ctrl_ks;
    crypto::Ed25519KeyPair ctrl_id, host_id;
    CHECK(ctrl_ks.load_or_create_device_identity("ctrl", ctrl_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(host_id) == LH_OK);
    e2ee::SessionContext ctx{rand_session_id(), "u1", "ctrl-dev", "host-dev", server_url};
    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(ctx, ctrl_id.pk);
    transport::TransportConfig cfg{};
    cfg.role = e2ee::Role::Host;
    transport::TransportSession host(cfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, ctx, host_id));
    CHECK(host.open_udp() == LH_OK);
    transport::UdpSocket sock;
    CHECK(sock.bind_any(0) == LH_OK);
    e2ee::E2eeSession ctrl(e2ee::Role::Controller, ctx, ctrl_id);
    std::vector<std::uint8_t> hello, ready, first_data;
    CHECK(ctrl.create_handshake_msg1(hello) == LH_OK);
    auto fut = std::async(std::launch::async, [&]() { return host.perform_handshake_host(auth, 1000); });
    CHECK(sock.send_to("127.0.0.1", host.local_udp_port(), hello) == LH_OK);
    std::uint8_t reply[2048];
    std::string ip;
    std::uint16_t port = 0;
    const int n = sock.recv_from(reply, sizeof(reply), ip, port, 1000);
    CHECK(n > 0);
    crypto::TofuResult tofu{};
    CHECK(ctrl.process_handshake_msg2({reply, static_cast<std::size_t>(n)}, ctrl_ks, tofu, ready) == LH_OK);
    // Drop SessionReady intentionally and send an encrypted business frame as the unlocking packet.
    CHECK(ctrl.encrypt_inner(e2ee::kInnerAppData, bytes_of("first-frame-0"), first_data) == LH_OK);
    CHECK(sock.send_to(ip, port, first_data) == LH_OK);
    CHECK(fut.get() == LH_OK);
    bool got = false;
    host.poll_once([&](const e2ee::DecryptedFrame& f, transport::PathKind) {
        if (f.inner_type == e2ee::kInnerAppData && f.payload == bytes_of("first-frame-0")) got = true;
    }, 20);
    CHECK(got);
    return 0;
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

    CHECK(spawn_binary(relay_bin, {"serve", "--config", relay_cfg_path.string()}, relay_proc));
    CHECK(wait_for_http_health("http://127.0.0.1:" + std::to_string(relay_http_port) + "/healthz"));
    {
        int reg_fails = 0;
        const auto uid = ctrl_client.current_user_id();
        auto run_reg = [&](const char* name, int rc) {
            if (rc != 0) {
                std::fprintf(stderr, "REGRESSION FAILED: %s\n", name);
                ++reg_fails;
            } else {
                std::fprintf(stderr, "REGRESSION PASSED: %s\n", name);
            }
        };
        run_reg("p1_02_wss_signed_bind_proof", test_p1_02_wss_signed_bind_proof());
        run_reg("p1_15_ipv6_candidates", test_p1_15_ipv6_candidates());
        run_reg("p1_15_mtu_probes_two_confirm_backoff", test_p1_15_mtu_probes_two_confirm_backoff(relay_udp_port, server_url, uid));
        run_reg("p1_15_wss_to_udp_recovery", test_p1_15_wss_to_udp_recovery(relay_udp_port, relay_http_port, server_url, uid));
        run_reg("p1_15_ticket_clock_skew_no_storm", test_p1_15_ticket_clock_skew_no_storm(ctrl_client, relay_udp_port, server_url, ctrl_id, host_id));
        run_reg("p1_15_wss_concurrency_no_overlap", test_p1_15_wss_concurrency_no_overlap());
        run_reg("p2_10_stun_source_validation", test_p2_10_stun_source_validation(relay_udp_port, server_url));
        run_reg("p2_10_host_preserves_initial_data_frame", test_p2_10_host_preserves_initial_data_frame(server_url));
        CHECK(reg_fails == 0);
    }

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
