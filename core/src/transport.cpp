#include "lighthop/transport.hpp"
#include "lighthop/crypto.hpp"
#include "lighthop/wire.hpp"

#include <algorithm>
#include <cstring>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace lighthop::transport {

namespace {

constexpr std::uint8_t kAckBadTicket = 2u;
constexpr auto kRebindInterval = std::chrono::seconds(2);

bool ticket_needs_renewal(const RelayTicket& ticket) {
    const auto deadline = std::chrono::system_clock::now() + kRebindInterval;
    return ticket.value.empty() || ticket.exp_ms <= std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline.time_since_epoch()).count();
}

std::uint64_t steady_now_us() noexcept {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

void write_u16_be(std::uint8_t* dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_u32_be(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_u64_be(std::uint8_t* dst, std::uint64_t v) noexcept {
    for (int i = 7; i >= 0; --i) {
        dst[i] = static_cast<std::uint8_t>(v & 0xFFu);
        v >>= 8;
    }
}

std::uint32_t read_u32_be(const std::uint8_t* src) noexcept {
    return (static_cast<std::uint32_t>(src[0]) << 24)
        | (static_cast<std::uint32_t>(src[1]) << 16)
        | (static_cast<std::uint32_t>(src[2]) << 8)
        | static_cast<std::uint32_t>(src[3]);
}

std::uint64_t read_u64_be(const std::uint8_t* src) noexcept {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | static_cast<std::uint64_t>(src[i]);
    }
    return v;
}

std::string resolve_ip(const std::string& host) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) {
        return host;
    }
    const addrinfo* chosen = nullptr;
    for (const auto* p = res; p != nullptr; p = p->ai_next) {
        if (p->ai_family == AF_INET) {
            chosen = p;
            break;
        }
        if (chosen == nullptr && p->ai_family == AF_INET6) {
            chosen = p;
        }
    }
    std::string result = host;
    if (chosen != nullptr) {
        char buf[INET6_ADDRSTRLEN]{};
        if (chosen->ai_family == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(chosen->ai_addr);
            if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr) result = buf;
        } else if (chosen->ai_family == AF_INET6) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(chosen->ai_addr);
            if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != nullptr) result = buf;
        }
    }
    ::freeaddrinfo(res);
    return result;
}

int path_priority(PathKind k) noexcept {
    switch (k) {
        case PathKind::P2P: return 3;
        case PathKind::UdpRelay: return 2;
        case PathKind::WssRelay: return 1;
        default: return 0;
    }
}

void tune_udp_buffers(std::intptr_t fd) noexcept {
    const int buf_bytes = 1024 * 1024;
#ifdef _WIN32
    const auto s = static_cast<SOCKET>(fd);
    (void)::setsockopt(s, SOL_SOCKET, SO_RCVBUF, reinterpret_cast<const char*>(&buf_bytes), sizeof(buf_bytes));
    (void)::setsockopt(s, SOL_SOCKET, SO_SNDBUF, reinterpret_cast<const char*>(&buf_bytes), sizeof(buf_bytes));
#else
    const int s = static_cast<int>(fd);
    (void)::setsockopt(s, SOL_SOCKET, SO_RCVBUF, &buf_bytes, sizeof(buf_bytes));
    (void)::setsockopt(s, SOL_SOCKET, SO_SNDBUF, &buf_bytes, sizeof(buf_bytes));
#endif
}

}

const char* path_kind_name(PathKind kind) noexcept {
    switch (kind) {
        case PathKind::P2P: return "P2P 直连";
        case PathKind::UdpRelay: return "UDP Relay";
        case PathKind::WssRelay: return "WSS Relay";
        default: return "未连接";
    }
}

UdpSocket::UdpSocket() = default;

UdpSocket::~UdpSocket() {
    close();
}

std::uint16_t UdpSocket::local_port() const noexcept {
    std::lock_guard<std::mutex> lock(sock_mu_);
    return port_;
}

bool UdpSocket::is_open() const noexcept {
    std::lock_guard<std::mutex> lock(sock_mu_);
    return open_;
}

lh_error_t UdpSocket::bind_any(std::uint16_t port) {
    close();
#ifdef _WIN32
    WSADATA wsa{};
    (void)::WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET s = ::socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    bool is_v6 = false;
    std::uint16_t bound_port = 0;
    if (s != INVALID_SOCKET) {
        DWORD v6only = 0;
        (void)::setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only));
        sockaddr_in6 addr6{};
        addr6.sin6_family = AF_INET6;
        addr6.sin6_addr = in6addr_any;
        addr6.sin6_port = htons(port);
        if (::bind(s, reinterpret_cast<const sockaddr*>(&addr6), sizeof(addr6)) == 0) {
            int len = sizeof(addr6);
            if (::getsockname(s, reinterpret_cast<sockaddr*>(&addr6), &len) == 0) {
                is_v6 = true;
                bound_port = ntohs(addr6.sin6_port);
            } else {
                ::closesocket(s);
                s = INVALID_SOCKET;
            }
        } else {
            ::closesocket(s);
            s = INVALID_SOCKET;
        }
    }
    if (s == INVALID_SOCKET) {
        s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) return LH_ERR_IO;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        addr.sin_port = htons(port);
        if (::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::closesocket(s);
            return LH_ERR_IO;
        }
        int len = sizeof(addr);
        if (::getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            ::closesocket(s);
            return LH_ERR_IO;
        }
        bound_port = ntohs(addr.sin_port);
    }
    u_long nonblock = 1;
    (void)::ioctlsocket(s, FIONBIO, &nonblock);
    tune_udp_buffers(static_cast<std::intptr_t>(s));
    std::lock_guard<std::mutex> lock(sock_mu_);
    fd_ = static_cast<std::intptr_t>(s);
    port_ = bound_port;
    is_ipv6_ = is_v6;
    open_ = true;
    return LH_OK;
#else
    int s = ::socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    bool is_v6 = false;
    std::uint16_t bound_port = 0;
    if (s >= 0) {
        (void)::fcntl(s, F_SETFD, FD_CLOEXEC);
        int v6only = 0;
        (void)::setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        sockaddr_in6 addr6{};
        addr6.sin6_family = AF_INET6;
        addr6.sin6_addr = in6addr_any;
        addr6.sin6_port = htons(port);
        if (::bind(s, reinterpret_cast<const sockaddr*>(&addr6), sizeof(addr6)) == 0) {
            socklen_t len = sizeof(addr6);
            if (::getsockname(s, reinterpret_cast<sockaddr*>(&addr6), &len) == 0) {
                is_v6 = true;
                bound_port = ntohs(addr6.sin6_port);
            } else {
                ::close(s);
                s = -1;
            }
        } else {
            ::close(s);
            s = -1;
        }
    }
    if (s < 0) {
        s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s < 0) return LH_ERR_IO;
        (void)::fcntl(s, F_SETFD, FD_CLOEXEC);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        addr.sin_port = htons(port);
        if (::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(s);
            return LH_ERR_IO;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            ::close(s);
            return LH_ERR_IO;
        }
        bound_port = ntohs(addr.sin_port);
    }
    const int flags = ::fcntl(s, F_GETFL, 0);
    if (flags >= 0) (void)::fcntl(s, F_SETFL, flags | O_NONBLOCK);
    tune_udp_buffers(static_cast<std::intptr_t>(s));
    std::lock_guard<std::mutex> lock(sock_mu_);
    fd_ = static_cast<std::intptr_t>(s);
    port_ = bound_port;
    is_ipv6_ = is_v6;
    open_ = true;
    return LH_OK;
#endif
}

lh_error_t UdpSocket::send_to(const std::string& ip, std::uint16_t port, std::span<const std::uint8_t> data) {
    if (ip.empty() || port == 0u) return LH_ERR_IO;
    std::intptr_t fd = -1;
    bool is_v6 = false;
    {
        std::lock_guard<std::mutex> lock(sock_mu_);
        if (!open_) return LH_ERR_IO;
        fd = fd_;
        is_v6 = is_ipv6_;
    }
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    if (is_v6) {
        auto* dst6 = reinterpret_cast<sockaddr_in6*>(&ss);
        dst6->sin6_family = AF_INET6;
        dst6->sin6_port = htons(port);
        if (::inet_pton(AF_INET6, ip.c_str(), &dst6->sin6_addr) != 1) {
            in_addr v4{};
            if (::inet_pton(AF_INET, ip.c_str(), &v4) != 1) return LH_ERR_INVALID_ARG;
            std::uint8_t* raw = dst6->sin6_addr.s6_addr;
            std::memset(raw, 0, 10);
            raw[10] = 0xFFu;
            raw[11] = 0xFFu;
            std::memcpy(raw + 12, &v4.s_addr, 4);
        }
        ss_len = sizeof(sockaddr_in6);
    } else {
        auto* dst = reinterpret_cast<sockaddr_in*>(&ss);
        dst->sin_family = AF_INET;
        dst->sin_port = htons(port);
        if (::inet_pton(AF_INET, ip.c_str(), &dst->sin_addr) != 1) return LH_ERR_INVALID_ARG;
        ss_len = sizeof(sockaddr_in);
    }
#ifdef _WIN32
    const int n = ::sendto(static_cast<SOCKET>(fd), reinterpret_cast<const char*>(data.data()),
        static_cast<int>(data.size()), 0, reinterpret_cast<const sockaddr*>(&ss), static_cast<int>(ss_len));
    return (n == static_cast<int>(data.size())) ? LH_OK : LH_ERR_IO;
#else
    const ssize_t n = ::sendto(static_cast<int>(fd), data.data(), data.size(), 0,
        reinterpret_cast<const sockaddr*>(&ss), ss_len);
    return (n == static_cast<ssize_t>(data.size())) ? LH_OK : LH_ERR_IO;
#endif
}

int UdpSocket::recv_from(std::uint8_t* buf, std::size_t cap, std::string& out_ip, std::uint16_t& out_port, int timeout_ms) {
    std::intptr_t fd = -1;
    {
        std::lock_guard<std::mutex> lock(sock_mu_);
        if (!open_) return -1;
        fd = fd_;
    }
#ifdef _WIN32
    WSAPOLLFD pfd{static_cast<SOCKET>(fd), POLLRDNORM, 0};
    const int pr = ::WSAPoll(&pfd, 1, timeout_ms);
    if (pr <= 0) return pr;
    sockaddr_storage src{};
    int src_len = sizeof(src);
    const int n = ::recvfrom(static_cast<SOCKET>(fd), reinterpret_cast<char*>(buf), static_cast<int>(cap), 0,
        reinterpret_cast<sockaddr*>(&src), &src_len);
#else
    struct pollfd pfd{static_cast<int>(fd), POLLIN, 0};
    const int pr = ::poll(&pfd, 1, timeout_ms);
    if (pr <= 0) return pr;
    sockaddr_storage src{};
    socklen_t src_len = sizeof(src);
    const ssize_t n = ::recvfrom(static_cast<int>(fd), buf, cap, 0,
        reinterpret_cast<sockaddr*>(&src), &src_len);
#endif
    if (n <= 0) return 0;
    if (src.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&src);
        char text[INET_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET, &sin->sin_addr, text, sizeof(text)) != nullptr) out_ip = text;
        out_port = ntohs(sin->sin_port);
    } else if (src.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&src);
        char text[INET6_ADDRSTRLEN]{};
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            in_addr v4{};
            std::memcpy(&v4.s_addr, sin6->sin6_addr.s6_addr + 12, 4);
            if (::inet_ntop(AF_INET, &v4, text, sizeof(text)) != nullptr) out_ip = text;
        } else {
            if (::inet_ntop(AF_INET6, &sin6->sin6_addr, text, sizeof(text)) != nullptr) out_ip = text;
        }
        out_port = ntohs(sin6->sin6_port);
    }
    return static_cast<int>(n);
}

void UdpSocket::close() noexcept {
    std::intptr_t fd = -1;
    {
        std::lock_guard<std::mutex> lock(sock_mu_);
        if (!open_) return;
        fd = fd_;
        fd_ = -1;
        port_ = 0;
        is_ipv6_ = false;
        open_ = false;
    }
#ifdef _WIN32
    ::closesocket(static_cast<SOCKET>(fd));
#else
    ::close(static_cast<int>(fd));
#endif
}

std::vector<std::uint8_t> build_bind_init_frame(
    const std::array<std::uint8_t, 16>& session_id,
    bool private_mode,
    e2ee::Role role,
    const std::array<std::uint8_t, 16>& nonce
) {
    wire::Frame f{};
    f.header.type = wire::MessageType::BindInit;
    f.header.session_tag = session_id;
    f.payload.assign(96u, 0u);
    f.payload[0] = private_mode ? 2u : 1u;
    f.payload[1] = static_cast<std::uint8_t>(role);
    std::copy(nonce.begin(), nonce.end(), f.payload.begin() + 2);
    std::vector<std::uint8_t> out;
    (void)wire::encode_frame(f, out);
    return out;
}

std::vector<std::uint8_t> build_bind_proof_frame(
    const std::array<std::uint8_t, 16>& session_id,
    bool private_mode,
    e2ee::Role role,
    const std::array<std::uint8_t, 16>& nonce,
    std::uint32_t ts_sec,
    std::span<const std::uint8_t, 32> cookie,
    const std::array<std::uint8_t, 16>& slot_secret,
    std::string_view ticket
) {
    wire::Frame f{};
    f.header.type = wire::MessageType::BindProof;
    f.header.session_tag = session_id;
    f.payload.assign(70u, 0u);
    f.payload[0] = private_mode ? 2u : 1u;
    f.payload[1] = static_cast<std::uint8_t>(role);
    std::copy(nonce.begin(), nonce.end(), f.payload.begin() + 2);
    write_u32_be(f.payload.data() + 18, ts_sec);
    std::copy(cookie.begin(), cookie.end(), f.payload.begin() + 22);
    std::copy(slot_secret.begin(), slot_secret.end(), f.payload.begin() + 54);
    if (private_mode) {
        std::uint8_t len_buf[2];
        write_u16_be(len_buf, static_cast<std::uint16_t>(ticket.size()));
        f.payload.push_back(len_buf[0]);
        f.payload.push_back(len_buf[1]);
        f.payload.insert(f.payload.end(), ticket.begin(), ticket.end());
    }
    std::vector<std::uint8_t> out;
    (void)wire::encode_frame(f, out);
    return out;
}

TransportSession::TransportSession(
    TransportConfig cfg,
    std::unique_ptr<e2ee::E2eeSession> e2ee,
    std::unique_ptr<net::IWsClient> wss_client
)
    : cfg_(std::move(cfg)), e2ee_(std::move(e2ee)), wss_(std::move(wss_client)) {
    bool all_zero = true;
    for (auto b : cfg_.relay.slot_secret) {
        if (b != 0u) { all_zero = false; break; }
    }
    if (all_zero) {
        (void)crypto::random_bytes(cfg_.relay.slot_secret.data(), cfg_.relay.slot_secret.size());
    }
    if (!cfg_.relay.udp_host.empty()) {
        relay_resolved_ip_ = resolve_ip(cfg_.relay.udp_host);
    }
}

TransportSession::~TransportSession() {
    close();
}

lh_error_t TransportSession::open_udp(std::uint16_t port) {
    return udp_.bind_any(port);
}

void TransportSession::set_p2p_peer(std::string ip, std::uint16_t port) {
    std::lock_guard<std::mutex> lock(mu_);
    p2p_candidates_.clear();
    if (!ip.empty() && port > 0u) {
        p2p_candidates_.push_back({std::move(ip), port, false});
    }
    local_count_ = 0;
    next_candidate_ = 0;
    next_direct_probe_ = {};
    direct_challenges_.clear();
}

void TransportSession::add_p2p_candidates(std::vector<stun::Endpoint> peers) {
    if (peers.empty()) return;
    std::lock_guard<std::mutex> lock(mu_);
    peers.insert(peers.end(), p2p_candidates_.begin(), p2p_candidates_.end());
    const std::size_t local = stun::prioritize_local_candidates(peers);
    constexpr std::size_t kMaxCandidates = 16;
    if (peers.size() > kMaxCandidates) peers.resize(kMaxCandidates);
    p2p_candidates_ = std::move(peers);
    local_count_ = std::min(local, p2p_candidates_.size());
    next_candidate_ = 0;
    next_direct_probe_ = {};
}

void TransportSession::clear_p2p_peer() {
    std::lock_guard<std::mutex> lock(mu_);
    p2p_candidates_.clear();
    local_count_ = 0;
    next_candidate_ = 0;
    direct_challenges_.clear();
    p2p_active_ip_.clear();
    p2p_active_port_ = 0;
}

void TransportSession::set_on_path_changed(std::function<void(PathKind)> cb) {
    std::lock_guard<std::mutex> lock(mu_);
    on_path_changed_ = std::move(cb);
}

TransportStats TransportSession::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    return TransportStats{
        active_path_,
        rtt_us_,
        tx_p2p_,
        tx_udp_relay_,
        tx_wss_relay_,
        rx_frames_,
        ignored_spoofs_,
        path_switches_,
    };
}

PathKind TransportSession::active_path() const {
    std::lock_guard<std::mutex> lock(mu_);
    return active_path_;
}

bool TransportSession::is_ready() const noexcept {
    return e2ee_ && e2ee_->is_ready();
}

void TransportSession::close() noexcept {
    closed_.store(true, std::memory_order_release);
    if (ticket_renewal_.valid()) ticket_renewal_.wait();
    if (wss_rebind_.valid()) wss_rebind_.wait();
    if (wss_) wss_->close();
    udp_.close();
    if (e2ee_) e2ee_->wipe();
}

lh_error_t TransportSession::discover_stun_endpoint(stun::Endpoint& out_mapped, int timeout_ms) {
    if (!udp_.is_open() || relay_resolved_ip_.empty() || cfg_.relay.udp_port == 0u) {
        return LH_ERR_INVALID_STATE;
    }
    std::array<std::uint8_t, 12> tx_id{};
    (void)crypto::random_bytes(tx_id.data(), tx_id.size());
    const auto req = stun::build_binding_request(tx_id);
    if (udp_.send_to(relay_resolved_ip_, cfg_.relay.udp_port, req) != LH_OK) return LH_ERR_IO;

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::uint8_t buf[2048];
    while (std::chrono::steady_clock::now() < deadline && !closed_.load(std::memory_order_acquire)) {
        std::string sip;
        std::uint16_t sport = 0;
        const int n = udp_.recv_from(buf, sizeof(buf), sip, sport, 50);
        if (n <= 0) continue;
        if (stun::parse_binding_response(std::span<const std::uint8_t>(buf, static_cast<std::size_t>(n)), tx_id, out_mapped)) {
            return LH_OK;
        }
    }
    return LH_ERR_TIMEOUT;
}

lh_error_t TransportSession::start_udp_bind(UdpBind& bind) {
    if (!cfg_.relay.enabled || relay_resolved_ip_.empty() || cfg_.relay.udp_port == 0u || !udp_.is_open()) {
        return LH_ERR_INVALID_STATE;
    }
    (void)crypto::random_bytes(bind.nonce.data(), bind.nonce.size());
    const auto init = build_bind_init_frame(e2ee_->context().session_id, cfg_.relay.private_mode, cfg_.role, bind.nonce);
    return udp_.send_to(relay_resolved_ip_, cfg_.relay.udp_port, init);
}

std::optional<lh_error_t> TransportSession::handle_udp_bind_reply(UdpBind& bind, std::span<const std::uint8_t> raw) {
    wire::Frame frame{};
    if (wire::decode_frame(raw, frame) != wire::WireError::Ok || frame.header.session_tag != e2ee_->context().session_id
        || frame.payload.size() < 2u || frame.payload[1] != static_cast<std::uint8_t>(cfg_.role)) return std::nullopt;
    if (frame.header.type == wire::MessageType::BindCookie && frame.payload.size() == 54u && !bind.proof_sent
        && std::equal(bind.nonce.begin(), bind.nonce.end(), frame.payload.begin() + 2)) {
        std::string ticket_val;
        {
            std::lock_guard<std::mutex> lock(mu_);
            ticket_val = cfg_.relay.ticket.value;
        }
        const auto proof = build_bind_proof_frame(
            e2ee_->context().session_id, cfg_.relay.private_mode, cfg_.role, bind.nonce,
            read_u32_be(frame.payload.data() + 18), std::span<const std::uint8_t, 32>(frame.payload.data() + 22, 32u),
            cfg_.relay.slot_secret, ticket_val);
        if (udp_.send_to(relay_resolved_ip_, cfg_.relay.udp_port, proof) != LH_OK) return LH_ERR_IO;
        bind.proof_sent = true;
    } else if (frame.header.type == wire::MessageType::BindAck) {
        if (bind.proof_sent && cfg_.relay.private_mode && frame.payload[0] == kAckBadTicket) {
            std::lock_guard<std::mutex> lock(mu_);
            cfg_.relay.ticket = {};
        }
        if (frame.payload[0] != 0u) return LH_ERR_AUTH_FAILED;
        if (bind.proof_sent) return LH_OK;
    }
    return std::nullopt;
}

lh_error_t TransportSession::prewarm_udp_relay(int timeout_ms) {
    UdpBind bind;
    const auto rc = start_udp_bind(bind);
    if (rc != LH_OK) return rc;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::uint8_t buf[2048];
    while (std::chrono::steady_clock::now() < deadline && !closed_.load(std::memory_order_acquire)) {
        std::string sip;
        std::uint16_t sport = 0;
        const int n = udp_.recv_from(buf, sizeof(buf), sip, sport, 50);
        if (n <= 0 || !is_known_relay_source(sip, sport)) continue;
        const auto result = handle_udp_bind_reply(bind, {buf, static_cast<std::size_t>(n)});
        if (!result) continue;
        if (*result == LH_OK) {
            std::lock_guard lock(mu_);
            udp_relay_bound_ = true;
        }
        return *result;
    }
    return LH_ERR_TIMEOUT;
}

lh_error_t TransportSession::prewarm_wss_relay(int timeout_ms) {
    if (closed_.load(std::memory_order_acquire)) return LH_ERR_INVALID_STATE;
    if (!cfg_.relay.enabled || cfg_.relay.wss_url.empty() || !wss_) {
        return LH_ERR_INVALID_STATE;
    }
    if (!wss_->is_open()) {
        net::TlsOptions tls = cfg_.relay.wss_tls;
        tls.timeout_ms = timeout_ms;
        const lh_error_t crc = wss_->connect(cfg_.relay.wss_url, {}, tls);
        if (crc != LH_OK) return crc;
    }
    std::string ticket_val;
    {
        std::lock_guard<std::mutex> lock(mu_);
        ticket_val = cfg_.relay.ticket.value;
    }
    std::array<std::uint8_t, 16> nonce{};
    std::array<std::uint8_t, 32> zero_cookie{};
    const auto proof = build_bind_proof_frame(
        e2ee_->context().session_id,
        cfg_.relay.private_mode,
        cfg_.role,
        nonce,
        0u,
        zero_cookie,
        cfg_.relay.slot_secret,
        ticket_val);
    if (wss_->send_binary(proof) != LH_OK) return LH_ERR_IO;

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline && !closed_.load(std::memory_order_acquire)) {
        net::WsMessage msg{};
        const lh_error_t rrc = wss_->recv(msg, 100);
        if (rrc == LH_ERR_TIMEOUT) continue;
        if (rrc != LH_OK) return rrc;
        if (msg.opcode != net::WsOpcode::Binary) continue;
        wire::Frame frame{};
        if (wire::decode_frame(msg.data, frame) != wire::WireError::Ok) continue;
        if (frame.header.type == wire::MessageType::BindAck && frame.payload.size() >= 2u
            && frame.header.session_tag == e2ee_->context().session_id
            && frame.payload[1] == static_cast<std::uint8_t>(cfg_.role)) {
            if (frame.payload[0] == 0u) {
                std::lock_guard<std::mutex> lock(mu_);
                wss_relay_bound_ = true;
                return LH_OK;
            }
            if (cfg_.relay.private_mode && frame.payload[0] == kAckBadTicket) {
                std::lock_guard<std::mutex> lock(mu_);
                cfg_.relay.ticket = {};
            }
            return LH_ERR_AUTH_FAILED;
        }
    }
    return LH_ERR_TIMEOUT;
}

bool TransportSession::send_direct(const stun::Endpoint& peer, std::span<const std::uint8_t> frame) {
    if (udp_.send_to(peer.ip, peer.port, frame) != LH_OK) return false;
    std::lock_guard<std::mutex> lock(mu_);
    ++tx_p2p_;
    return true;
}

void TransportSession::record_validated_p2p_endpoint_locked(const std::string& ip, std::uint16_t port) {
    p2p_active_ip_ = ip;
    p2p_active_port_ = port;
    if (!cfg_.allow_p2p || ip.empty() || port == 0u) return;
    const stun::Endpoint ep{ip, port, false};
    auto it = std::find(p2p_candidates_.begin(), p2p_candidates_.end(), ep);
    if (it != p2p_candidates_.end()) {
        const auto idx = static_cast<std::size_t>(std::distance(p2p_candidates_.begin(), it));
        p2p_candidates_.erase(it);
        p2p_candidates_.insert(p2p_candidates_.begin(), ep);
        if (idx >= local_count_ && local_count_ < p2p_candidates_.size()) {
            ++local_count_;
        }
        return;
    }
    p2p_candidates_.insert(p2p_candidates_.begin(), ep);
    if (local_count_ < p2p_candidates_.size()) ++local_count_;
    constexpr std::size_t kMaxCandidates = 16;
    if (p2p_candidates_.size() > kMaxCandidates) {
        p2p_candidates_.resize(kMaxCandidates);
        local_count_ = std::min(local_count_, p2p_candidates_.size());
    }
}

bool TransportSession::send_raw_on_path(PathKind kind, std::span<const std::uint8_t> frame) {
    std::string dst_ip;
    std::uint16_t dst_port = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (kind == PathKind::P2P) {
            if (!p2p_active_ip_.empty() && p2p_active_port_ > 0u) {
                dst_ip = p2p_active_ip_;
                dst_port = p2p_active_port_;
            } else if (!p2p_candidates_.empty()) {
                dst_ip = p2p_candidates_.front().ip;
                dst_port = p2p_candidates_.front().port;
            }
        } else if (kind == PathKind::UdpRelay) {
            if (!udp_relay_bound_) return false;
            dst_ip = relay_resolved_ip_;
            dst_port = cfg_.relay.udp_port;
        } else if (kind == PathKind::WssRelay) {
            if (!wss_relay_bound_ || !wss_ || !wss_->is_open()) return false;
        } else {
            return false;
        }
    }

    if (kind == PathKind::WssRelay) {
        if (wss_->send_binary(frame) == LH_OK) {
            std::lock_guard<std::mutex> lock(mu_);
            ++tx_wss_relay_;
            return true;
        }
        return false;
    }
    if (udp_.send_to(dst_ip, dst_port, frame) == LH_OK) {
        std::lock_guard<std::mutex> lock(mu_);
        if (kind == PathKind::P2P) ++tx_p2p_;
        else ++tx_udp_relay_;
        return true;
    }
    return false;
}

bool TransportSession::is_known_relay_source(const std::string& ip, std::uint16_t port) const {
    return !relay_resolved_ip_.empty() && ip == relay_resolved_ip_ && port == cfg_.relay.udp_port;
}

bool TransportSession::is_validated_p2p_source(const std::string& ip, std::uint16_t port) const {
    return !p2p_active_ip_.empty() && ip == p2p_active_ip_ && port == p2p_active_port_;
}

std::function<void(PathKind)> TransportSession::promote_path_locked(PathKind new_path, std::uint64_t rtt_us, std::chrono::steady_clock::time_point now) {
    if (new_path == PathKind::None) return {};
    const PathKind old_path = active_path_;
    if (old_path != new_path) {
        if (old_path != PathKind::None) {
            grace_path_ = old_path;
            grace_until_ = now + cfg_.grace_window;
        }
        active_path_ = new_path;
        next_candidate_ = 0;
        next_direct_probe_ = now + std::chrono::milliseconds(500);
        ++path_switches_;
    }
    rtt_us_ = rtt_us;
    last_rx_active_ = now;
    if (on_path_changed_ && old_path != new_path) {
        return on_path_changed_;
    }
    return {};
}

lh_error_t TransportSession::perform_handshake_controller(
    crypto::IKeyStore& keystore,
    crypto::TofuResult& tofu_out,
    int timeout_ms,
    std::atomic<bool>* cancel
) {
    if (closed_.load(std::memory_order_acquire) || (cancel && cancel->load(std::memory_order_acquire))) {
        return LH_ERR_INVALID_STATE;
    }
    std::vector<std::uint8_t> msg1;
    const lh_error_t m1rc = e2ee_->create_handshake_msg1(msg1);
    if (m1rc != LH_OK) return m1rc;

    const auto start = std::chrono::steady_clock::now();
    const auto direct_deadline = start + cfg_.direct_first_window;
    const auto overall_deadline = start + std::chrono::milliseconds(timeout_ms);

    std::vector<stun::Endpoint> peers;
    std::size_t local_count = 0;
    if (cfg_.allow_p2p) {
        std::lock_guard<std::mutex> lock(mu_);
        peers = p2p_candidates_;
        local_count = std::min(local_count_, peers.size());
    }
    const bool has_p2p = !peers.empty();
    const std::size_t initial_count = local_count > 0u ? local_count : peers.size();
    const auto local_deadline = start + std::min(cfg_.direct_first_window / 4, std::chrono::milliseconds(70));
    const auto candidates = std::span<const stun::Endpoint>(peers);
    if (has_p2p) {
        for (const auto& peer : candidates.first(initial_count)) {
            (void)send_direct(peer, msg1);
        }
    }
    bool remaining_sent = (initial_count >= peers.size());

    bool fell_back_udp = false;
    bool fell_back_wss = false;
    bool wss_lazy_tried = false;
    auto last_retry = start;

    std::uint8_t buf[2048];
    while (std::chrono::steady_clock::now() < overall_deadline) {
        if (closed_.load(std::memory_order_acquire) || (cancel && cancel->load(std::memory_order_acquire))) {
            return LH_ERR_INVALID_STATE;
        }
        const auto now = std::chrono::steady_clock::now();
        if (has_p2p && !remaining_sent && now >= local_deadline) {
            for (const auto& peer : candidates.subspan(initial_count)) {
                (void)send_direct(peer, msg1);
            }
            remaining_sent = true;
        }
        if (!has_p2p || now >= direct_deadline) {
            if (!fell_back_udp) {
                bool bound = false;
                { std::lock_guard<std::mutex> lock(mu_); bound = udp_relay_bound_; }
                if (bound) {
                    (void)send_raw_on_path(PathKind::UdpRelay, msg1);
                    fell_back_udp = true;
                    last_retry = now;
                }
            }
            const bool wss_due = !fell_back_udp || now >= direct_deadline + std::chrono::milliseconds(300);
            if (!fell_back_wss && wss_due) {
                bool wbound = false;
                { std::lock_guard<std::mutex> lock(mu_); wbound = wss_relay_bound_; }
                if (!wbound && !wss_lazy_tried && cfg_.relay.enabled && !cfg_.relay.wss_url.empty()) {
                    wss_lazy_tried = true;
                    (void)prewarm_wss_relay(800);
                    std::lock_guard<std::mutex> lock(mu_);
                    wbound = wss_relay_bound_;
                }
                if (wbound) {
                    (void)send_raw_on_path(PathKind::WssRelay, msg1);
                    fell_back_wss = true;
                    last_retry = now;
                }
            }
        }
        if (now - last_retry >= std::chrono::milliseconds(140)) {
            if (has_p2p) {
                const auto active_cands = remaining_sent ? candidates : candidates.first(initial_count);
                for (const auto& peer : active_cands) {
                    (void)send_direct(peer, msg1);
                }
            }
            if (fell_back_udp) {
                (void)send_raw_on_path(PathKind::UdpRelay, msg1);
            }
            if (fell_back_wss) {
                (void)send_raw_on_path(PathKind::WssRelay, msg1);
            }
            last_retry = now;
        }

        auto handle_msg2 = [&](std::span<const std::uint8_t> raw, PathKind pk, const std::string& sip, std::uint16_t sport) -> std::optional<lh_error_t> {
            wire::Header hdr{};
            if (wire::validate_frame(raw, &hdr) != wire::WireError::Ok) return std::nullopt;
            if (hdr.type != wire::MessageType::HandshakeMsg2 || hdr.session_tag != e2ee_->context().session_id) return std::nullopt;
            std::vector<std::uint8_t> ready;
            const auto rx_now = std::chrono::steady_clock::now();
            const lh_error_t rc = e2ee_->process_handshake_msg2(raw, keystore, tofu_out, ready, rx_now);
            if (rc == LH_ERR_HANDSHAKE_FAILED) return std::nullopt;
            if (rc != LH_OK) return rc;
            std::function<void(PathKind)> cb;
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (pk == PathKind::P2P) {
                    record_validated_p2p_endpoint_locked(sip, sport);
                }
                cb = promote_path_locked(pk, 0u, rx_now);
                pending_ready_frame_ = ready;
                ready_retries_left_ = 5;
                next_ready_retry_ = rx_now + std::chrono::milliseconds(50);
            }
            if (cb) cb(pk);
            (void)send_raw_on_path(pk, ready);
            return LH_OK;
        };

        if (udp_.is_open()) {
            std::string sip;
            std::uint16_t sport = 0;
            const int n = udp_.recv_from(buf, sizeof(buf), sip, sport, 20);
            if (n > 0) {
                const PathKind pk = is_known_relay_source(sip, sport) ? PathKind::UdpRelay : PathKind::P2P;
                if (auto res = handle_msg2(std::span<const std::uint8_t>(buf, static_cast<std::size_t>(n)), pk, sip, sport)) {
                    return *res;
                }
            }
        }
        bool wbound = false;
        { std::lock_guard<std::mutex> lock(mu_); wbound = wss_relay_bound_; }
        if (wbound && wss_ && wss_->is_open()) {
            net::WsMessage msg{};
            if (wss_->recv(msg, 20) == LH_OK && msg.opcode == net::WsOpcode::Binary) {
                if (auto res = handle_msg2(msg.data, PathKind::WssRelay, {}, 0u)) {
                    return *res;
                }
            }
        }
    }
    return LH_ERR_TIMEOUT;
}

lh_error_t TransportSession::perform_handshake_host(
    e2ee::HostSessionAuthorizer& authorizer,
    int phase_timeout_ms,
    std::atomic<bool>* cancel
) {
    if (closed_.load(std::memory_order_acquire) || (cancel && cancel->load(std::memory_order_acquire))) {
        return LH_ERR_INVALID_STATE;
    }
    const auto phase_timeout = std::chrono::milliseconds(phase_timeout_ms);
    const auto start = std::chrono::steady_clock::now();
    auto deadline = start + phase_timeout;
    std::uint8_t buf[2048];
    bool msg2_sent = false;
    std::vector<std::uint8_t> msg2;

    std::vector<stun::Endpoint> peers;
    std::size_t local_count = 0;
    if (cfg_.allow_p2p) {
        std::lock_guard<std::mutex> lock(mu_);
        peers = p2p_candidates_;
        local_count = std::min(local_count_, peers.size());
    }
    std::array<std::uint8_t, 12> punch_tx{};
    (void)crypto::random_bytes(punch_tx.data(), punch_tx.size());
    const auto punch_frame = stun::build_binding_request(punch_tx);
    const std::size_t initial_count = local_count > 0u ? local_count : peers.size();
    const auto punch_span = std::span<const stun::Endpoint>(peers);
    auto send_punch = [&](std::span<const stun::Endpoint> targets) {
        if (!udp_.is_open()) return;
        for (const auto& peer : targets) {
            (void)udp_.send_to(peer.ip, peer.port, punch_frame);
        }
    };
    if (!peers.empty()) {
        send_punch(punch_span.first(initial_count));
    }
    bool punched_remaining = (initial_count >= peers.size());
    auto last_punch = start;
    bool wss_lazy_tried = false;

    while (std::chrono::steady_clock::now() < deadline) {
        if (closed_.load(std::memory_order_acquire) || (cancel && cancel->load(std::memory_order_acquire))) {
            return LH_ERR_INVALID_STATE;
        }
        const auto now = std::chrono::steady_clock::now();
        if (!msg2_sent && !peers.empty()) {
            if (!punched_remaining && now - start >= std::chrono::milliseconds(60)) {
                send_punch(punch_span.subspan(initial_count));
                punched_remaining = true;
            }
            if (now - last_punch >= std::chrono::milliseconds(150)) {
                send_punch(punched_remaining ? punch_span : punch_span.first(initial_count));
                last_punch = now;
            }
        }
        if (!msg2_sent && !wss_lazy_tried && now - start >= std::chrono::milliseconds(650)) {
            bool wbound = false;
            { std::lock_guard<std::mutex> lock(mu_); wbound = wss_relay_bound_; }
            if (!wbound && cfg_.relay.enabled && !cfg_.relay.wss_url.empty()) {
                wss_lazy_tried = true;
                (void)prewarm_wss_relay(800);
            }
        }

        auto process_raw = [&](std::span<const std::uint8_t> raw, PathKind pk, const std::string& sip, std::uint16_t sport) -> std::optional<lh_error_t> {
            wire::Header hdr{};
            if (wire::validate_frame(raw, &hdr) != wire::WireError::Ok) return std::nullopt;
            if (hdr.session_tag != e2ee_->context().session_id) return std::nullopt;
            if (hdr.type == wire::MessageType::HandshakeMsg1) {
                if (!msg2_sent) {
                    const lh_error_t rc = e2ee_->accept_handshake_msg1_and_create_msg2(raw, authorizer, msg2, std::chrono::steady_clock::now());
                    if (rc == LH_ERR_HANDSHAKE_FAILED) return std::nullopt;
                    if (rc != LH_OK) return rc;
                    msg2_sent = true;
                    deadline = std::chrono::steady_clock::now() + phase_timeout;
                }
                if (pk == PathKind::P2P) {
                    (void)send_direct({sip, sport, false}, msg2);
                } else {
                    (void)send_raw_on_path(pk, msg2);
                }
                return std::nullopt;
            }
            if (hdr.type == wire::MessageType::E2eeData && e2ee_->handshake_complete()) {
                e2ee::DecryptedFrame dec{};
                const lh_error_t drc = e2ee_->decrypt_frame(raw, dec, std::chrono::steady_clock::now());
                if (drc == LH_OK) {
                    std::function<void(PathKind)> cb;
                    {
                        std::lock_guard<std::mutex> lock(mu_);
                        if (pk == PathKind::P2P) {
                            record_validated_p2p_endpoint_locked(sip, sport);
                        }
                        cb = promote_path_locked(pk, 0u, std::chrono::steady_clock::now());
                    }
                    if (cb) cb(pk);
                    return LH_OK;
                }
            }
            return std::nullopt;
        };

        if (udp_.is_open()) {
            std::string sip;
            std::uint16_t sport = 0;
            const int n = udp_.recv_from(buf, sizeof(buf), sip, sport, 20);
            if (n > 0) {
                const PathKind pk = is_known_relay_source(sip, sport) ? PathKind::UdpRelay : PathKind::P2P;
                if (auto res = process_raw(std::span<const std::uint8_t>(buf, static_cast<std::size_t>(n)), pk, sip, sport)) {
                    return *res;
                }
            }
        }
        bool wbound = false;
        { std::lock_guard<std::mutex> lock(mu_); wbound = wss_relay_bound_; }
        if (wbound && wss_ && wss_->is_open()) {
            net::WsMessage msg{};
            if (wss_->recv(msg, 20) == LH_OK && msg.opcode == net::WsOpcode::Binary) {
                if (auto res = process_raw(msg.data, PathKind::WssRelay, {}, 0u)) {
                    return *res;
                }
            }
        }
    }
    return LH_ERR_TIMEOUT;
}

lh_error_t TransportSession::send_app_data(std::uint8_t inner_type, std::span<const std::uint8_t> payload) {
    if (!e2ee_ || !e2ee_->handshake_complete()) return LH_ERR_INVALID_STATE;
    std::vector<std::uint8_t> frame;
    const lh_error_t rc = e2ee_->encrypt_inner(inner_type, payload, frame);
    if (rc != LH_OK) return rc;
    const PathKind active = active_path();
    if (!send_raw_on_path(active, frame)) {
        return LH_ERR_IO;
    }
    return LH_OK;
}

lh_error_t TransportSession::send_path_challenge(PathKind candidate_kind) {
    if (candidate_kind == PathKind::P2P) {
        std::vector<stun::Endpoint> targets;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (p2p_candidates_.empty()) return LH_ERR_IO;
            const std::size_t count = std::min<std::size_t>(4u, p2p_candidates_.size());
            targets.assign(p2p_candidates_.begin(), p2p_candidates_.begin() + static_cast<std::ptrdiff_t>(count));
        }
        bool any_ok = false;
        lh_error_t last_err = LH_ERR_IO;
        for (const auto& peer : targets) {
            const lh_error_t rc = challenge_peer(PathKind::P2P, peer);
            if (rc == LH_OK) any_ok = true;
            else last_err = rc;
        }
        return any_ok ? LH_OK : last_err;
    }
    return challenge_peer(candidate_kind, {});
}

lh_error_t TransportSession::challenge_peer(PathKind candidate_kind, const stun::Endpoint& peer) {
    if (!e2ee_ || !e2ee_->handshake_complete()) return LH_ERR_INVALID_STATE;
    std::array<std::uint8_t, 8> nonce{};
    (void)crypto::random_bytes(nonce.data(), nonce.size());
    const std::uint64_t ts = steady_now_us();

    std::uint8_t body[16];
    std::copy(nonce.begin(), nonce.end(), body);
    write_u64_be(body + 8, ts);

    std::vector<std::uint8_t> frame;
    const lh_error_t rc = e2ee_->encrypt_inner(e2ee::kInnerPathChallenge, body, frame);
    if (rc != LH_OK) return rc;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (candidate_kind == PathKind::P2P) {
            constexpr std::uint64_t kExpiryUs = 2500000u;
            direct_challenges_.erase(
                std::remove_if(direct_challenges_.begin(), direct_challenges_.end(), [&](const PendingChallenge& c) {
                    return !c.active || c.peer == peer || (ts >= c.sent_ts_us && ts - c.sent_ts_us > kExpiryUs);
                }),
                direct_challenges_.end());
            constexpr std::size_t kMaxPending = 16u;
            if (direct_challenges_.size() >= kMaxPending) {
                direct_challenges_.erase(direct_challenges_.begin());
            }
            direct_challenges_.push_back({true, PathKind::P2P, nonce, ts, peer});
        } else {
            relay_challenge_ = {true, candidate_kind, nonce, ts, {}};
        }
    }
    if (candidate_kind == PathKind::P2P) {
        return send_direct(peer, frame) ? LH_OK : LH_ERR_IO;
    }
    return send_raw_on_path(candidate_kind, frame) ? LH_OK : LH_ERR_IO;
}

void TransportSession::handle_incoming_frame(
    std::span<const std::uint8_t> raw,
    PathKind from_kind,
    const std::string& src_ip,
    std::uint16_t src_port,
    const std::function<void(const e2ee::DecryptedFrame&, PathKind)>& on_app_frame
) {
    wire::DatagramKind dkind{};
    if (wire::classify_datagram(raw, dkind) == wire::WireError::Ok && dkind == wire::DatagramKind::Stun) {
        return;
    }

    e2ee::DecryptedFrame dec{};
    const auto now = std::chrono::steady_clock::now();
    const lh_error_t rc = e2ee_->decrypt_frame(raw, dec, now);
    if (rc != LH_OK) {
        if (from_kind == PathKind::P2P) {
            std::lock_guard<std::mutex> lock(mu_);
            if (!is_validated_p2p_source(src_ip, src_port)) {
                ++ignored_spoofs_;
            }
        }
        return;
    }

    const bool is_path_ctrl =
        (dec.inner_type == e2ee::kInnerPathChallenge || dec.inner_type == e2ee::kInnerPathResponse);
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (from_kind == PathKind::P2P && !is_path_ctrl && !is_validated_p2p_source(src_ip, src_port)) {
            ++ignored_spoofs_;
            return;
        }
        ++rx_frames_;
        if (ready_retries_left_ > 0) {
            ready_retries_left_ = 0;
            pending_ready_frame_.clear();
        }
        if (from_kind == active_path_) {
            last_rx_active_ = now;
        }
    }

    if (dec.inner_type == e2ee::kInnerPathChallenge && dec.payload.size() == 16u) {
        std::vector<std::uint8_t> resp;
        if (e2ee_->encrypt_inner(e2ee::kInnerPathResponse, dec.payload, resp) == LH_OK) {
            if (from_kind == PathKind::P2P) {
                const stun::Endpoint source{src_ip, src_port, false};
                (void)send_direct(source, resp);
                bool verify_peer = false;
                const std::uint64_t now_us = steady_now_us();
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (cfg_.allow_p2p && active_path_ != PathKind::P2P) {
                        bool recent = false;
                        for (const auto& c : direct_challenges_) {
                            if (c.active && c.peer == source && now_us >= c.sent_ts_us && now_us - c.sent_ts_us < 500000u) {
                                recent = true;
                                break;
                            }
                        }
                        verify_peer = !recent;
                    }
                }
                if (verify_peer) (void)challenge_peer(PathKind::P2P, source);
            } else {
                (void)send_raw_on_path(from_kind, resp);
            }
        }
        return;
    }

    if (dec.inner_type == e2ee::kInnerPathResponse && dec.payload.size() == 16u) {
        bool promote = false;
        std::uint64_t rtt = 0;
        std::function<void(PathKind)> cb;
        {
            std::lock_guard<std::mutex> lock(mu_);
            const std::uint64_t now_us = steady_now_us();
            if (from_kind == PathKind::P2P) {
                constexpr std::uint64_t kExpiryUs = 2500000u;
                direct_challenges_.erase(
                    std::remove_if(direct_challenges_.begin(), direct_challenges_.end(), [&](const PendingChallenge& c) {
                        return !c.active || (now_us >= c.sent_ts_us && now_us - c.sent_ts_us > kExpiryUs);
                    }),
                    direct_challenges_.end());
                auto it = std::find_if(direct_challenges_.begin(), direct_challenges_.end(), [&](const PendingChallenge& c) {
                    return c.active && c.path == PathKind::P2P && c.peer.ip == src_ip && c.peer.port == src_port
                        && std::memcmp(dec.payload.data(), c.nonce.data(), 8u) == 0;
                });
                if (it != direct_challenges_.end()) {
                    const std::uint64_t echoed_ts = read_u64_be(dec.payload.data() + 8);
                    rtt = (now_us >= echoed_ts) ? (now_us - echoed_ts) : 0u;
                    direct_challenges_.erase(it);
                    record_validated_p2p_endpoint_locked(src_ip, src_port);
                    if (path_priority(from_kind) >= path_priority(active_path_) || now - last_rx_active_ >= cfg_.path_timeout) {
                        promote = true;
                    }
                }
            } else if (relay_challenge_.active && relay_challenge_.path == from_kind
                       && std::memcmp(dec.payload.data(), relay_challenge_.nonce.data(), 8u) == 0) {
                const std::uint64_t echoed_ts = read_u64_be(dec.payload.data() + 8);
                rtt = (now_us >= echoed_ts) ? (now_us - echoed_ts) : 0u;
                relay_challenge_.active = false;
                if (path_priority(from_kind) >= path_priority(active_path_) || now - last_rx_active_ >= cfg_.path_timeout) {
                    promote = true;
                }
            }
            if (promote) {
                cb = promote_path_locked(from_kind, rtt, now);
            }
        }
        if (cb) cb(from_kind);
        return;
    }

    if (dec.inner_type == e2ee::kInnerPing) {
        std::vector<std::uint8_t> pong;
        if (e2ee_->encrypt_inner(e2ee::kInnerPong, dec.payload, pong) == LH_OK) {
            (void)send_raw_on_path(from_kind, pong);
        }
        return;
    }

    if (dec.inner_type == e2ee::kInnerPong && dec.payload.size() == 8u) {
        const std::uint64_t sent_ts = read_u64_be(dec.payload.data());
        const std::uint64_t now_us = steady_now_us();
        std::lock_guard<std::mutex> lock(mu_);
        if (now_us >= sent_ts) rtt_us_ = now_us - sent_ts;
        last_rx_active_ = now;
        return;
    }

    if (on_app_frame) {
        on_app_frame(dec, from_kind);
    }
}

void TransportSession::poll_relay_recovery() {
    using namespace std::chrono_literals;
    if (ticket_renewal_.valid() && ticket_renewal_.wait_for(0s) == std::future_status::ready) {
        auto ticket = ticket_renewal_.get();
        if (!ticket_needs_renewal(ticket)) {
            std::lock_guard<std::mutex> lock(mu_);
            cfg_.relay.ticket = std::move(ticket);
            next_relay_probe_ = {};
            next_rebind_ = {};
        }
    }
    if (wss_rebind_.valid() && wss_rebind_.wait_for(0s) == std::future_status::ready) {
        if (wss_rebind_.get() == LH_OK) {
            std::lock_guard<std::mutex> lock(mu_);
            next_relay_probe_ = {};
        } else if (wss_) {
            wss_->close();
        }
    }
}

void TransportSession::rebind_relay(PathKind path) {
    if (closed_.load(std::memory_order_acquire)) return;
    if (ticket_renewal_.valid() || wss_rebind_.valid()) return;
    rebind_.reset();
    bool need_renew = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        need_renew = cfg_.relay.private_mode && ticket_needs_renewal(cfg_.relay.ticket);
    }
    if (need_renew) {
        if (cfg_.relay.renew_ticket) ticket_renewal_ = cfg_.relay.renew_ticket();
        return;
    }
    if (path == PathKind::UdpRelay) {
        if (start_udp_bind(rebind_.emplace()) != LH_OK) rebind_.reset();
    } else {
        wss_rebind_ = std::async(std::launch::async, [this]() {
            if (closed_.load(std::memory_order_acquire)) return LH_ERR_INVALID_STATE;
            if (wss_ && wss_->is_open()) wss_->close();
            return prewarm_wss_relay();
        });
    }
}

void TransportSession::check_liveness_and_fallback(std::chrono::steady_clock::time_point now) {
    poll_relay_recovery();
    PathKind active = PathKind::None;
    bool need_ping = false;
    PathKind fallback = PathKind::None;
    bool rebind = false;
    std::vector<stun::Endpoint> direct_probes;
    {
        std::lock_guard lock(mu_);
        active = active_path_;
        if (grace_path_ != PathKind::None && now >= grace_until_) grace_path_ = PathKind::None;
        if (active == PathKind::None) return;
        if (active != PathKind::P2P && cfg_.allow_p2p && !p2p_candidates_.empty() && now >= next_direct_probe_) {
            const std::size_t step_count = std::min<std::size_t>(2u, p2p_candidates_.size());
            bool wrapped = false;
            for (std::size_t i = 0; i < step_count; ++i) {
                direct_probes.push_back(p2p_candidates_[next_candidate_]);
                next_candidate_ = (next_candidate_ + 1u) % p2p_candidates_.size();
                if (next_candidate_ == 0u) wrapped = true;
            }
            next_direct_probe_ = now + (wrapped ? std::chrono::milliseconds(1500) : std::chrono::milliseconds(250));
        }
        if (now - last_rx_active_ < cfg_.path_timeout) {
            next_relay_probe_ = {};
            next_rebind_ = {};
            rebind_.reset();
        } else if (now >= next_relay_probe_) {
            const bool need_ticket = cfg_.relay.private_mode && ticket_needs_renewal(cfg_.relay.ticket);
            if (active == PathKind::P2P && udp_relay_bound_) {
                fallback = PathKind::UdpRelay;
                rebind = now >= next_rebind_;
            } else if (active == PathKind::P2P && cfg_.relay.enabled && !cfg_.relay.wss_url.empty() && !wss_rebind_.valid()) {
                fallback = PathKind::WssRelay;
                rebind = (!wss_relay_bound_ || !wss_ || !wss_->is_open() || need_ticket) && now >= next_rebind_;
            } else if (active == PathKind::UdpRelay) {
                udp_relay_bound_ = false;
                if (cfg_.relay.enabled && !cfg_.relay.wss_url.empty() && !wss_rebind_.valid()) {
                    fallback = PathKind::WssRelay;
                    rebind = (!wss_relay_bound_ || !wss_ || !wss_->is_open() || need_ticket) && now >= next_rebind_;
                } else if (cfg_.relay.enabled && !relay_resolved_ip_.empty() && cfg_.relay.udp_port > 0u) {
                    fallback = PathKind::UdpRelay;
                    rebind = now >= next_rebind_;
                }
            } else if (active == PathKind::WssRelay) {
                wss_relay_bound_ = false;
                if (cfg_.relay.enabled && !cfg_.relay.wss_url.empty() && !wss_rebind_.valid()) {
                    fallback = PathKind::WssRelay;
                    rebind = now >= next_rebind_;
                }
            }
            if (rebind) next_rebind_ = now + kRebindInterval;
            next_relay_probe_ = now + cfg_.path_timeout;
        }
        if (now - last_ping_sent_ >= cfg_.ping_interval) {
            need_ping = true;
            last_ping_sent_ = now;
        }
    }
    for (const auto& probe : direct_probes) {
        (void)challenge_peer(PathKind::P2P, probe);
    }
    if (rebind) {
        rebind_relay(fallback);
    } else if (fallback != PathKind::None) {
        (void)send_path_challenge(fallback);
    }

    if (need_ping && e2ee_ && e2ee_->handshake_complete()) {
        std::uint8_t ts_buf[8];
        write_u64_be(ts_buf, steady_now_us());
        std::vector<std::uint8_t> ping;
        if (e2ee_->encrypt_inner(e2ee::kInnerPing, ts_buf, ping) == LH_OK) {
            (void)send_raw_on_path(active, ping);
        }
    }
}

lh_error_t TransportSession::poll_once(
    std::function<void(const e2ee::DecryptedFrame&, PathKind)> on_app_frame,
    int timeout_ms
) {
    const auto now = std::chrono::steady_clock::now();
    check_liveness_and_fallback(now);

    std::vector<std::uint8_t> retry_ready;
    PathKind active_for_ready = PathKind::None;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (ready_retries_left_ > 0 && rx_frames_ == 0u && now >= next_ready_retry_) {
            retry_ready = pending_ready_frame_;
            active_for_ready = active_path_;
            --ready_retries_left_;
            if (ready_retries_left_ == 0) pending_ready_frame_.clear();
            else next_ready_retry_ = now + std::chrono::milliseconds(50);
        }
    }
    if (!retry_ready.empty() && active_for_ready != PathKind::None) {
        (void)send_raw_on_path(active_for_ready, retry_ready);
    }

    if (e2ee_ && e2ee_->is_ready()) {
        std::vector<std::uint8_t> rekey_frame;
        if (e2ee_->maybe_rekey(rekey_frame, false, now) == LH_OK && !rekey_frame.empty()) {
            (void)send_raw_on_path(active_path(), rekey_frame);
        }
    }

    bool check_wss = false, wss_active = false;
    {
        std::lock_guard lock(mu_);
        check_wss = wss_relay_bound_ && !wss_rebind_.valid();
        wss_active = check_wss && active_path_ == PathKind::WssRelay;
    }
    if (udp_.is_open()) {
        std::uint8_t buf[2048];
        for (int i = 0; i < 32; ++i) {
            std::string sip;
            std::uint16_t sport = 0;
            const int n = udp_.recv_from(buf, sizeof(buf), sip, sport, i == 0 && !wss_active ? timeout_ms : 0);
            if (n <= 0) break;
            const PathKind pk = is_known_relay_source(sip, sport) ? PathKind::UdpRelay : PathKind::P2P;
            const std::span<const std::uint8_t> raw(buf, static_cast<std::size_t>(n));
            if (pk == PathKind::UdpRelay && rebind_) {
                if (const auto result = handle_udp_bind_reply(*rebind_, raw)) {
                    rebind_.reset();
                    if (*result == LH_OK) {
                        {
                            std::lock_guard<std::mutex> lock(mu_);
                            udp_relay_bound_ = true;
                        }
                        (void)send_path_challenge(pk);
                    }
                    continue;
                }
            }
            handle_incoming_frame(raw, pk, sip, sport, on_app_frame);
        }
    }

    if (check_wss && wss_ && wss_->is_open()) {
        for (int i = 0; i < 32; ++i) {
            net::WsMessage msg{};
            if (wss_->recv(msg, i == 0 ? 5 : 2) != LH_OK) break;
            if (msg.opcode != net::WsOpcode::Binary) continue;
            handle_incoming_frame(msg.data, PathKind::WssRelay, {}, 0u, on_app_frame);
        }
    }
    return LH_OK;
}

}
