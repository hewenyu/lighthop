#include "lighthop/transport.hpp"
#include "lighthop/crypto.hpp"
#include "lighthop/wire.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstring>
#include <limits>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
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
constexpr std::uint8_t kBindModePublic = 1u;
constexpr std::uint8_t kBindModePrivate = 2u;
constexpr auto kRebindInterval = std::chrono::seconds(2);
constexpr auto kSkewedTicketRenewBackoff = std::chrono::seconds(30);
constexpr auto kP2pStableResetWindow = std::chrono::seconds(30);
constexpr auto kP2pStreakWindow = std::chrono::seconds(3);
constexpr auto kP2pConfirmProbeDelay = std::chrono::milliseconds(50);
constexpr unsigned kRequiredP2pConsecutiveProbes = 2u;
constexpr unsigned kMaxP2pFlapExponent = 6u;
constexpr std::size_t kPathProbeBaseBytes = 16u;
constexpr std::size_t kMtuProbePayloadBytes = kMtuProbeWireBytes - wire::kHeaderBytes - 1u - crypto::kAeadTagBytes;
static_assert(1u + kMtuProbePayloadBytes + crypto::kAeadTagBytes <= wire::kMaxPayloadBytes);

constexpr char kSlotPkDomain[] = "lh-slot-pk-v1";
constexpr char kBindProofDomain[] = "lh-bind-proof-v1";

std::int64_t system_now_ms() noexcept {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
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

bool is_ipv6_literal(std::string_view ip) noexcept {
    return ip.find(':') != std::string_view::npos;
}

std::vector<std::string> resolve_ips(const std::string& host, bool allow_ipv6) {
    if (host.empty()) return {};
    in_addr v4{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        char buf[INET_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET, &v4, buf, sizeof(buf)) != nullptr) return {buf};
        return {host};
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        if (!allow_ipv6) return {};
        char buf[INET6_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET6, &v6, buf, sizeof(buf)) != nullptr) return {buf};
        return {host};
    }

    struct addrinfo hints{};
    hints.ai_family = allow_ipv6 ? AF_UNSPEC : AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    struct addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) {
        return {host};
    }
    // Preserve OS getaddrinfo ordering so IPv6/NAT64-synthesized addresses stay preferred on IPv6-only networks.
    std::vector<std::string> out;
    for (const auto* p = res; p != nullptr; p = p->ai_next) {
        char buf[INET6_ADDRSTRLEN]{};
        std::string ip;
        if (p->ai_family == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(p->ai_addr);
            if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) != nullptr) ip = buf;
        } else if (allow_ipv6 && p->ai_family == AF_INET6) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(p->ai_addr);
            if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) != nullptr) ip = buf;
        }
        if (!ip.empty() && std::find(out.begin(), out.end(), ip) == out.end()) {
            out.push_back(std::move(ip));
        }
    }
    ::freeaddrinfo(res);
    if (out.empty()) out.push_back(host);
    return out;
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
    // Prevent ICMP Port Unreachable from turning subsequent recvfrom calls into WSAECONNRESET.
    BOOL new_behavior = FALSE;
    DWORD bytes_returned = 0;
    (void)::WSAIoctl(s, SIO_UDP_CONNRESET, &new_behavior, sizeof(new_behavior), nullptr, 0, &bytes_returned, nullptr, nullptr);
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

bool UdpSocket::is_ipv6() const noexcept {
    std::lock_guard<std::mutex> lock(sock_mu_);
    return is_ipv6_;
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

std::array<std::uint8_t, 16> derive_slot_secret(
    std::span<const std::uint8_t, crypto::kEd25519PublicKeyBytes> slot_pk
) noexcept {
    std::array<std::uint8_t, sizeof(kSlotPkDomain) + crypto::kEd25519PublicKeyBytes> input{};
    std::memcpy(input.data(), kSlotPkDomain, sizeof(kSlotPkDomain));
    std::memcpy(input.data() + sizeof(kSlotPkDomain), slot_pk.data(), slot_pk.size());
    std::array<std::uint8_t, crypto_hash_sha256_BYTES> digest{};
    (void)crypto_hash_sha256(digest.data(), input.data(), input.size());
    std::array<std::uint8_t, 16> out{};
    std::memcpy(out.data(), digest.data(), out.size());
    return out;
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
    f.payload[0] = private_mode ? kBindModePrivate : kBindModePublic;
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
    std::string_view ticket,
    const crypto::Ed25519KeyPair* slot_key
) {
    if (private_mode && ticket.size() > std::numeric_limits<std::uint16_t>::max()) return {};
    const auto effective_secret = slot_key ? derive_slot_secret(slot_key->pk) : slot_secret;

    wire::Frame f{};
    f.header.type = wire::MessageType::BindProof;
    f.header.session_tag = session_id;
    f.payload.assign(70u, 0u);
    f.payload[0] = private_mode ? kBindModePrivate : kBindModePublic;
    f.payload[1] = static_cast<std::uint8_t>(role);
    std::copy(nonce.begin(), nonce.end(), f.payload.begin() + 2);
    write_u32_be(f.payload.data() + 18, ts_sec);
    std::copy(cookie.begin(), cookie.end(), f.payload.begin() + 22);
    std::copy(effective_secret.begin(), effective_secret.end(), f.payload.begin() + 54);
    if (private_mode) {
        std::uint8_t len_buf[2];
        write_u16_be(len_buf, static_cast<std::uint16_t>(ticket.size()));
        f.payload.push_back(len_buf[0]);
        f.payload.push_back(len_buf[1]);
        f.payload.insert(f.payload.end(), ticket.begin(), ticket.end());
    }
    if (slot_key) {
        // Wave 1A signed slot proof covers "lh-bind-proof-v1\0" || session_tag(16B) || base_payload(70B).
        std::array<std::uint8_t, sizeof(kBindProofDomain) + 16u + 70u> msg{};
        std::memcpy(msg.data(), kBindProofDomain, sizeof(kBindProofDomain));
        std::memcpy(msg.data() + sizeof(kBindProofDomain), session_id.data(), session_id.size());
        std::memcpy(msg.data() + sizeof(kBindProofDomain) + session_id.size(), f.payload.data(), 70u);
        std::array<std::uint8_t, crypto::kEd25519SignatureBytes> sig{};
        if (slot_key->sign(msg, sig) != LH_OK) return {};
        f.payload.insert(f.payload.end(), slot_key->pk.begin(), slot_key->pk.end());
        f.payload.insert(f.payload.end(), sig.begin(), sig.end());
    }
    std::vector<std::uint8_t> out;
    if (wire::encode_frame(f, out) != wire::WireError::Ok) return {};
    return out;
}

TransportSession::TransportSession(
    TransportConfig cfg,
    std::unique_ptr<e2ee::E2eeSession> e2ee,
    std::unique_ptr<net::IWsClient> wss_client
)
    : cfg_(std::move(cfg)), e2ee_(std::move(e2ee)), wss_(std::move(wss_client)) {
    if (crypto::Ed25519KeyPair::generate(slot_key_) == LH_OK) {
        slot_secret_ = derive_slot_secret(slot_key_.pk);
        cfg_.relay.slot_secret = slot_secret_;
        has_slot_key_ = true;
    }
    if (!cfg_.relay.ticket.value.empty()) {
        install_ticket_locked(cfg_.relay.ticket, std::chrono::steady_clock::now(), false);
    }
    if (!cfg_.relay.udp_host.empty()) {
        relay_resolved_ips_ = resolve_ips(cfg_.relay.udp_host, true);
    }
}

TransportSession::~TransportSession() {
    close();
}

void TransportSession::install_ticket_locked(RelayTicket ticket, std::chrono::steady_clock::time_point now, bool from_renewal) {
    const std::int64_t remaining_ms = ticket.exp_ms - system_now_ms();
    cfg_.relay.ticket = std::move(ticket);
    ticket_installed_steady_ = now;
    ticket_ttl_at_install_ms_ = remaining_ms > 0 ? remaining_ms : 0;
    ticket_bind_attempted_ = false;
    ticket_rejected_ = false;
    ++ticket_gen_;
    // Bound renewal rate when local wall clock runs ahead of the control server's ticket expiry.
    const auto rebind_ms = std::chrono::duration_cast<std::chrono::milliseconds>(kRebindInterval).count();
    if (from_renewal && remaining_ms <= rebind_ms) {
        ticket_renew_backoff_until_ = now + kSkewedTicketRenewBackoff;
    } else {
        ticket_renew_backoff_until_ = {};
    }
}

bool TransportSession::ticket_needs_renewal_locked(std::chrono::steady_clock::time_point now) const {
    if (cfg_.relay.ticket.value.empty() || ticket_rejected_) return true;
    if (!ticket_bind_attempted_) return false;
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - ticket_installed_steady_).count();
    const auto rebind_ms = std::chrono::duration_cast<std::chrono::milliseconds>(kRebindInterval).count();
    if (elapsed_ms < ticket_ttl_at_install_ms_ && (ticket_ttl_at_install_ms_ - elapsed_ms) > rebind_ms) {
        return false;
    }
    if (now < ticket_renew_backoff_until_) return false;
    return true;
}

void TransportSession::refresh_relay_ips(bool advance_cursor) {
    if (cfg_.relay.udp_host.empty()) return;
    const bool allow_ipv6 = !udp_.is_open() || udp_.is_ipv6();
    auto resolved = resolve_ips(cfg_.relay.udp_host, allow_ipv6);
    std::lock_guard<std::mutex> lock(mu_);
    if (!resolved.empty()) {
        if (resolved != relay_resolved_ips_) {
            relay_resolved_ips_ = std::move(resolved);
            relay_ip_cursor_ = 0u;
        } else if (advance_cursor && relay_resolved_ips_.size() > 1u) {
            relay_ip_cursor_ = (relay_ip_cursor_ + 1u) % relay_resolved_ips_.size();
        }
    }
}

std::string TransportSession::current_relay_ip() const {
    std::lock_guard<std::mutex> lock(mu_);
    if (relay_resolved_ips_.empty()) return {};
    return relay_resolved_ips_[relay_ip_cursor_ % relay_resolved_ips_.size()];
}

lh_error_t TransportSession::open_udp(std::uint16_t port) {
    const lh_error_t rc = udp_.bind_any(port);
    if (rc == LH_OK && !cfg_.relay.udp_host.empty()) {
        refresh_relay_ips(false);
    }
    return rc;
}

void TransportSession::set_p2p_peer(std::string ip, std::uint16_t port) {
    std::lock_guard<std::mutex> lock(mu_);
    p2p_candidates_.clear();
    if (!ip.empty() && port > 0u) {
        const bool v6 = is_ipv6_literal(ip);
        p2p_candidates_.push_back({std::move(ip), port, v6});
    }
    local_count_ = 0;
    next_candidate_ = 0;
    next_direct_probe_ = {};
    direct_challenges_.clear();
    p2p_probe_streak_ = 0;
    p2p_probe_streak_peer_ = {};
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
    p2p_probe_streak_ = 0;
    p2p_probe_streak_peer_ = {};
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
    std::future<RelayTicket> pending_ticket;
    std::future<lh_error_t> pending_wss;
    {
        // Set closed_ under mu_ so rebind_relay cannot publish new futures after extraction.
        std::lock_guard<std::mutex> lock(mu_);
        closed_.store(true, std::memory_order_release);
        pending_ticket = std::move(ticket_renewal_);
        pending_wss = std::move(wss_rebind_);
        wss_rebind_in_flight_ = false;
        wss_relay_bound_ = false;
        udp_relay_bound_ = false;
        probed_udp_on_wss_timeout_ = false;
        rebind_.reset();
    }
    if (pending_ticket.valid()) pending_ticket.wait();
    if (pending_wss.valid()) pending_wss.wait();
    {
        std::lock_guard<std::mutex> ws_lock(wss_mu_);
        if (wss_) wss_->close();
    }
    udp_.close();
    if (e2ee_) e2ee_->wipe();
    slot_key_.wipe();
}

lh_error_t TransportSession::discover_stun_endpoint(stun::Endpoint& out_mapped, int timeout_ms) {
    const std::string relay_ip = current_relay_ip();
    if (!udp_.is_open() || relay_ip.empty() || cfg_.relay.udp_port == 0u) {
        return LH_ERR_INVALID_STATE;
    }
    std::array<std::uint8_t, 12> tx_id{};
    (void)crypto::random_bytes(tx_id.data(), tx_id.size());
    const auto req = stun::build_binding_request(tx_id);
    if (udp_.send_to(relay_ip, cfg_.relay.udp_port, req) != LH_OK) return LH_ERR_IO;

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::uint8_t buf[2048];
    while (std::chrono::steady_clock::now() < deadline && !closed_.load(std::memory_order_acquire)) {
        std::string sip;
        std::uint16_t sport = 0;
        const int n = udp_.recv_from(buf, sizeof(buf), sip, sport, 50);
        if (n <= 0 || !is_known_relay_source(sip, sport)) continue;
        if (stun::parse_binding_response(std::span<const std::uint8_t>(buf, static_cast<std::size_t>(n)), tx_id, out_mapped)) {
            return LH_OK;
        }
    }
    return LH_ERR_TIMEOUT;
}

lh_error_t TransportSession::start_udp_bind(UdpBind& bind) {
    if (!has_slot_key_) return LH_ERR_CRYPTO;
    const std::string relay_ip = current_relay_ip();
    if (!cfg_.relay.enabled || relay_ip.empty() || cfg_.relay.udp_port == 0u || !udp_.is_open()) {
        return LH_ERR_INVALID_STATE;
    }
    (void)crypto::random_bytes(bind.nonce.data(), bind.nonce.size());
    bind.proof_sent = false;
    bind.ticket_gen = 0;
    bind.has_ticket = false;
    const auto init = build_bind_init_frame(e2ee_->context().session_id, cfg_.relay.private_mode, cfg_.role, bind.nonce);
    return udp_.send_to(relay_ip, cfg_.relay.udp_port, init);
}

std::optional<lh_error_t> TransportSession::handle_udp_bind_reply(UdpBind& bind, std::span<const std::uint8_t> raw) {
    wire::Frame frame{};
    const std::uint8_t expected_mode = cfg_.relay.private_mode ? kBindModePrivate : kBindModePublic;
    if (wire::decode_frame(raw, frame) != wire::WireError::Ok || frame.header.session_tag != e2ee_->context().session_id
        || frame.payload.size() < 2u || frame.payload[1] != static_cast<std::uint8_t>(cfg_.role)) return std::nullopt;
    if (frame.header.type == wire::MessageType::BindCookie && frame.payload.size() == 54u && !bind.proof_sent
        && frame.payload[0] == expected_mode
        && std::equal(bind.nonce.begin(), bind.nonce.end(), frame.payload.begin() + 2)) {
        std::string ticket_val;
        std::uint64_t snap_gen = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            ticket_val = cfg_.relay.ticket.value;
            snap_gen = ticket_gen_;
        }
        const auto proof = build_bind_proof_frame(
            e2ee_->context().session_id, cfg_.relay.private_mode, cfg_.role, bind.nonce,
            read_u32_be(frame.payload.data() + 18), std::span<const std::uint8_t, 32>(frame.payload.data() + 22, 32u),
            slot_secret_, ticket_val, &slot_key_);
        if (proof.empty()) return LH_ERR_CRYPTO;
        const std::string relay_ip = current_relay_ip();
        if (udp_.send_to(relay_ip, cfg_.relay.udp_port, proof) != LH_OK) return LH_ERR_IO;
        bind.proof_sent = true;
        bind.ticket_gen = snap_gen;
        bind.has_ticket = !ticket_val.empty();
        if (cfg_.relay.private_mode && bind.has_ticket) {
            std::lock_guard<std::mutex> lock(mu_);
            if (ticket_gen_ == snap_gen) ticket_bind_attempted_ = true;
        }
    } else if (frame.header.type == wire::MessageType::BindAck) {
        if (bind.proof_sent && cfg_.relay.private_mode && frame.payload[0] == kAckBadTicket) {
            std::lock_guard<std::mutex> lock(mu_);
            if (ticket_gen_ == bind.ticket_gen) {
                cfg_.relay.ticket = {};
                ticket_rejected_ = true;
                ticket_bind_attempted_ = false;
                ticket_ttl_at_install_ms_ = 0;
                ticket_renew_backoff_until_ = {};
            }
        }
        if (frame.payload[0] != 0u) return LH_ERR_AUTH_FAILED;
        if (bind.proof_sent) return LH_OK;
    }
    return std::nullopt;
}

lh_error_t TransportSession::prewarm_udp_relay(int timeout_ms) {
    if (!cfg_.relay.udp_host.empty()) refresh_relay_ips(false);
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
            std::lock_guard<std::mutex> lock(mu_);
            udp_relay_bound_ = true;
        }
        return *result;
    }
    return LH_ERR_TIMEOUT;
}

lh_error_t TransportSession::prewarm_wss_relay(int timeout_ms) {
    if (closed_.load(std::memory_order_acquire)) return LH_ERR_INVALID_STATE;
    if (!has_slot_key_) return LH_ERR_CRYPTO;
    if (!cfg_.relay.enabled || cfg_.relay.wss_url.empty() || !wss_) {
        return LH_ERR_INVALID_STATE;
    }
    {
        std::lock_guard<std::mutex> ws_lock(wss_mu_);
        if (!wss_->is_open()) {
            net::TlsOptions tls = cfg_.relay.wss_tls;
            tls.timeout_ms = timeout_ms;
            const lh_error_t crc = wss_->connect(cfg_.relay.wss_url, {}, tls);
            if (crc != LH_OK) return crc;
        }
    }
    std::array<std::uint8_t, 16> nonce{};
    (void)crypto::random_bytes(nonce.data(), nonce.size());
    const auto init = build_bind_init_frame(e2ee_->context().session_id, cfg_.relay.private_mode, cfg_.role, nonce);
    {
        std::lock_guard<std::mutex> ws_lock(wss_mu_);
        if (wss_->send_binary(init) != LH_OK) return LH_ERR_IO;
    }

    const std::uint8_t expected_mode = cfg_.relay.private_mode ? kBindModePrivate : kBindModePublic;
    bool proof_sent = false;
    std::uint64_t snap_gen = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < deadline && !closed_.load(std::memory_order_acquire)) {
        net::WsMessage msg{};
        lh_error_t rrc = LH_ERR_TIMEOUT;
        {
            std::lock_guard<std::mutex> ws_lock(wss_mu_);
            rrc = wss_->recv(msg, 50);
        }
        if (rrc == LH_ERR_TIMEOUT) continue;
        if (rrc != LH_OK) return rrc;
        if (msg.opcode != net::WsOpcode::Binary) continue;
        wire::Frame frame{};
        if (wire::decode_frame(msg.data, frame) != wire::WireError::Ok) continue;
        if (frame.header.session_tag != e2ee_->context().session_id
            || frame.payload.size() < 2u
            || frame.payload[1] != static_cast<std::uint8_t>(cfg_.role)) {
            continue;
        }
        // Wave 1A verifies the BindCookie on WSS whenever a signed slot proof is attached.
        if (frame.header.type == wire::MessageType::BindCookie && frame.payload.size() == 54u && !proof_sent
            && frame.payload[0] == expected_mode
            && std::equal(nonce.begin(), nonce.end(), frame.payload.begin() + 2)) {
            std::string ticket_val;
            {
                std::lock_guard<std::mutex> lock(mu_);
                ticket_val = cfg_.relay.ticket.value;
                snap_gen = ticket_gen_;
            }
            const auto proof = build_bind_proof_frame(
                e2ee_->context().session_id,
                cfg_.relay.private_mode,
                cfg_.role,
                nonce,
                read_u32_be(frame.payload.data() + 18),
                std::span<const std::uint8_t, 32>(frame.payload.data() + 22, 32u),
                slot_secret_,
                ticket_val,
                &slot_key_);
            if (proof.empty()) return LH_ERR_CRYPTO;
            {
                std::lock_guard<std::mutex> ws_lock(wss_mu_);
                if (wss_->send_binary(proof) != LH_OK) return LH_ERR_IO;
            }
            proof_sent = true;
            if (cfg_.relay.private_mode && !ticket_val.empty()) {
                std::lock_guard<std::mutex> lock(mu_);
                if (ticket_gen_ == snap_gen) ticket_bind_attempted_ = true;
            }
        } else if (frame.header.type == wire::MessageType::BindAck) {
            if (frame.payload[0] == 0u) {
                if (!proof_sent) continue;
                std::lock_guard<std::mutex> lock(mu_);
                wss_relay_bound_ = true;
                return LH_OK;
            }
            if (proof_sent && cfg_.relay.private_mode && frame.payload[0] == kAckBadTicket) {
                std::lock_guard<std::mutex> lock(mu_);
                if (ticket_gen_ == snap_gen) {
                    cfg_.relay.ticket = {};
                    ticket_rejected_ = true;
                    ticket_bind_attempted_ = false;
                    ticket_ttl_at_install_ms_ = 0;
                    ticket_renew_backoff_until_ = {};
                }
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
    const stun::Endpoint ep{ip, port, is_ipv6_literal(ip)};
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
            if (!udp_relay_bound_ || relay_resolved_ips_.empty()) return false;
            dst_ip = relay_resolved_ips_[relay_ip_cursor_ % relay_resolved_ips_.size()];
            dst_port = cfg_.relay.udp_port;
        } else if (kind == PathKind::WssRelay) {
            if (!wss_relay_bound_ || wss_rebind_in_flight_ || closed_.load(std::memory_order_acquire)) return false;
        } else {
            return false;
        }
    }

    if (kind == PathKind::WssRelay) {
        lh_error_t rc = LH_ERR_IO;
        {
            std::lock_guard<std::mutex> ws_lock(wss_mu_);
            if (wss_ && wss_->is_open()) rc = wss_->send_binary(frame);
        }
        if (rc == LH_OK) {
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
    if (port != cfg_.relay.udp_port || port == 0u) return false;
    std::lock_guard<std::mutex> lock(mu_);
    return std::find(relay_resolved_ips_.begin(), relay_resolved_ips_.end(), ip) != relay_resolved_ips_.end();
}

bool TransportSession::is_validated_p2p_source(const std::string& ip, std::uint16_t port) const {
    return !p2p_active_ip_.empty() && ip == p2p_active_ip_ && port == p2p_active_port_;
}

void TransportSession::record_p2p_timeout_locked(std::chrono::steady_clock::time_point now) {
    if (!p2p_flap_armed_) return;
    p2p_flap_armed_ = false;
    p2p_flap_count_ = std::min(p2p_flap_count_ + 1u, kMaxP2pFlapExponent);
    const auto backoff = std::min(
        std::chrono::seconds(1u << (p2p_flap_count_ - 1u)),
        std::chrono::seconds(30));
    p2p_backoff_until_ = now + backoff;
    next_direct_probe_ = std::max(next_direct_probe_, p2p_backoff_until_);
    p2p_probe_streak_ = 0;
    p2p_probe_streak_peer_ = {};
}

void TransportSession::promote_path_locked(PathKind new_path, std::uint64_t rtt_us, std::chrono::steady_clock::time_point now) {
    if (new_path == PathKind::None) return;
    const PathKind old_path = active_path_;
    if (old_path != new_path) {
        if (old_path == PathKind::P2P && new_path != PathKind::P2P) {
            record_p2p_timeout_locked(now);
        }
        active_path_ = new_path;
        probed_udp_on_wss_timeout_ = false;
        next_candidate_ = 0;
        if (new_path == PathKind::P2P) {
            p2p_promoted_at_ = now;
            p2p_flap_armed_ = true;
            p2p_probe_streak_ = 0;
            p2p_probe_streak_peer_ = {};
        } else {
            next_direct_probe_ = std::max(p2p_backoff_until_, now + std::chrono::milliseconds(500));
            if (new_path == PathKind::WssRelay) {
                next_udp_recovery_probe_ = now + kRebindInterval;
            }
        }
        ++path_switches_;
    }
    rtt_us_ = rtt_us;
    last_rx_active_ = now;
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
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (pk == PathKind::P2P) {
                    record_validated_p2p_endpoint_locked(sip, sport);
                }
                promote_path_locked(pk, 0u, rx_now);
                pending_ready_frame_ = ready;
                ready_retries_left_ = 5;
                next_ready_retry_ = rx_now + std::chrono::milliseconds(50);
            }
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
        bool check_wss = false;
        { std::lock_guard<std::mutex> lock(mu_); check_wss = wss_relay_bound_ && !wss_rebind_in_flight_; }
        if (check_wss) {
            net::WsMessage msg{};
            lh_error_t rrc = LH_ERR_TIMEOUT;
            {
                std::lock_guard<std::mutex> ws_lock(wss_mu_);
                if (wss_ && wss_->is_open()) rrc = wss_->recv(msg, 20);
            }
            if (rrc == LH_OK && msg.opcode == net::WsOpcode::Binary) {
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
                    (void)send_direct({sip, sport, is_ipv6_literal(sip)}, msg2);
                } else {
                    (void)send_raw_on_path(pk, msg2);
                }
                return std::nullopt;
            }
            if (hdr.type == wire::MessageType::E2eeData && e2ee_->handshake_complete()) {
                e2ee::DecryptedFrame dec{};
                const auto rx_now = std::chrono::steady_clock::now();
                const lh_error_t drc = e2ee_->decrypt_frame(raw, dec, rx_now);
                if (drc == LH_OK) {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (pk == PathKind::P2P) {
                        record_validated_p2p_endpoint_locked(sip, sport);
                    }
                    promote_path_locked(pk, 0u, rx_now);
                    // Preserve frame 0 when SessionReady was dropped and business data unlocked the session.
                    if (dec.inner_type != e2ee::kInnerSessionReady) {
                        deferred_rx_frames_.push_back({std::move(dec), pk, sip, sport});
                    }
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
        bool check_wss = false;
        { std::lock_guard<std::mutex> lock(mu_); check_wss = wss_relay_bound_ && !wss_rebind_in_flight_; }
        if (check_wss) {
            net::WsMessage msg{};
            lh_error_t rrc = LH_ERR_TIMEOUT;
            {
                std::lock_guard<std::mutex> ws_lock(wss_mu_);
                if (wss_ && wss_->is_open()) rrc = wss_->recv(msg, 20);
            }
            if (rrc == LH_OK && msg.opcode == net::WsOpcode::Binary) {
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

    // Pad P2P probes to kMtuProbeWireBytes (1173B) so MTU blackholes cannot promote to direct P2P.
    const std::size_t body_len = (candidate_kind == PathKind::P2P) ? kMtuProbePayloadBytes : kPathProbeBaseBytes;
    std::vector<std::uint8_t> body(body_len, 0u);
    std::copy(nonce.begin(), nonce.end(), body.begin());
    write_u64_be(body.data() + 8, ts);

    std::vector<std::uint8_t> frame;
    const lh_error_t rc = e2ee_->encrypt_inner(e2ee::kInnerPathChallenge, body, frame);
    if (rc != LH_OK) return rc;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (candidate_kind == PathKind::P2P) {
            constexpr std::uint64_t kExpiryUs = 2500000u;
            bool streak_broken = false;
            direct_challenges_.erase(
                std::remove_if(direct_challenges_.begin(), direct_challenges_.end(), [&](const PendingChallenge& c) {
                    const bool expired = !c.active || (ts >= c.sent_ts_us && ts - c.sent_ts_us > kExpiryUs);
                    const bool replaced = (c.peer == peer);
                    if ((expired || replaced) && c.peer == p2p_probe_streak_peer_) streak_broken = true;
                    return expired || replaced;
                }),
                direct_challenges_.end());
            if (streak_broken) {
                p2p_probe_streak_ = 0u;
                p2p_probe_streak_peer_ = {};
            }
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

void TransportSession::dispatch_decrypted_frame(
    const e2ee::DecryptedFrame& dec,
    PathKind from_kind,
    const std::string& src_ip,
    std::uint16_t src_port,
    std::chrono::steady_clock::time_point now,
    const std::function<void(const e2ee::DecryptedFrame&, PathKind)>& on_app_frame
) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        ++rx_frames_;
        if (ready_retries_left_ > 0) {
            ready_retries_left_ = 0;
            pending_ready_frame_.clear();
        }
        if (from_kind == active_path_) {
            last_rx_active_ = now;
        }
    }

    if (dec.inner_type == e2ee::kInnerPathChallenge && dec.payload.size() >= kPathProbeBaseBytes) {
        std::vector<std::uint8_t> resp_body;
        if (from_kind == PathKind::P2P) {
            resp_body.assign(kMtuProbePayloadBytes, 0u);
            std::copy_n(dec.payload.begin(), kPathProbeBaseBytes, resp_body.begin());
        } else {
            resp_body.assign(dec.payload.begin(), dec.payload.begin() + static_cast<std::ptrdiff_t>(kPathProbeBaseBytes));
        }
        std::vector<std::uint8_t> resp;
        if (e2ee_->encrypt_inner(e2ee::kInnerPathResponse, resp_body, resp) == LH_OK) {
            if (from_kind == PathKind::P2P) {
                const stun::Endpoint source{src_ip, src_port, is_ipv6_literal(src_ip)};
                (void)send_direct(source, resp);
                bool verify_peer = false;
                const std::uint64_t now_us = steady_now_us();
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    if (cfg_.allow_p2p && active_path_ != PathKind::P2P && now >= p2p_backoff_until_) {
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

    if (dec.inner_type == e2ee::kInnerPathResponse && dec.payload.size() >= kPathProbeBaseBytes) {
        std::lock_guard<std::mutex> lock(mu_);
        const std::uint64_t now_us = steady_now_us();
        if (from_kind == PathKind::P2P) {
            if (dec.payload.size() < kMtuProbePayloadBytes) return;
            constexpr std::uint64_t kExpiryUs = 2500000u;
            bool streak_expired = false;
            direct_challenges_.erase(
                std::remove_if(direct_challenges_.begin(), direct_challenges_.end(), [&](const PendingChallenge& c) {
                    const bool expired = !c.active || (now_us >= c.sent_ts_us && now_us - c.sent_ts_us > kExpiryUs);
                    if (expired && c.peer == p2p_probe_streak_peer_) streak_expired = true;
                    return expired;
                }),
                direct_challenges_.end());
            if (streak_expired) {
                p2p_probe_streak_ = 0u;
                p2p_probe_streak_peer_ = {};
            }
            auto it = std::find_if(direct_challenges_.begin(), direct_challenges_.end(), [&](const PendingChallenge& c) {
                return c.active && c.path == PathKind::P2P && c.peer.ip == src_ip && c.peer.port == src_port
                    && std::memcmp(dec.payload.data(), c.nonce.data(), 8u) == 0;
            });
            if (it != direct_challenges_.end()) {
                const std::uint64_t echoed_ts = read_u64_be(dec.payload.data() + 8);
                const std::uint64_t rtt = (now_us >= echoed_ts) ? (now_us - echoed_ts) : 0u;
                const stun::Endpoint peer{src_ip, src_port, is_ipv6_literal(src_ip)};
                direct_challenges_.erase(it);
                if (active_path_ == PathKind::P2P) {
                    record_validated_p2p_endpoint_locked(src_ip, src_port);
                    promote_path_locked(from_kind, rtt, now);
                    return;
                }
                if (p2p_probe_streak_peer_ == peer && now - p2p_probe_streak_ts_ <= kP2pStreakWindow) {
                    ++p2p_probe_streak_;
                } else {
                    p2p_probe_streak_peer_ = peer;
                    p2p_probe_streak_ = 1u;
                }
                p2p_probe_streak_ts_ = now;
                if (p2p_probe_streak_ >= kRequiredP2pConsecutiveProbes && now >= p2p_backoff_until_) {
                    record_validated_p2p_endpoint_locked(src_ip, src_port);
                    promote_path_locked(from_kind, rtt, now);
                } else if (p2p_probe_streak_ == 1u && now >= p2p_backoff_until_) {
                    next_direct_probe_ = std::max(p2p_backoff_until_, std::min(next_direct_probe_, now + kP2pConfirmProbeDelay));
                }
            }
        } else if (relay_challenge_.active && relay_challenge_.path == from_kind
                   && std::memcmp(dec.payload.data(), relay_challenge_.nonce.data(), 8u) == 0) {
            const std::uint64_t echoed_ts = read_u64_be(dec.payload.data() + 8);
            const std::uint64_t rtt = (now_us >= echoed_ts) ? (now_us - echoed_ts) : 0u;
            relay_challenge_.active = false;
            if (path_priority(from_kind) >= path_priority(active_path_) || now - last_rx_active_ >= cfg_.path_timeout) {
                promote_path_locked(from_kind, rtt, now);
            }
        }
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
    if (from_kind == PathKind::P2P && !is_path_ctrl) {
        std::lock_guard<std::mutex> lock(mu_);
        if (!is_validated_p2p_source(src_ip, src_port)) {
            ++ignored_spoofs_;
            return;
        }
    }
    dispatch_decrypted_frame(dec, from_kind, src_ip, src_port, now, on_app_frame);
}

void TransportSession::poll_relay_recovery() {
    using namespace std::chrono_literals;
    std::future<RelayTicket> done_ticket;
    std::future<lh_error_t> done_wss;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (ticket_renewal_.valid() && ticket_renewal_.wait_for(0s) == std::future_status::ready) {
            done_ticket = std::move(ticket_renewal_);
        }
        if (wss_rebind_.valid() && wss_rebind_.wait_for(0s) == std::future_status::ready) {
            done_wss = std::move(wss_rebind_);
        }
    }
    if (done_ticket.valid()) {
        auto ticket = done_ticket.get();
        if (!ticket.value.empty()) {
            std::lock_guard<std::mutex> lock(mu_);
            install_ticket_locked(std::move(ticket), std::chrono::steady_clock::now(), true);
            next_relay_probe_ = {};
            next_rebind_ = {};
            next_udp_recovery_probe_ = {};
        }
    }
    if (done_wss.valid()) {
        const lh_error_t rc = done_wss.get();
        {
            std::lock_guard<std::mutex> lock(mu_);
            wss_rebind_in_flight_ = false;
            if (rc == LH_OK) next_relay_probe_ = {};
        }
        if (rc != LH_OK) {
            std::lock_guard<std::mutex> ws_lock(wss_mu_);
            if (wss_) wss_->close();
        }
    }
}

void TransportSession::rebind_relay(PathKind path) {
    bool need_renew = false;
    bool renewal_in_flight = false;
    std::function<std::future<RelayTicket>()> renew_fn;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (closed_.load(std::memory_order_acquire)) return;
        const auto now = std::chrono::steady_clock::now();
        need_renew = cfg_.relay.private_mode && ticket_needs_renewal_locked(now);
        renewal_in_flight = ticket_renewal_.valid();
        if (need_renew && !renewal_in_flight) {
            renew_fn = cfg_.relay.renew_ticket;
        }
    }
    if (need_renew) {
        if (!renewal_in_flight && renew_fn) {
            auto fut = renew_fn();
            if (fut.valid()) {
                std::lock_guard<std::mutex> lock(mu_);
                if (!closed_.load(std::memory_order_acquire) && !ticket_renewal_.valid()) {
                    ticket_renewal_ = std::move(fut);
                }
            }
        }
        return;
    }
    if (path == PathKind::UdpRelay) {
        refresh_relay_ips(true);
        UdpBind bind{};
        if (start_udp_bind(bind) == LH_OK) {
            std::lock_guard<std::mutex> lock(mu_);
            if (!closed_.load(std::memory_order_acquire)) {
                rebind_ = bind;
            }
        } else {
            std::lock_guard<std::mutex> lock(mu_);
            rebind_.reset();
        }
    } else if (path == PathKind::WssRelay) {
        std::lock_guard<std::mutex> lock(mu_);
        if (closed_.load(std::memory_order_acquire) || wss_rebind_in_flight_ || wss_rebind_.valid()) return;
        wss_rebind_in_flight_ = true;
        wss_relay_bound_ = false;
        wss_rebind_ = std::async(std::launch::async, [this]() {
            if (closed_.load(std::memory_order_acquire)) return LH_ERR_INVALID_STATE;
            {
                std::lock_guard<std::mutex> ws_lock(wss_mu_);
                if (wss_ && wss_->is_open()) wss_->close();
            }
            return prewarm_wss_relay();
        });
    }
}

void TransportSession::check_liveness_and_fallback(std::chrono::steady_clock::time_point now) {
    poll_relay_recovery();
    bool ws_open = false;
    {
        std::lock_guard<std::mutex> ws_lock(wss_mu_);
        ws_open = wss_ && wss_->is_open();
    }
    PathKind active = PathKind::None;
    bool need_ping = false;
    PathKind fallback = PathKind::None;
    bool rebind = false;
    bool udp_recovery = false;
    std::vector<stun::Endpoint> direct_probes;
    {
        std::lock_guard<std::mutex> lock(mu_);
        active = active_path_;
        if (active == PathKind::None) return;
        if (active == PathKind::P2P && p2p_flap_count_ > 0u && now - last_rx_active_ < cfg_.path_timeout
            && now - p2p_promoted_at_ >= kP2pStableResetWindow) {
            p2p_flap_count_ = 0u;
        }
        if (active != PathKind::P2P && cfg_.allow_p2p && !p2p_candidates_.empty() && now >= next_direct_probe_) {
            const bool confirm_streak = (p2p_probe_streak_ == 1u && !p2p_probe_streak_peer_.ip.empty());
            if (confirm_streak) {
                direct_probes.push_back(p2p_probe_streak_peer_);
            }
            const std::size_t step_count = std::min<std::size_t>(2u, p2p_candidates_.size());
            bool wrapped = false;
            for (std::size_t i = 0; i < step_count; ++i) {
                const auto& cand = p2p_candidates_[next_candidate_];
                if (!confirm_streak || !(cand == p2p_probe_streak_peer_)) {
                    direct_probes.push_back(cand);
                }
                next_candidate_ = (next_candidate_ + 1u) % p2p_candidates_.size();
                if (next_candidate_ == 0u) wrapped = true;
            }
            next_direct_probe_ = now + (wrapped ? std::chrono::milliseconds(1500) : std::chrono::milliseconds(250));
        }

        const bool has_udp_relay = cfg_.relay.enabled && !cfg_.relay.udp_host.empty() && cfg_.relay.udp_port > 0u && udp_.is_open();
        // While on WSS fallback, periodically rebind and probe UDP Relay so transient UDP drops recover.
        if (active == PathKind::WssRelay && has_udp_relay && !wss_rebind_in_flight_ && !rebind_.has_value()
            && now >= next_udp_recovery_probe_) {
            udp_recovery = true;
            next_udp_recovery_probe_ = now + kRebindInterval;
        }

        if (now - last_rx_active_ < cfg_.path_timeout) {
            next_relay_probe_ = {};
            next_rebind_ = {};
            if (active == PathKind::UdpRelay) {
                rebind_.reset();
            }
        } else if (now >= next_relay_probe_) {
            const bool need_ticket = cfg_.relay.private_mode && ticket_needs_renewal_locked(now);
            if (active == PathKind::P2P) {
                record_p2p_timeout_locked(now);
                if (udp_relay_bound_) {
                    fallback = PathKind::UdpRelay;
                    rebind = now >= next_rebind_;
                } else if (cfg_.relay.enabled && !cfg_.relay.wss_url.empty() && !wss_rebind_in_flight_ && wss_relay_bound_) {
                    fallback = PathKind::WssRelay;
                    rebind = (!ws_open || need_ticket) && now >= next_rebind_;
                } else if (has_udp_relay) {
                    fallback = PathKind::UdpRelay;
                    rebind = now >= next_rebind_;
                } else if (cfg_.relay.enabled && !cfg_.relay.wss_url.empty() && !wss_rebind_in_flight_) {
                    fallback = PathKind::WssRelay;
                    rebind = (!wss_relay_bound_ || !ws_open || need_ticket) && now >= next_rebind_;
                }
            } else if (active == PathKind::UdpRelay) {
                udp_relay_bound_ = false;
                if (cfg_.relay.enabled && !cfg_.relay.wss_url.empty() && !wss_rebind_in_flight_) {
                    fallback = PathKind::WssRelay;
                    rebind = (!wss_relay_bound_ || !ws_open || need_ticket) && now >= next_rebind_;
                } else if (has_udp_relay) {
                    fallback = PathKind::UdpRelay;
                    rebind = now >= next_rebind_;
                }
            } else if (active == PathKind::WssRelay) {
                // Probe bound UdpRelay once (and avoid interrupting an in-flight UDP bind) before rebinding WSS,
                // otherwise a peer that already recovered to UdpRelay makes WSS timeout steal the relay slot back.
                if (udp_relay_bound_ && has_udp_relay && !probed_udp_on_wss_timeout_) {
                    probed_udp_on_wss_timeout_ = true;
                    fallback = PathKind::UdpRelay;
                    rebind = false;
                } else if (rebind_.has_value()) {
                    // Wait for the in-flight UDP recovery bind attempt to resolve.
                } else {
                    wss_relay_bound_ = false;
                    probed_udp_on_wss_timeout_ = false;
                    if (cfg_.relay.enabled && !cfg_.relay.wss_url.empty() && !wss_rebind_in_flight_) {
                        fallback = PathKind::WssRelay;
                        rebind = now >= next_rebind_;
                    }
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
    if (udp_recovery && !(rebind && fallback == PathKind::UdpRelay)) {
        rebind_relay(PathKind::UdpRelay);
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

    std::vector<BufferedFrame> deferred;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!deferred_rx_frames_.empty()) deferred.swap(deferred_rx_frames_);
    }
    for (const auto& bf : deferred) {
        dispatch_decrypted_frame(bf.frame, bf.from_kind, bf.src_ip, bf.src_port, now, on_app_frame);
    }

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
        std::lock_guard<std::mutex> lock(mu_);
        check_wss = wss_relay_bound_ && !wss_rebind_in_flight_;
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
            if (pk == PathKind::UdpRelay) {
                std::optional<UdpBind> active_rebind;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    active_rebind = rebind_;
                }
                if (active_rebind) {
                    const bool was_proof_sent = active_rebind->proof_sent;
                    const auto result = handle_udp_bind_reply(*active_rebind, raw);
                    if (result) {
                        bool bound_ok = false;
                        {
                            std::lock_guard<std::mutex> lock(mu_);
                            if (rebind_ && rebind_->nonce == active_rebind->nonce) rebind_.reset();
                            if (*result == LH_OK) {
                                udp_relay_bound_ = true;
                                probed_udp_on_wss_timeout_ = false;
                                if (active_path_ == PathKind::WssRelay) {
                                    next_relay_probe_ = now + cfg_.path_timeout;
                                }
                                bound_ok = true;
                            }
                        }
                        if (bound_ok) (void)send_path_challenge(pk);
                        continue;
                    }
                    if (!was_proof_sent && active_rebind->proof_sent) {
                        std::lock_guard<std::mutex> lock(mu_);
                        if (rebind_ && rebind_->nonce == active_rebind->nonce) {
                            rebind_->proof_sent = true;
                            rebind_->ticket_gen = active_rebind->ticket_gen;
                            rebind_->has_ticket = active_rebind->has_ticket;
                        }
                        continue;
                    }
                }
            }
            handle_incoming_frame(raw, pk, sip, sport, on_app_frame);
        }
    }

    if (check_wss) {
        for (int i = 0; i < 32; ++i) {
            net::WsMessage msg{};
            lh_error_t rrc = LH_ERR_IO;
            {
                std::lock_guard<std::mutex> ws_lock(wss_mu_);
                if (!wss_ || !wss_->is_open()) break;
                rrc = wss_->recv(msg, i == 0 ? 5 : 2);
            }
            if (rrc != LH_OK) break;
            if (msg.opcode != net::WsOpcode::Binary) continue;
            handle_incoming_frame(msg.data, PathKind::WssRelay, {}, 0u, on_app_frame);
        }
    }
    return LH_OK;
}

}
