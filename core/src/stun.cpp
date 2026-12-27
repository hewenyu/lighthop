#include "lighthop/stun.hpp"
#include "lighthop/wire.hpp"

#include <algorithm>
#include <cstring>
#include <set>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace lighthop::stun {

namespace {

constexpr std::uint16_t kBindingRequest = 0x0001u;
constexpr std::uint16_t kBindingSuccess = 0x0101u;
constexpr std::uint16_t kAttrXorMappedAddr = 0x0020u;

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

std::uint16_t read_u16_be(const std::uint8_t* src) noexcept {
    return static_cast<std::uint16_t>((static_cast<unsigned>(src[0]) << 8) | static_cast<unsigned>(src[1]));
}

std::uint32_t read_u32_be(const std::uint8_t* src) noexcept {
    return (static_cast<std::uint32_t>(src[0]) << 24)
        | (static_cast<std::uint32_t>(src[1]) << 16)
        | (static_cast<std::uint32_t>(src[2]) << 8)
        | static_cast<std::uint32_t>(src[3]);
}

}

std::vector<std::uint8_t> build_binding_request(const std::array<std::uint8_t, 12>& tx_id) {
    std::vector<std::uint8_t> out(wire::kStunHeaderBytes, 0u);
    write_u16_be(out.data(), kBindingRequest);
    write_u16_be(out.data() + 2, 0u);
    write_u32_be(out.data() + 4, wire::kStunMagicCookie);
    std::memcpy(out.data() + 8, tx_id.data(), tx_id.size());
    return out;
}

bool parse_binding_response(
    std::span<const std::uint8_t> datagram,
    const std::array<std::uint8_t, 12>& expected_tx_id,
    Endpoint& out_mapped
) {
    wire::DatagramKind kind{};
    if (wire::classify_datagram(datagram, kind) != wire::WireError::Ok || kind != wire::DatagramKind::Stun) {
        return false;
    }
    if (read_u16_be(datagram.data()) != kBindingSuccess) return false;
    if (read_u32_be(datagram.data() + 4) != wire::kStunMagicCookie) return false;
    if (std::memcmp(datagram.data() + 8, expected_tx_id.data(), expected_tx_id.size()) != 0) return false;

    const std::size_t msg_len = read_u16_be(datagram.data() + 2);
    const std::size_t end = wire::kStunHeaderBytes + msg_len;
    std::size_t pos = wire::kStunHeaderBytes;
    while (pos + 4u <= end) {
        const std::uint16_t attr_type = read_u16_be(datagram.data() + pos);
        const std::uint16_t attr_len = read_u16_be(datagram.data() + pos + 2);
        const std::size_t padded = (static_cast<std::size_t>(attr_len) + 3u) & ~std::size_t{3};
        if (pos + 4u + padded > end) return false;

        if (attr_type == kAttrXorMappedAddr && attr_len >= 8u) {
            const std::uint8_t family = datagram[pos + 5u];
            const std::uint16_t xport = read_u16_be(datagram.data() + pos + 6u);
            const std::uint16_t port = static_cast<std::uint16_t>(xport ^ static_cast<std::uint16_t>(wire::kStunMagicCookie >> 16));
            if (family == 0x01u && attr_len == 8u) {
                std::uint8_t ip4[4];
                std::uint8_t cookie_bytes[4];
                write_u32_be(cookie_bytes, wire::kStunMagicCookie);
                for (int i = 0; i < 4; ++i) {
                    ip4[i] = static_cast<std::uint8_t>(datagram[pos + 8u + static_cast<std::size_t>(i)] ^ cookie_bytes[i]);
                }
                char buf[INET_ADDRSTRLEN]{};
                if (::inet_ntop(AF_INET, ip4, buf, sizeof(buf)) == nullptr) return false;
                out_mapped = Endpoint{buf, port, false};
                return true;
            }
            if (family == 0x02u && attr_len == 20u) {
                std::uint8_t ip6[16];
                std::uint8_t xkey[16];
                write_u32_be(xkey, wire::kStunMagicCookie);
                std::memcpy(xkey + 4, expected_tx_id.data(), 12u);
                for (int i = 0; i < 16; ++i) {
                    ip6[i] = static_cast<std::uint8_t>(datagram[pos + 8u + static_cast<std::size_t>(i)] ^ xkey[i]);
                }
                char buf[INET6_ADDRSTRLEN]{};
                if (::inet_ntop(AF_INET6, ip6, buf, sizeof(buf)) == nullptr) return false;
                out_mapped = Endpoint{buf, port, true};
                return true;
            }
        }
        pos += 4u + padded;
    }
    return false;
}

namespace {

struct InterfaceAddress {
    std::uint32_t ip = 0u;
    std::uint32_t mask = 0u;
    bool is_loopback = false;
    bool is_tunnel = false;
};

bool is_ipv4_loopback(std::uint32_t ip) noexcept {
    return (ip >> 24) == 127u;
}

bool is_ipv4_link_local(std::uint32_t ip) noexcept {
    return (ip & 0xffff0000u) == 0xa9fe0000u;
}

bool is_ipv4_private_or_cgnat(std::uint32_t ip) noexcept {
    return (ip & 0xff000000u) == 0x0a000000u
        || (ip & 0xfff00000u) == 0xac100000u
        || (ip & 0xffff0000u) == 0xc0a80000u
        || (ip & 0xffc00000u) == 0x64400000u;
}

std::vector<InterfaceAddress> active_interfaces() {
    std::vector<InterfaceAddress> out;
#ifdef _WIN32
    ULONG buf_len = 16384u;
    for (int attempt = 0; attempt < 3; ++attempt) {
        std::vector<std::uint8_t> buf(buf_len);
        auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        const auto status = ::GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &buf_len);
        if (status == ERROR_BUFFER_OVERFLOW) continue;
        if (status != ERROR_SUCCESS) break;
        for (auto* a = addrs; a != nullptr; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp) continue;
            const bool adapter_loopback = (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK);
            const bool adapter_tunnel = (a->IfType == IF_TYPE_TUNNEL);
            for (auto* u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
                if (!u->Address.lpSockaddr || u->Address.lpSockaddr->sa_family != AF_INET) continue;
                const auto* sin = reinterpret_cast<const sockaddr_in*>(u->Address.lpSockaddr);
                const std::uint32_t ip = ntohl(sin->sin_addr.s_addr);
                const auto prefix = u->OnLinkPrefixLength;
                const std::uint32_t mask = (prefix > 0u && prefix <= 32u) ? (0xffffffffu << (32u - prefix)) : 0u;
                out.push_back({ip, mask, adapter_loopback || is_ipv4_loopback(ip), adapter_tunnel});
            }
        }
        break;
    }
#else
    struct ifaddrs* ifaddr = nullptr;
    if (::getifaddrs(&ifaddr) != 0 || !ifaddr) return out;
    for (auto* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!(ifa->ifa_flags & IFF_UP) || !ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        const auto* sin = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
        const auto* mask = reinterpret_cast<const sockaddr_in*>(ifa->ifa_netmask);
        const std::uint32_t ip = ntohl(sin->sin_addr.s_addr);
        const bool is_loop = ((ifa->ifa_flags & IFF_LOOPBACK) != 0u) || is_ipv4_loopback(ip);
        const bool is_tun = (ifa->ifa_flags & IFF_POINTOPOINT) != 0u;
        out.push_back({ip, mask ? ntohl(mask->sin_addr.s_addr) : 0u, is_loop, is_tun});
    }
    ::freeifaddrs(ifaddr);
#endif
    return out;
}

}

std::vector<Endpoint> enumerate_local_candidates(std::uint16_t local_port) {
    std::vector<Endpoint> out;
    if (local_port == 0u) return out;
    std::vector<std::uint32_t> phys_private, phys_other, tunnel, loopback;
    std::set<std::uint32_t> seen;
    for (const auto& addr : active_interfaces()) {
        if (addr.ip < 0x01000000u || addr.ip >= 0xe0000000u) continue;
        if (is_ipv4_link_local(addr.ip)) continue;
        if (!seen.insert(addr.ip).second) continue;
        if (addr.is_loopback) {
            loopback.push_back(addr.ip);
        } else if (addr.is_tunnel) {
            tunnel.push_back(addr.ip);
        } else if (is_ipv4_private_or_cgnat(addr.ip)) {
            phys_private.push_back(addr.ip);
        } else {
            phys_other.push_back(addr.ip);
        }
    }
    auto append_ips = [&](const std::vector<std::uint32_t>& ips) {
        for (std::uint32_t host_ip : ips) {
            const auto net_ip = htonl(host_ip);
            char text[INET_ADDRSTRLEN]{};
            if (!::inet_ntop(AF_INET, &net_ip, text, sizeof(text))) continue;
            out.push_back(Endpoint{text, local_port, false});
        }
    };
    append_ips(phys_private);
    append_ips(phys_other);
    append_ips(tunnel);
    append_ips(loopback);
    return out;
}

std::size_t prioritize_local_candidates(std::vector<Endpoint>& peers) {
    const auto interfaces = active_interfaces();
    struct RankedPeer {
        std::uint32_t mask;
        std::size_t order;
        Endpoint ep;
    };
    std::vector<RankedPeer> tier1_phys;
    std::vector<RankedPeer> tier1_tun;
    std::vector<Endpoint> tier2_private;
    std::vector<Endpoint> tier3_public;
    std::vector<Endpoint> tier4_link_local;
    std::vector<Endpoint> tier4_loopback;
    std::set<std::pair<std::uint32_t, std::uint16_t>> seen;

    std::size_t order = 0;
    for (auto& peer : peers) {
        in_addr addr{};
        if (peer.is_ipv6 || peer.port == 0u || peer.ip.find('\0') != std::string::npos
            || ::inet_pton(AF_INET, peer.ip.c_str(), &addr) != 1) {
            continue;
        }
        const std::uint32_t ip = ntohl(addr.s_addr);
        if (ip < 0x01000000u || ip >= 0xe0000000u || !seen.emplace(ip, peer.port).second) continue;
        if (is_ipv4_loopback(ip)) {
            tier4_loopback.push_back(std::move(peer));
            continue;
        }
        if (is_ipv4_link_local(ip)) {
            tier4_link_local.push_back(std::move(peer));
            continue;
        }

        std::uint32_t best_phys_mask = 0u;
        std::uint32_t best_tun_mask = 0u;
        for (const auto& iface : interfaces) {
            if (iface.is_loopback || iface.mask == 0u) continue;
            if ((ip & iface.mask) != (iface.ip & iface.mask)) continue;
            if (iface.is_tunnel) {
                if (iface.mask > best_tun_mask) best_tun_mask = iface.mask;
            } else {
                if (iface.mask > best_phys_mask) best_phys_mask = iface.mask;
            }
        }
        const std::uint32_t best_mask = best_phys_mask > 0u ? best_phys_mask : best_tun_mask;
        if (best_mask > 0u && best_mask < 0xfffffffeu) {
            const std::uint32_t host = ip & ~best_mask;
            if (host == 0u || host == ~best_mask) continue;
        }

        if (best_phys_mask > 0u) {
            tier1_phys.push_back({best_phys_mask, order++, std::move(peer)});
        } else if (best_tun_mask > 0u) {
            tier1_tun.push_back({best_tun_mask, order++, std::move(peer)});
        } else if (is_ipv4_private_or_cgnat(ip)) {
            tier2_private.push_back(std::move(peer));
        } else {
            tier3_public.push_back(std::move(peer));
        }
    }

    auto cmp = [](const RankedPeer& a, const RankedPeer& b) {
        if (a.mask != b.mask) return a.mask > b.mask;
        return a.order < b.order;
    };
    std::sort(tier1_phys.begin(), tier1_phys.end(), cmp);
    std::sort(tier1_tun.begin(), tier1_tun.end(), cmp);

    const std::size_t local_count = tier1_phys.size() + tier1_tun.size() + tier2_private.size();
    peers.clear();
    peers.reserve(local_count + tier3_public.size() + tier4_link_local.size() + tier4_loopback.size());
    for (auto& r : tier1_phys) peers.push_back(std::move(r.ep));
    for (auto& r : tier1_tun) peers.push_back(std::move(r.ep));
    for (auto& ep : tier2_private) peers.push_back(std::move(ep));
    for (auto& ep : tier3_public) peers.push_back(std::move(ep));
    for (auto& ep : tier4_link_local) peers.push_back(std::move(ep));
    for (auto& ep : tier4_loopback) peers.push_back(std::move(ep));
    return local_count;
}

}
