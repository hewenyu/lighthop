#include "lighthop/stun.hpp"
#include "lighthop/wire.hpp"

#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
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

std::vector<Endpoint> enumerate_local_candidates(std::uint16_t local_port) {
    std::vector<Endpoint> out;
    if (local_port == 0u) return out;
#ifdef _WIN32
    ULONG buf_len = 16384u;
    std::vector<std::uint8_t> buf(buf_len);
    auto* addrs = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    if (::GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &buf_len) == ERROR_SUCCESS) {
        for (auto* a = addrs; a != nullptr; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp) continue;
            for (auto* u = a->FirstUnicastAddress; u != nullptr; u = u->Next) {
                if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET) {
                    const auto* sin = reinterpret_cast<const sockaddr_in*>(u->Address.lpSockaddr);
                    char text[INET_ADDRSTRLEN]{};
                    if (::inet_ntop(AF_INET, &sin->sin_addr, text, sizeof(text)) != nullptr) {
                        out.push_back(Endpoint{text, local_port, false});
                    }
                }
            }
        }
    }
#else
    struct ifaddrs* ifaddr = nullptr;
    if (::getifaddrs(&ifaddr) == 0 && ifaddr != nullptr) {
        for (auto* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (ifa->ifa_addr == nullptr) continue;
            if (ifa->ifa_addr->sa_family == AF_INET) {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
                char text[INET_ADDRSTRLEN]{};
                if (::inet_ntop(AF_INET, &sin->sin_addr, text, sizeof(text)) != nullptr) {
                    Endpoint ep{text, local_port, false};
                    bool dup = false;
                    for (const auto& existing : out) {
                        if (existing == ep) { dup = true; break; }
                    }
                    if (!dup) out.push_back(std::move(ep));
                }
            }
        }
        ::freeifaddrs(ifaddr);
    }
#endif
    return out;
}

}
