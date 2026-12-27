#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace lighthop::stun {

struct Endpoint {
    std::string ip;
    std::uint16_t port = 0;
    bool is_ipv6 = false;

    bool operator==(const Endpoint& o) const noexcept {
        return ip == o.ip && port == o.port && is_ipv6 == o.is_ipv6;
    }
};

std::vector<std::uint8_t> build_binding_request(const std::array<std::uint8_t, 12>& tx_id);

bool parse_binding_response(
    std::span<const std::uint8_t> datagram,
    const std::array<std::uint8_t, 12>& expected_tx_id,
    Endpoint& out_mapped
);

std::vector<Endpoint> enumerate_local_candidates(std::uint16_t local_port);
std::size_t prioritize_local_candidates(std::vector<Endpoint>& peers);

}
