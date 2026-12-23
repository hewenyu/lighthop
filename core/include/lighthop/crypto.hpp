#pragma once

#include "lighthop_core.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace lighthop::crypto {

inline constexpr std::size_t kAeadKeyBytes = 32;
inline constexpr std::size_t kAeadNonceBytes = 12;
inline constexpr std::size_t kAeadTagBytes = 16;

bool ensure_initialized() noexcept;

bool random_bytes(void* buffer, std::size_t size) noexcept;

std::string random_hex(std::size_t byte_count);

bool constant_time_equals(std::string_view lhs, std::string_view rhs) noexcept;

void secure_zero(void* data, std::size_t size) noexcept;

void secure_zero(std::string& value) noexcept;

lh_error_t aead_encrypt(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> nonce,
    std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> plaintext,
    std::vector<std::uint8_t>& ciphertext_out
);

lh_error_t aead_decrypt(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> nonce,
    std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> ciphertext,
    std::vector<std::uint8_t>& plaintext_out
);

}
