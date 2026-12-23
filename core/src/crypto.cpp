#include "lighthop/crypto.hpp"

#include <sodium.h>

#include <stdexcept>

namespace lighthop::crypto {

static_assert(kAeadKeyBytes == crypto_aead_chacha20poly1305_ietf_KEYBYTES);
static_assert(kAeadNonceBytes == crypto_aead_chacha20poly1305_ietf_NPUBBYTES);
static_assert(kAeadTagBytes == crypto_aead_chacha20poly1305_ietf_ABYTES);

bool ensure_initialized() noexcept {
    return sodium_init() >= 0;
}

bool random_bytes(void* buffer, std::size_t size) noexcept {
    if (!ensure_initialized()) return false;
    if (size == 0) return true;
    if (buffer == nullptr) return false;
    randombytes_buf(buffer, size);
    return true;
}

std::string random_hex(std::size_t byte_count) {
    if (!ensure_initialized()) {
        throw std::runtime_error("libsodium initialization failed");
    }
    std::vector<std::uint8_t> raw(byte_count);
    if (byte_count > 0) {
        randombytes_buf(raw.data(), raw.size());
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.resize(byte_count * 2u);
    for (std::size_t i = 0; i < byte_count; ++i) {
        hex[i * 2u] = kHex[(raw[i] >> 4) & 0x0fu];
        hex[i * 2u + 1u] = kHex[raw[i] & 0x0fu];
    }
    if (!raw.empty()) {
        sodium_memzero(raw.data(), raw.size());
    }
    return hex;
}

bool constant_time_equals(std::string_view lhs, std::string_view rhs) noexcept {
    if (lhs.size() != rhs.size()) return false;
    if (lhs.empty()) return true;
    return sodium_memcmp(lhs.data(), rhs.data(), lhs.size()) == 0;
}

void secure_zero(void* data, std::size_t size) noexcept {
    if (data != nullptr && size > 0) {
        sodium_memzero(data, size);
    }
}

void secure_zero(std::string& value) noexcept {
    if (!value.empty()) {
        sodium_memzero(value.data(), value.size());
        value.clear();
    }
}

lh_error_t aead_encrypt(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> nonce,
    std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> plaintext,
    std::vector<std::uint8_t>& ciphertext_out
) {
    if (!ensure_initialized()) return LH_ERR_CRYPTO;
    if (key.size() != kAeadKeyBytes || nonce.size() != kAeadNonceBytes) {
        return LH_ERR_INVALID_ARG;
    }

    ciphertext_out.resize(plaintext.size() + kAeadTagBytes);
    unsigned long long out_len = 0;
    const int rc = crypto_aead_chacha20poly1305_ietf_encrypt(
        ciphertext_out.data(),
        &out_len,
        plaintext.empty() ? nullptr : plaintext.data(),
        static_cast<unsigned long long>(plaintext.size()),
        aad.empty() ? nullptr : aad.data(),
        static_cast<unsigned long long>(aad.size()),
        nullptr,
        nonce.data(),
        key.data()
    );
    if (rc != 0) {
        ciphertext_out.clear();
        return LH_ERR_CRYPTO;
    }
    ciphertext_out.resize(static_cast<std::size_t>(out_len));
    return LH_OK;
}

lh_error_t aead_decrypt(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> nonce,
    std::span<const std::uint8_t> aad,
    std::span<const std::uint8_t> ciphertext,
    std::vector<std::uint8_t>& plaintext_out
) {
    if (!ensure_initialized()) return LH_ERR_CRYPTO;
    if (key.size() != kAeadKeyBytes || nonce.size() != kAeadNonceBytes) {
        return LH_ERR_INVALID_ARG;
    }
    if (ciphertext.size() < kAeadTagBytes) {
        plaintext_out.clear();
        return LH_ERR_CRYPTO;
    }

    plaintext_out.resize(ciphertext.size() - kAeadTagBytes);
    unsigned long long out_len = 0;
    const int rc = crypto_aead_chacha20poly1305_ietf_decrypt(
        plaintext_out.empty() ? nullptr : plaintext_out.data(),
        &out_len,
        nullptr,
        ciphertext.data(),
        static_cast<unsigned long long>(ciphertext.size()),
        aad.empty() ? nullptr : aad.data(),
        static_cast<unsigned long long>(aad.size()),
        nonce.data(),
        key.data()
    );
    if (rc != 0) {
        plaintext_out.clear();
        return LH_ERR_CRYPTO;
    }
    plaintext_out.resize(static_cast<std::size_t>(out_len));
    return LH_OK;
}

}
