#pragma once

#include "lighthop_core.h"

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace lighthop::crypto {

inline constexpr std::size_t kEd25519PublicKeyBytes = 32;
inline constexpr std::size_t kEd25519SecretKeyBytes = 64;
inline constexpr std::size_t kEd25519SignatureBytes = 64;
inline constexpr std::size_t kX25519KeyBytes = 32;
inline constexpr std::size_t kBlake2b256Bytes = 32;

struct Ed25519KeyPair {
    std::array<std::uint8_t, kEd25519PublicKeyBytes> pk{};
    std::array<std::uint8_t, kEd25519SecretKeyBytes> sk{};

    Ed25519KeyPair() = default;
    ~Ed25519KeyPair();

    Ed25519KeyPair(const Ed25519KeyPair&) = default;
    Ed25519KeyPair& operator=(const Ed25519KeyPair&) = default;
    Ed25519KeyPair(Ed25519KeyPair&& other) noexcept;
    Ed25519KeyPair& operator=(Ed25519KeyPair&& other) noexcept;

    static lh_error_t generate(Ed25519KeyPair& out) noexcept;
    static lh_error_t from_seed(std::span<const std::uint8_t, 32> seed, Ed25519KeyPair& out) noexcept;

    void wipe() noexcept;
    std::string public_key_hex() const;
    std::string fingerprint_hex() const;
    lh_error_t sign(std::span<const std::uint8_t> message, std::array<std::uint8_t, kEd25519SignatureBytes>& sig_out) const noexcept;
};

bool ed25519_verify(
    std::span<const std::uint8_t, kEd25519PublicKeyBytes> pk,
    std::span<const std::uint8_t> message,
    std::span<const std::uint8_t, kEd25519SignatureBytes> sig
) noexcept;

std::string bytes_to_hex(std::span<const std::uint8_t> bytes);
bool hex_to_bytes(std::string_view hex, std::vector<std::uint8_t>& out);
std::string blake2b_256_hex(std::span<const std::uint8_t> data);
void blake2b_256(std::span<const std::uint8_t> data, std::array<std::uint8_t, kBlake2b256Bytes>& out) noexcept;

enum class TofuStatus {
    FirstUsePinned,
    PinnedMatch,
    Mismatch,
};

struct TofuResult {
    TofuStatus status = TofuStatus::FirstUsePinned;
    std::array<std::uint8_t, kEd25519PublicKeyBytes> existing_pk{};
    std::array<std::uint8_t, kEd25519PublicKeyBytes> received_pk{};
};

class IKeyStore {
public:
    virtual ~IKeyStore() = default;

    virtual lh_error_t load_or_create_device_identity(std::string_view slot_name, Ed25519KeyPair& out) = 0;
    virtual lh_error_t save_secret_blob(std::string_view key, std::span<const std::uint8_t> data) = 0;
    virtual lh_error_t load_secret_blob(std::string_view key, std::vector<std::uint8_t>& out, bool& found) = 0;
    virtual lh_error_t delete_secret_blob(std::string_view key) = 0;

    virtual lh_error_t check_or_pin_peer(
        std::string_view server_origin,
        std::string_view host_device_id,
        std::span<const std::uint8_t, kEd25519PublicKeyBytes> peer_pk,
        TofuResult& out
    ) = 0;

    virtual lh_error_t trust_new_peer_key(
        std::string_view server_origin,
        std::string_view host_device_id,
        std::span<const std::uint8_t, kEd25519PublicKeyBytes> expected_new_pk
    ) = 0;
};

class InMemoryKeyStore final : public IKeyStore {
public:
    lh_error_t load_or_create_device_identity(std::string_view slot_name, Ed25519KeyPair& out) override;
    lh_error_t save_secret_blob(std::string_view key, std::span<const std::uint8_t> data) override;
    lh_error_t load_secret_blob(std::string_view key, std::vector<std::uint8_t>& out, bool& found) override;
    lh_error_t delete_secret_blob(std::string_view key) override;

    lh_error_t check_or_pin_peer(
        std::string_view server_origin,
        std::string_view host_device_id,
        std::span<const std::uint8_t, kEd25519PublicKeyBytes> peer_pk,
        TofuResult& out
    ) override;

    lh_error_t trust_new_peer_key(
        std::string_view server_origin,
        std::string_view host_device_id,
        std::span<const std::uint8_t, kEd25519PublicKeyBytes> expected_new_pk
    ) override;

private:
    std::mutex mu_;
    std::map<std::string, std::vector<std::uint8_t>> blobs_;
    std::map<std::string, std::array<std::uint8_t, kEd25519PublicKeyBytes>> pins_;
};

// SealedFileKeyStore encrypts all secrets and device keys at rest using XChaCha20-Poly1305-IETF
// with a wrapping key protected by Windows DPAPI, macOS/iOS Keychain (opt-in), or 0600 owner-only keyfile.
class SealedFileKeyStore final : public IKeyStore {
public:
    explicit SealedFileKeyStore(std::string directory_utf8, bool use_os_keychain = false);
    ~SealedFileKeyStore() override;

    lh_error_t load_or_create_device_identity(std::string_view slot_name, Ed25519KeyPair& out) override;
    lh_error_t save_secret_blob(std::string_view key, std::span<const std::uint8_t> data) override;
    lh_error_t load_secret_blob(std::string_view key, std::vector<std::uint8_t>& out, bool& found) override;
    lh_error_t delete_secret_blob(std::string_view key) override;

    lh_error_t check_or_pin_peer(
        std::string_view server_origin,
        std::string_view host_device_id,
        std::span<const std::uint8_t, kEd25519PublicKeyBytes> peer_pk,
        TofuResult& out
    ) override;

    lh_error_t trust_new_peer_key(
        std::string_view server_origin,
        std::string_view host_device_id,
        std::span<const std::uint8_t, kEd25519PublicKeyBytes> expected_new_pk
    ) override;

private:
    lh_error_t ensure_master_key_locked(std::array<std::uint8_t, 32>& key_out);
    std::string blob_path(std::string_view kind, std::string_view name) const;
    lh_error_t write_sealed_locked(std::string_view kind, std::string_view name, std::span<const std::uint8_t> plaintext);
    lh_error_t read_sealed_locked(std::string_view kind, std::string_view name, std::vector<std::uint8_t>& out, bool& found);

    std::string dir_;
    bool use_os_keychain_ = false;
    std::mutex mu_;
    bool key_loaded_ = false;
    std::array<std::uint8_t, 32> master_key_{};
};

using MasterKeyWrapFn = std::function<bool(std::span<const std::uint8_t> raw, std::vector<std::uint8_t>& wrapped_out)>;
using MasterKeyUnwrapFn = std::function<bool(std::span<const std::uint8_t> wrapped, std::vector<std::uint8_t>& raw_out)>;

void set_platform_master_key_wrapper(MasterKeyWrapFn wrap_fn, MasterKeyUnwrapFn unwrap_fn);

}
