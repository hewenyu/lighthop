#pragma once

#include "lighthop/crypto.hpp"
#include "lighthop/keystore.hpp"
#include "lighthop/replay_window.hpp"
#include "lighthop/wire.hpp"
#include "lighthop_core.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace lighthop::e2ee {

inline constexpr std::size_t kHandshakeMsgBytes = 144;
inline constexpr std::size_t kNonceBytes = 16;
inline constexpr std::size_t kReadyTokenBytes = 32;
inline constexpr std::size_t kDefaultRekeyPacketThreshold = 100000;
inline constexpr auto kDefaultRekeyInterval = std::chrono::seconds(180);
inline constexpr auto kDefaultOldKeyGrace = std::chrono::seconds(5);
inline constexpr auto kDefaultPreauthTTL = std::chrono::seconds(30);

inline constexpr std::uint8_t kInnerSessionReady = 0x01;
inline constexpr std::uint8_t kInnerPathChallenge = 0x02;
inline constexpr std::uint8_t kInnerPathResponse = 0x03;
inline constexpr std::uint8_t kInnerRekeyAnnounce = 0x04;
inline constexpr std::uint8_t kInnerPing = 0x05;
inline constexpr std::uint8_t kInnerPong = 0x06;
inline constexpr std::uint8_t kInnerAppData = 0x10;
inline constexpr std::uint8_t kInnerInputReset = 0x11;
inline constexpr std::uint8_t kInnerKeyEvent = 0x12;
inline constexpr std::uint8_t kInnerVideoFragment = 0x13;
inline constexpr std::uint8_t kInnerPointer = 0x14;
inline constexpr std::uint8_t kInnerVideoRequest = 0x15;
inline constexpr std::uint8_t kInnerKeyTap = 0x16;
inline constexpr std::uint8_t kInnerSessionEnd = 0x17;
inline constexpr std::uint8_t kInnerInputHold = 0x18;
inline constexpr std::uint8_t kInnerMuxFrame = 0x19;
inline constexpr std::uint8_t kInnerVideoNack = 0x1A;

enum class Role : std::uint8_t {
    Controller = 1,
    Host = 2,
};

struct SessionContext {
    std::array<std::uint8_t, 16> session_id{};
    std::string user_id;
    std::string controller_device_id;
    std::string host_device_id;
    std::string server_origin;
};

struct PreAuthEntry {
    SessionContext ctx;
    std::array<std::uint8_t, crypto::kEd25519PublicKeyBytes> expected_controller_pk{};
    std::chrono::steady_clock::time_point expires_at;
};

class HostSessionAuthorizer {
public:
    void preauthorize(
        const SessionContext& ctx,
        std::span<const std::uint8_t, crypto::kEd25519PublicKeyBytes> expected_controller_pk,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now(),
        std::chrono::seconds ttl = kDefaultPreauthTTL
    );

    bool peek(
        const std::array<std::uint8_t, 16>& session_id,
        PreAuthEntry& out,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()
    );

    bool consume(
        const std::array<std::uint8_t, 16>& session_id,
        PreAuthEntry& out,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()
    );

    void prune(std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now());

private:
    std::mutex mu_;
    std::map<std::array<std::uint8_t, 16>, PreAuthEntry> pending_;
    std::map<std::array<std::uint8_t, 16>, std::chrono::steady_clock::time_point> consumed_;
};

std::vector<std::uint8_t> build_prologue(const SessionContext& ctx);

struct KeySlot {
    std::uint32_t key_id = 0;
    std::array<std::uint8_t, crypto::kAeadKeyBytes> c2h{};
    std::array<std::uint8_t, crypto::kAeadKeyBytes> h2c{};
    std::array<std::uint8_t, 32> rekey_secret{};
    std::chrono::steady_clock::time_point retired_at{};
    bool valid = false;

    void wipe() noexcept;
};

struct DecryptedFrame {
    wire::Header header{};
    std::uint8_t inner_type = 0;
    std::vector<std::uint8_t> payload;
};

class E2eeSession {
public:
    E2eeSession(
        Role role,
        SessionContext ctx,
        crypto::Ed25519KeyPair local_identity,
        std::size_t rekey_packet_threshold = kDefaultRekeyPacketThreshold,
        std::chrono::steady_clock::duration rekey_interval = kDefaultRekeyInterval
    );
    ~E2eeSession();

    E2eeSession(const E2eeSession&) = delete;
    E2eeSession& operator=(const E2eeSession&) = delete;

    Role role() const noexcept { return role_; }
    const SessionContext& context() const noexcept { return ctx_; }
    bool is_ready() const noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        return ready_;
    }
    bool handshake_complete() const noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        return keys_established_;
    }
    std::uint32_t active_tx_key_id() const noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        return active_key_.key_id;
    }
    std::uint64_t last_tx_seq() const noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        return tx_seq_;
    }
    std::uint64_t highest_rx_seq() const noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        return replay_.highest();
    }
    std::array<std::uint8_t, crypto::kEd25519PublicKeyBytes> peer_identity_pk() const noexcept {
        std::lock_guard<std::mutex> lock(mu_);
        return peer_pk_;
    }

    lh_error_t create_handshake_msg1(std::vector<std::uint8_t>& out_frame);

    lh_error_t accept_handshake_msg1_and_create_msg2(
        std::span<const std::uint8_t> msg1_frame,
        HostSessionAuthorizer& authorizer,
        std::vector<std::uint8_t>& out_msg2_frame,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()
    );

    lh_error_t process_handshake_msg2(
        std::span<const std::uint8_t> msg2_frame,
        crypto::IKeyStore& keystore,
        crypto::TofuResult& tofu_out,
        std::vector<std::uint8_t>& out_ready_frame,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()
    );

    lh_error_t encrypt_inner(
        std::uint8_t inner_type,
        std::span<const std::uint8_t> inner_payload,
        std::vector<std::uint8_t>& out_frame,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()
    );

    lh_error_t maybe_rekey(
        std::vector<std::uint8_t>& out_rekey_frame,
        bool force = false,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()
    );

    lh_error_t decrypt_frame(
        std::span<const std::uint8_t> raw_frame,
        DecryptedFrame& out,
        std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()
    );

    void set_expected_peer_pk(std::span<const std::uint8_t, crypto::kEd25519PublicKeyBytes> pk) noexcept;
    void wipe() noexcept;

private:
    lh_error_t derive_initial_keys(
        std::span<const std::uint8_t, crypto::kX25519KeyBytes> shared_secret,
        std::span<const std::uint8_t, crypto::kEd25519PublicKeyBytes> ctrl_pk,
        std::span<const std::uint8_t, crypto::kEd25519PublicKeyBytes> host_pk,
        std::span<const std::uint8_t, crypto::kX25519KeyBytes> eph_c_pk,
        std::span<const std::uint8_t, crypto::kX25519KeyBytes> eph_h_pk,
        std::span<const std::uint8_t, kNonceBytes> nonce_c,
        std::span<const std::uint8_t, kNonceBytes> nonce_h,
        std::span<const std::uint8_t, crypto::kEd25519SignatureBytes> sig_c,
        std::span<const std::uint8_t, crypto::kEd25519SignatureBytes> sig_h,
        std::chrono::steady_clock::time_point now
    );
    void advance_to_key_id(std::uint32_t target_key_id, std::chrono::steady_clock::time_point now);
    const KeySlot* select_rx_key(std::uint32_t key_id, std::chrono::steady_clock::time_point now);
    lh_error_t seal_with_active_key(
        std::uint8_t inner_type,
        std::span<const std::uint8_t> inner_payload,
        std::vector<std::uint8_t>& out_frame
    );

    mutable std::mutex mu_;
    Role role_;
    SessionContext ctx_;
    crypto::Ed25519KeyPair local_id_;
    std::array<std::uint8_t, crypto::kEd25519PublicKeyBytes> peer_pk_{};
    bool has_expected_peer_pk_ = false;
    std::array<std::uint8_t, crypto::kEd25519PublicKeyBytes> expected_peer_pk_{};

    std::array<std::uint8_t, crypto::kX25519KeyBytes> eph_self_pk_{};
    std::array<std::uint8_t, crypto::kX25519KeyBytes> eph_self_sk_{};
    std::array<std::uint8_t, kNonceBytes> nonce_c_{};
    std::array<std::uint8_t, kNonceBytes> nonce_h_{};
    std::array<std::uint8_t, crypto::kEd25519SignatureBytes> sig_c_{};
    std::array<std::uint8_t, kReadyTokenBytes> ready_token_{};

    bool msg1_sent_ = false;
    bool keys_established_ = false;
    bool ready_ = false;

    KeySlot active_key_{};
    std::array<KeySlot, 4> prev_keys_{};
    std::size_t prev_key_cursor_ = 0;
    std::uint64_t tx_seq_ = 0;
    std::size_t tx_packets_on_key_ = 0;
    std::size_t rekey_packet_threshold_;
    std::chrono::steady_clock::duration rekey_interval_;
    std::chrono::steady_clock::time_point key_started_at_{};
    ReplayWindow4096 replay_;
};

}
