#include "lighthop/e2ee.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstring>
#include <limits>

namespace lighthop::e2ee {

namespace {

void append_u16_be(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
}

void append_u32_be(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(v & 0xFFu));
}

void write_u32_be(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_u64_be(std::uint8_t* dst, std::uint64_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 56) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 48) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 40) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>((v >> 32) & 0xFFu);
    dst[4] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    dst[5] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[6] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[7] = static_cast<std::uint8_t>(v & 0xFFu);
}

std::uint32_t read_u32_be(const std::uint8_t* src) noexcept {
    return (static_cast<std::uint32_t>(src[0]) << 24)
        | (static_cast<std::uint32_t>(src[1]) << 16)
        | (static_cast<std::uint32_t>(src[2]) << 8)
        | static_cast<std::uint32_t>(src[3]);
}

void append_lp_string(std::vector<std::uint8_t>& out, std::string_view s) {
    append_u16_be(out, static_cast<std::uint16_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

void build_nonce(std::uint32_t key_id, std::uint64_t tx_seq, std::array<std::uint8_t, crypto::kAeadNonceBytes>& nonce_out) noexcept {
    write_u32_be(nonce_out.data(), key_id);
    write_u64_be(nonce_out.data() + 4, tx_seq);
}

std::array<std::uint8_t, 32> blake2b_kdf(std::span<const std::uint8_t> material, std::string_view label) {
    std::array<std::uint8_t, 32> out{};
    crypto_generichash_blake2b_state st;
    (void)crypto_generichash_blake2b_init(&st, nullptr, 0, out.size());
    (void)crypto_generichash_blake2b_update(&st, reinterpret_cast<const unsigned char*>(label.data()), label.size());
    const unsigned char sep = 0;
    (void)crypto_generichash_blake2b_update(&st, &sep, 1);
    if (!material.empty()) {
        (void)crypto_generichash_blake2b_update(&st, material.data(), material.size());
    }
    (void)crypto_generichash_blake2b_final(&st, out.data(), out.size());
    crypto::secure_zero(&st, sizeof(st));
    return out;
}

std::array<std::uint8_t, 32> hs1_digest(
    const std::vector<std::uint8_t>& prologue,
    std::span<const std::uint8_t, 32> ctrl_pk,
    std::span<const std::uint8_t, 32> eph_c_pk,
    std::span<const std::uint8_t, 16> nonce_c
) {
    std::vector<std::uint8_t> buf;
    buf.reserve(prologue.size() + ctrl_pk.size() + eph_c_pk.size() + nonce_c.size());
    buf.insert(buf.end(), prologue.begin(), prologue.end());
    buf.insert(buf.end(), ctrl_pk.begin(), ctrl_pk.end());
    buf.insert(buf.end(), eph_c_pk.begin(), eph_c_pk.end());
    buf.insert(buf.end(), nonce_c.begin(), nonce_c.end());
    return blake2b_kdf(buf, "lh-hs1-v2");
}

std::array<std::uint8_t, 32> hs2_digest(
    const std::vector<std::uint8_t>& prologue,
    std::span<const std::uint8_t, 32> ctrl_pk,
    std::span<const std::uint8_t, 32> eph_c_pk,
    std::span<const std::uint8_t, 16> nonce_c,
    std::span<const std::uint8_t, 64> sig_c,
    std::span<const std::uint8_t, 32> host_pk,
    std::span<const std::uint8_t, 32> eph_h_pk,
    std::span<const std::uint8_t, 16> nonce_h
) {
    std::vector<std::uint8_t> buf;
    buf.reserve(prologue.size() + 224u);
    buf.insert(buf.end(), prologue.begin(), prologue.end());
    buf.insert(buf.end(), ctrl_pk.begin(), ctrl_pk.end());
    buf.insert(buf.end(), eph_c_pk.begin(), eph_c_pk.end());
    buf.insert(buf.end(), nonce_c.begin(), nonce_c.end());
    buf.insert(buf.end(), sig_c.begin(), sig_c.end());
    buf.insert(buf.end(), host_pk.begin(), host_pk.end());
    buf.insert(buf.end(), eph_h_pk.begin(), eph_h_pk.end());
    buf.insert(buf.end(), nonce_h.begin(), nonce_h.end());
    return blake2b_kdf(buf, "lh-hs2-v2");
}

}

void KeySlot::wipe() noexcept {
    crypto::secure_zero(c2h.data(), c2h.size());
    crypto::secure_zero(h2c.data(), h2c.size());
    crypto::secure_zero(rekey_secret.data(), rekey_secret.size());
    key_id = 0;
    valid = false;
}

void HostSessionAuthorizer::preauthorize(
    const SessionContext& ctx,
    std::span<const std::uint8_t, crypto::kEd25519PublicKeyBytes> expected_controller_pk,
    std::chrono::steady_clock::time_point now,
    std::chrono::seconds ttl
) {
    std::lock_guard<std::mutex> lock(mu_);
    prune(now);
    if (consumed_.count(ctx.session_id) != 0u) return;
    PreAuthEntry entry{};
    entry.ctx = ctx;
    std::copy(expected_controller_pk.begin(), expected_controller_pk.end(), entry.expected_controller_pk.begin());
    entry.expires_at = now + ttl;
    pending_[ctx.session_id] = std::move(entry);
}

bool HostSessionAuthorizer::peek(
    const std::array<std::uint8_t, 16>& session_id,
    PreAuthEntry& out,
    std::chrono::steady_clock::time_point now
) {
    std::lock_guard<std::mutex> lock(mu_);
    prune(now);
    if (consumed_.count(session_id) != 0u) return false;
    auto it = pending_.find(session_id);
    if (it == pending_.end()) return false;
    out = it->second;
    return true;
}

bool HostSessionAuthorizer::consume(
    const std::array<std::uint8_t, 16>& session_id,
    PreAuthEntry& out,
    std::chrono::steady_clock::time_point now
) {
    std::lock_guard<std::mutex> lock(mu_);
    prune(now);
    if (consumed_.count(session_id) != 0u) return false;
    auto it = pending_.find(session_id);
    if (it == pending_.end()) return false;
    out = std::move(it->second);
    pending_.erase(it);
    consumed_[session_id] = now + std::chrono::seconds(60);
    return true;
}

void HostSessionAuthorizer::prune(std::chrono::steady_clock::time_point now) {
    for (auto it = pending_.begin(); it != pending_.end(); ) {
        if (now >= it->second.expires_at) it = pending_.erase(it);
        else ++it;
    }
    for (auto it = consumed_.begin(); it != consumed_.end(); ) {
        if (now >= it->second) it = consumed_.erase(it);
        else ++it;
    }
}

std::vector<std::uint8_t> build_prologue(const SessionContext& ctx) {
    constexpr std::string_view kTag = "lighthop-v1";
    constexpr std::string_view kRolePair = "controller->host";
    std::vector<std::uint8_t> out;
    out.insert(out.end(), kTag.begin(), kTag.end());
    out.push_back(wire::kVersion1);
    out.insert(out.end(), ctx.session_id.begin(), ctx.session_id.end());
    append_lp_string(out, ctx.user_id);
    append_lp_string(out, ctx.controller_device_id);
    append_lp_string(out, ctx.host_device_id);
    append_lp_string(out, kRolePair);
    return out;
}

E2eeSession::E2eeSession(
    Role role,
    SessionContext ctx,
    crypto::Ed25519KeyPair local_identity,
    std::size_t rekey_packet_threshold,
    std::chrono::steady_clock::duration rekey_interval
)
    : role_(role),
      ctx_(std::move(ctx)),
      local_id_(std::move(local_identity)),
      rekey_packet_threshold_(rekey_packet_threshold == 0u ? kDefaultRekeyPacketThreshold : rekey_packet_threshold),
      rekey_interval_(rekey_interval) {}

E2eeSession::~E2eeSession() {
    wipe();
}

void E2eeSession::set_expected_peer_pk(std::span<const std::uint8_t, crypto::kEd25519PublicKeyBytes> pk) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    std::copy(pk.begin(), pk.end(), expected_peer_pk_.begin());
    has_expected_peer_pk_ = true;
}

void E2eeSession::wipe() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    crypto::secure_zero(eph_self_sk_.data(), eph_self_sk_.size());
    crypto::secure_zero(sig_c_.data(), sig_c_.size());
    crypto::secure_zero(ready_token_.data(), ready_token_.size());
    active_key_.wipe();
    for (auto& slot : prev_keys_) {
        slot.wipe();
    }
    prev_key_cursor_ = 0;
    local_id_.wipe();
    ready_ = false;
    keys_established_ = false;
}

lh_error_t E2eeSession::create_handshake_msg1(std::vector<std::uint8_t>& out_frame) {
    std::lock_guard<std::mutex> lock(mu_);
    out_frame.clear();
    if (role_ != Role::Controller || msg1_sent_) return LH_ERR_INVALID_STATE;
    if (!crypto::ensure_initialized()) return LH_ERR_CRYPTO;

    if (!crypto::random_bytes(eph_self_sk_.data(), eph_self_sk_.size()) ||
        !crypto::random_bytes(nonce_c_.data(), nonce_c_.size())) {
        return LH_ERR_CRYPTO;
    }
    crypto_scalarmult_base(eph_self_pk_.data(), eph_self_sk_.data());

    const auto prologue = build_prologue(ctx_);
    const auto digest = hs1_digest(prologue, local_id_.pk, eph_self_pk_, nonce_c_);
    std::array<std::uint8_t, crypto::kEd25519SignatureBytes> sig{};
    if (local_id_.sign(digest, sig) != LH_OK) return LH_ERR_CRYPTO;

    std::vector<std::uint8_t> payload(kHandshakeMsgBytes);
    std::copy(local_id_.pk.begin(), local_id_.pk.end(), payload.begin());
    std::copy(eph_self_pk_.begin(), eph_self_pk_.end(), payload.begin() + 32);
    std::copy(nonce_c_.begin(), nonce_c_.end(), payload.begin() + 64);
    std::copy(sig.begin(), sig.end(), payload.begin() + 80);

    wire::Frame frame{};
    frame.header.type = wire::MessageType::HandshakeMsg1;
    frame.header.session_tag = ctx_.session_id;
    frame.header.key_id = 0;
    frame.header.tx_seq = 0;
    frame.payload = std::move(payload);

    if (wire::encode_frame(frame, out_frame) != wire::WireError::Ok) return LH_ERR_INTERNAL;
    sig_c_ = sig;
    msg1_sent_ = true;
    return LH_OK;
}

lh_error_t E2eeSession::accept_handshake_msg1_and_create_msg2(
    std::span<const std::uint8_t> msg1_frame,
    HostSessionAuthorizer& authorizer,
    std::vector<std::uint8_t>& out_msg2_frame,
    std::chrono::steady_clock::time_point now
) {
    std::lock_guard<std::mutex> lock(mu_);
    out_msg2_frame.clear();
    if (role_ != Role::Host || keys_established_) return LH_ERR_INVALID_STATE;
    if (!crypto::ensure_initialized()) return LH_ERR_CRYPTO;

    wire::Frame decoded{};
    if (wire::decode_frame(msg1_frame, decoded) != wire::WireError::Ok ||
        decoded.header.type != wire::MessageType::HandshakeMsg1 ||
        decoded.payload.size() != kHandshakeMsgBytes) {
        return LH_ERR_HANDSHAKE_FAILED;
    }

    if (decoded.header.session_tag != ctx_.session_id) {
        return LH_ERR_HANDSHAKE_FAILED;
    }

    PreAuthEntry preauth{};
    if (!authorizer.peek(decoded.header.session_tag, preauth, now)) {
        return LH_ERR_HANDSHAKE_FAILED;
    }
    if (preauth.ctx.user_id != ctx_.user_id ||
        preauth.ctx.controller_device_id != ctx_.controller_device_id ||
        preauth.ctx.host_device_id != ctx_.host_device_id) {
        return LH_ERR_HANDSHAKE_FAILED;
    }

    const auto& p = decoded.payload;
    std::array<std::uint8_t, 32> ctrl_pk{};
    std::array<std::uint8_t, 32> eph_c_pk{};
    std::array<std::uint8_t, 16> nonce_c{};
    std::array<std::uint8_t, 64> sig_c{};
    std::copy_n(p.begin(), 32, ctrl_pk.begin());
    std::copy_n(p.begin() + 32, 32, eph_c_pk.begin());
    std::copy_n(p.begin() + 64, 16, nonce_c.begin());
    std::copy_n(p.begin() + 80, 64, sig_c.begin());

    if (sodium_memcmp(ctrl_pk.data(), preauth.expected_controller_pk.data(), 32) != 0) {
        return LH_ERR_HANDSHAKE_FAILED;
    }
    const auto prologue = build_prologue(ctx_);
    const auto d1 = hs1_digest(prologue, ctrl_pk, eph_c_pk, nonce_c);
    if (!crypto::ed25519_verify(ctrl_pk, d1, sig_c)) {
        return LH_ERR_HANDSHAKE_FAILED;
    }
    if (!authorizer.consume(decoded.header.session_tag, preauth, now)) {
        return LH_ERR_HANDSHAKE_FAILED;
    }

    if (!crypto::random_bytes(eph_self_sk_.data(), eph_self_sk_.size()) ||
        !crypto::random_bytes(nonce_h_.data(), nonce_h_.size())) {
        return LH_ERR_CRYPTO;
    }
    crypto_scalarmult_base(eph_self_pk_.data(), eph_self_sk_.data());

    std::array<std::uint8_t, 32> shared{};
    if (crypto_scalarmult(shared.data(), eph_self_sk_.data(), eph_c_pk.data()) != 0) {
        crypto::secure_zero(eph_self_sk_.data(), eph_self_sk_.size());
        return LH_ERR_HANDSHAKE_FAILED;
    }
    crypto::secure_zero(eph_self_sk_.data(), eph_self_sk_.size());

    const auto d2 = hs2_digest(prologue, ctrl_pk, eph_c_pk, nonce_c, sig_c, local_id_.pk, eph_self_pk_, nonce_h_);
    std::array<std::uint8_t, 64> sig_h{};
    if (local_id_.sign(d2, sig_h) != LH_OK) {
        crypto::secure_zero(shared.data(), shared.size());
        return LH_ERR_CRYPTO;
    }

    peer_pk_ = ctrl_pk;
    nonce_c_ = nonce_c;
    const lh_error_t krc = derive_initial_keys(
        shared, ctrl_pk, local_id_.pk, eph_c_pk, eph_self_pk_, nonce_c, nonce_h_, sig_c, sig_h, now);
    crypto::secure_zero(shared.data(), shared.size());
    if (krc != LH_OK) return krc;

    std::vector<std::uint8_t> payload(kHandshakeMsgBytes);
    std::copy(local_id_.pk.begin(), local_id_.pk.end(), payload.begin());
    std::copy(eph_self_pk_.begin(), eph_self_pk_.end(), payload.begin() + 32);
    std::copy(nonce_h_.begin(), nonce_h_.end(), payload.begin() + 64);
    std::copy(sig_h.begin(), sig_h.end(), payload.begin() + 80);

    wire::Frame frame{};
    frame.header.type = wire::MessageType::HandshakeMsg2;
    frame.header.session_tag = ctx_.session_id;
    frame.payload = std::move(payload);
    if (wire::encode_frame(frame, out_msg2_frame) != wire::WireError::Ok) return LH_ERR_INTERNAL;
    return LH_OK;
}

lh_error_t E2eeSession::process_handshake_msg2(
    std::span<const std::uint8_t> msg2_frame,
    crypto::IKeyStore& keystore,
    crypto::TofuResult& tofu_out,
    std::vector<std::uint8_t>& out_ready_frame,
    std::chrono::steady_clock::time_point now
) {
    std::lock_guard<std::mutex> lock(mu_);
    out_ready_frame.clear();
    if (role_ != Role::Controller || !msg1_sent_ || keys_established_) return LH_ERR_INVALID_STATE;
    if (!crypto::ensure_initialized()) return LH_ERR_CRYPTO;

    wire::Frame decoded{};
    if (wire::decode_frame(msg2_frame, decoded) != wire::WireError::Ok ||
        decoded.header.type != wire::MessageType::HandshakeMsg2 ||
        decoded.header.session_tag != ctx_.session_id ||
        decoded.payload.size() != kHandshakeMsgBytes) {
        return LH_ERR_HANDSHAKE_FAILED;
    }

    const auto& p = decoded.payload;
    std::array<std::uint8_t, 32> host_pk{};
    std::array<std::uint8_t, 32> eph_h_pk{};
    std::array<std::uint8_t, 16> nonce_h{};
    std::array<std::uint8_t, 64> sig_h{};
    std::copy_n(p.begin(), 32, host_pk.begin());
    std::copy_n(p.begin() + 32, 32, eph_h_pk.begin());
    std::copy_n(p.begin() + 64, 16, nonce_h.begin());
    std::copy_n(p.begin() + 80, 64, sig_h.begin());

    // Drop unexpected peer keys without mutating TOFU or wiping eph_self_sk_ so a genuine Msg2 can still arrive.
    if (has_expected_peer_pk_ && sodium_memcmp(host_pk.data(), expected_peer_pk_.data(), 32) != 0) {
        return LH_ERR_HANDSHAKE_FAILED;
    }

    const auto prologue = build_prologue(ctx_);
    const auto d2 = hs2_digest(prologue, local_id_.pk, eph_self_pk_, nonce_c_, sig_c_, host_pk, eph_h_pk, nonce_h);
    if (!crypto::ed25519_verify(host_pk, d2, sig_h)) {
        return LH_ERR_HANDSHAKE_FAILED;
    }

    // Validate X25519 (rejecting low-order points) before touching the TOFU pin store or clearing eph_self_sk_.
    std::array<std::uint8_t, 32> shared{};
    if (crypto_scalarmult(shared.data(), eph_self_sk_.data(), eph_h_pk.data()) != 0) {
        crypto::secure_zero(shared.data(), shared.size());
        return LH_ERR_HANDSHAKE_FAILED;
    }

    const lh_error_t tofu_rc = keystore.check_or_pin_peer(ctx_.server_origin, ctx_.host_device_id, host_pk, tofu_out);
    if (tofu_rc != LH_OK) {
        crypto::secure_zero(shared.data(), shared.size());
        return tofu_rc;
    }
    crypto::secure_zero(eph_self_sk_.data(), eph_self_sk_.size());

    peer_pk_ = host_pk;
    nonce_h_ = nonce_h;
    const lh_error_t krc = derive_initial_keys(
        shared, local_id_.pk, host_pk, eph_self_pk_, eph_h_pk, nonce_c_, nonce_h, sig_c_, sig_h, now);
    crypto::secure_zero(shared.data(), shared.size());
    crypto::secure_zero(sig_c_.data(), sig_c_.size());
    if (krc != LH_OK) return krc;

    ready_ = true;
    return seal_with_active_key(kInnerSessionReady, ready_token_, out_ready_frame);
}

lh_error_t E2eeSession::derive_initial_keys(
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
) {
    const auto prologue = build_prologue(ctx_);
    std::vector<std::uint8_t> ikm;
    ikm.reserve(shared_secret.size() + prologue.size() + 288u);
    ikm.insert(ikm.end(), shared_secret.begin(), shared_secret.end());
    ikm.insert(ikm.end(), prologue.begin(), prologue.end());
    ikm.insert(ikm.end(), ctrl_pk.begin(), ctrl_pk.end());
    ikm.insert(ikm.end(), host_pk.begin(), host_pk.end());
    ikm.insert(ikm.end(), eph_c_pk.begin(), eph_c_pk.end());
    ikm.insert(ikm.end(), eph_h_pk.begin(), eph_h_pk.end());
    ikm.insert(ikm.end(), nonce_c.begin(), nonce_c.end());
    ikm.insert(ikm.end(), nonce_h.begin(), nonce_h.end());
    ikm.insert(ikm.end(), sig_c.begin(), sig_c.end());
    ikm.insert(ikm.end(), sig_h.begin(), sig_h.end());

    active_key_.key_id = 1;
    active_key_.c2h = blake2b_kdf(ikm, "lh-kdf-c2h-v2");
    active_key_.h2c = blake2b_kdf(ikm, "lh-kdf-h2c-v2");
    active_key_.rekey_secret = blake2b_kdf(ikm, "lh-kdf-rekey-v2");
    active_key_.valid = true;
    ready_token_ = blake2b_kdf(ikm, "lh-kdf-ready-v2");

    crypto::secure_zero(ikm.data(), ikm.size());
    keys_established_ = true;
    key_started_at_ = now;
    tx_packets_on_key_ = 0;
    return LH_OK;
}

void E2eeSession::advance_to_key_id(std::uint32_t target_key_id, std::chrono::steady_clock::time_point now) {
    while (active_key_.key_id < target_key_id) {
        auto& retired = prev_keys_[prev_key_cursor_ % prev_keys_.size()];
        retired.wipe();
        retired = active_key_;
        retired.retired_at = now;
        prev_key_cursor_ = (prev_key_cursor_ + 1u) % prev_keys_.size();

        const std::uint32_t next_id = active_key_.key_id + 1u;
        std::vector<std::uint8_t> material;
        material.reserve(36u);
        material.insert(material.end(), active_key_.rekey_secret.begin(), active_key_.rekey_secret.end());
        append_u32_be(material, next_id);

        KeySlot next{};
        next.key_id = next_id;
        next.c2h = blake2b_kdf(material, "lh-rekey-c2h-v1");
        next.h2c = blake2b_kdf(material, "lh-rekey-h2c-v1");
        next.rekey_secret = blake2b_kdf(material, "lh-rekey-sec-v1");
        next.valid = true;

        crypto::secure_zero(material.data(), material.size());
        crypto::secure_zero(active_key_.rekey_secret.data(), active_key_.rekey_secret.size());
        active_key_ = next;
        key_started_at_ = now;
        tx_packets_on_key_ = 0;
    }
}

const KeySlot* E2eeSession::select_rx_key(std::uint32_t key_id, std::chrono::steady_clock::time_point now) {
    if (active_key_.valid && active_key_.key_id == key_id) {
        return &active_key_;
    }
    for (auto& slot : prev_keys_) {
        if (slot.valid && (now - slot.retired_at) > kDefaultOldKeyGrace) {
            slot.wipe();
        }
        if (slot.valid && slot.key_id == key_id) {
            return &slot;
        }
    }
    return nullptr;
}

lh_error_t E2eeSession::seal_with_active_key(
    std::uint8_t inner_type,
    std::span<const std::uint8_t> inner_payload,
    std::vector<std::uint8_t>& out_frame
) {
    out_frame.clear();
    if (!keys_established_ || !active_key_.valid) return LH_ERR_INVALID_STATE;
    if (1u + inner_payload.size() + crypto::kAeadTagBytes > wire::kMaxPayloadBytes) {
        return LH_ERR_INVALID_ARG;
    }
    if (tx_seq_ == std::numeric_limits<std::uint64_t>::max()) return LH_ERR_CRYPTO;

    const std::uint64_t seq = tx_seq_ + 1u;
    wire::Header hdr{};
    hdr.type = wire::MessageType::E2eeData;
    hdr.session_tag = ctx_.session_id;
    hdr.key_id = active_key_.key_id;
    hdr.tx_seq = seq;

    std::array<std::uint8_t, wire::kHeaderBytes> aad{};
    if (wire::encode_header(hdr, aad) != wire::WireError::Ok) return LH_ERR_INTERNAL;

    std::array<std::uint8_t, crypto::kAeadNonceBytes> nonce{};
    build_nonce(hdr.key_id, hdr.tx_seq, nonce);

    std::vector<std::uint8_t> plaintext;
    plaintext.reserve(1u + inner_payload.size());
    plaintext.push_back(inner_type);
    plaintext.insert(plaintext.end(), inner_payload.begin(), inner_payload.end());

    const auto& key = (role_ == Role::Controller) ? active_key_.c2h : active_key_.h2c;
    std::vector<std::uint8_t> ciphertext;
    const lh_error_t erc = crypto::aead_encrypt(key, nonce, aad, plaintext, ciphertext);
    crypto::secure_zero(plaintext.data(), plaintext.size());
    if (erc != LH_OK) return erc;

    tx_seq_ = seq;
    ++tx_packets_on_key_;

    out_frame.reserve(wire::kHeaderBytes + ciphertext.size());
    out_frame.insert(out_frame.end(), aad.begin(), aad.end());
    out_frame.insert(out_frame.end(), ciphertext.begin(), ciphertext.end());
    return LH_OK;
}

lh_error_t E2eeSession::encrypt_inner(
    std::uint8_t inner_type,
    std::span<const std::uint8_t> inner_payload,
    std::vector<std::uint8_t>& out_frame,
    std::chrono::steady_clock::time_point
) {
    std::lock_guard<std::mutex> lock(mu_);
    if (!keys_established_) return LH_ERR_INVALID_STATE;
    if (role_ == Role::Host && !ready_ &&
        inner_type != kInnerPathChallenge && inner_type != kInnerPathResponse &&
        inner_type != kInnerPing && inner_type != kInnerPong) {
        return LH_ERR_INVALID_STATE;
    }
    return seal_with_active_key(inner_type, inner_payload, out_frame);
}

lh_error_t E2eeSession::maybe_rekey(
    std::vector<std::uint8_t>& out_rekey_frame,
    bool force,
    std::chrono::steady_clock::time_point now
) {
    std::lock_guard<std::mutex> lock(mu_);
    out_rekey_frame.clear();
    if (!keys_established_ || !ready_) return LH_ERR_INVALID_STATE;
    const bool need = force || tx_packets_on_key_ >= rekey_packet_threshold_ || (now - key_started_at_) >= rekey_interval_;
    if (!need) return LH_OK;

    const std::uint32_t next_id = active_key_.key_id + 1u;
    std::array<std::uint8_t, 4> payload{};
    write_u32_be(payload.data(), next_id);

    advance_to_key_id(next_id, now);
    return seal_with_active_key(kInnerRekeyAnnounce, payload, out_rekey_frame);
}

lh_error_t E2eeSession::decrypt_frame(
    std::span<const std::uint8_t> raw_frame,
    DecryptedFrame& out,
    std::chrono::steady_clock::time_point now
) {
    std::lock_guard<std::mutex> lock(mu_);
    out = {};
    if (!keys_established_) return LH_ERR_INVALID_STATE;

    wire::Header hdr{};
    if (wire::validate_frame(raw_frame, &hdr) != wire::WireError::Ok ||
        hdr.type != wire::MessageType::E2eeData) {
        return LH_ERR_CRYPTO;
    }
    if (hdr.session_tag != ctx_.session_id) {
        return LH_ERR_CRYPTO;
    }
    if (!replay_.can_accept(hdr.tx_seq)) {
        return LH_ERR_REPLAY_DETECTED;
    }

    KeySlot derived_temp{};
    const KeySlot* rx_slot = select_rx_key(hdr.key_id, now);
    bool used_future_key = false;
    if (rx_slot == nullptr && hdr.key_id > active_key_.key_id && (hdr.key_id - active_key_.key_id) <= 8u) {
        derived_temp = active_key_;
        while (derived_temp.key_id < hdr.key_id) {
            const std::uint32_t next_id = derived_temp.key_id + 1u;
            std::vector<std::uint8_t> material;
            material.reserve(36u);
            material.insert(material.end(), derived_temp.rekey_secret.begin(), derived_temp.rekey_secret.end());
            append_u32_be(material, next_id);
            KeySlot next{};
            next.key_id = next_id;
            next.c2h = blake2b_kdf(material, "lh-rekey-c2h-v1");
            next.h2c = blake2b_kdf(material, "lh-rekey-h2c-v1");
            next.rekey_secret = blake2b_kdf(material, "lh-rekey-sec-v1");
            next.valid = true;
            crypto::secure_zero(material.data(), material.size());
            derived_temp.wipe();
            derived_temp = next;
        }
        rx_slot = &derived_temp;
        used_future_key = true;
    }
    if (rx_slot == nullptr) {
        return LH_ERR_CRYPTO;
    }

    const auto& key = (role_ == Role::Controller) ? rx_slot->h2c : rx_slot->c2h;
    std::array<std::uint8_t, crypto::kAeadNonceBytes> nonce{};
    build_nonce(hdr.key_id, hdr.tx_seq, nonce);

    const std::span<const std::uint8_t> aad = raw_frame.subspan(0, wire::kHeaderBytes);
    const std::span<const std::uint8_t> ct = raw_frame.subspan(wire::kHeaderBytes);

    std::vector<std::uint8_t> plaintext;
    const lh_error_t drc = crypto::aead_decrypt(key, nonce, aad, ct, plaintext);
    if (used_future_key) derived_temp.wipe();
    if (drc != LH_OK || plaintext.empty()) {
        return LH_ERR_CRYPTO;
    }

    if (used_future_key) {
        advance_to_key_id(hdr.key_id, now);
    }

    const std::uint8_t inner_type = plaintext[0];
    std::span<const std::uint8_t> inner_body(plaintext.data() + 1, plaintext.size() - 1u);

    if (inner_type == kInnerSessionReady) {
        if (role_ != Role::Host || inner_body.size() != kReadyTokenBytes ||
            sodium_memcmp(inner_body.data(), ready_token_.data(), kReadyTokenBytes) != 0) {
            return LH_ERR_HANDSHAKE_FAILED;
        }
        ready_ = true;
    } else {
        if (role_ == Role::Host && !ready_) {
            ready_ = true;
        }
        if (inner_type == kInnerRekeyAnnounce && inner_body.size() == 4u) {
            const std::uint32_t announced = read_u32_be(inner_body.data());
            if (announced > active_key_.key_id && (announced - active_key_.key_id) <= 8u) {
                advance_to_key_id(announced, now);
            }
        }
    }

    replay_.accept(hdr.tx_seq);

    out.header = hdr;
    out.inner_type = inner_type;
    out.payload.assign(inner_body.begin(), inner_body.end());
    crypto::secure_zero(plaintext.data(), plaintext.size());
    return LH_OK;
}

}
