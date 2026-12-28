#include "lighthop/e2ee.hpp"
#include "lighthop/keystore.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <vector>
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif
#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

using namespace lighthop;

namespace {

std::array<std::uint8_t, 16> make_session_id(std::uint8_t seed) {
    std::array<std::uint8_t, 16> id{};
    for (std::size_t i = 0; i < id.size(); ++i) {
        id[i] = static_cast<std::uint8_t>(seed + i + 1u);
    }
    return id;
}

std::vector<std::uint8_t> to_bytes(std::string_view s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

void write_u64_be(std::uint8_t* dst, std::uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        dst[i] = static_cast<std::uint8_t>(v & 0xFFu);
        v >>= 8;
    }
}

int test_full_handshake_out_of_order_and_rekey() {
    crypto::InMemoryKeyStore ks;
    crypto::Ed25519KeyPair ctrl_id, host_id;
    CHECK(ks.load_or_create_device_identity("ctrl", ctrl_id) == LH_OK);
    CHECK(ks.load_or_create_device_identity("host", host_id) == LH_OK);

    e2ee::SessionContext ctx{
        make_session_id(0x10),
        "user-1",
        "dev-ctrl",
        "dev-host",
        "https://ctrl.local",
    };

    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(ctx, ctrl_id.pk);

    e2ee::E2eeSession ctrl(e2ee::Role::Controller, ctx, ctrl_id, 50);
    e2ee::E2eeSession host(e2ee::Role::Host, ctx, host_id, 50);

    std::vector<std::uint8_t> msg1, msg2, ready_frame;
    CHECK(ctrl.create_handshake_msg1(msg1) == LH_OK);
    CHECK(host.accept_handshake_msg1_and_create_msg2(msg1, auth, msg2) == LH_OK);
    CHECK(!host.is_ready());

    // Host must refuse outbound app data before SessionReady gate clears.
    std::vector<std::uint8_t> blocked_frame;
    CHECK(host.encrypt_inner(e2ee::kInnerAppData, to_bytes("early"), blocked_frame) == LH_ERR_INVALID_STATE);

    crypto::TofuResult tofu{};
    CHECK(ctrl.process_handshake_msg2(msg2, ks, tofu, ready_frame) == LH_OK);
    CHECK(tofu.status == crypto::TofuStatus::FirstUsePinned);

    e2ee::DecryptedFrame dec{};
    CHECK(host.decrypt_frame(ready_frame, dec) == LH_OK);
    CHECK(dec.inner_type == e2ee::kInnerSessionReady);
    CHECK(host.is_ready());

    // 350+ packet out-of-order decryption with zero drops.
    std::vector<std::pair<std::uint32_t, std::vector<std::uint8_t>>> batch;
    for (std::uint32_t i = 0; i < 360; ++i) {
        std::vector<std::uint8_t> f;
        const std::string payload = "pkt-" + std::to_string(i);
        CHECK(ctrl.encrypt_inner(e2ee::kInnerAppData, to_bytes(payload), f) == LH_OK);
        batch.emplace_back(i, std::move(f));
    }
    std::mt19937 rng(42);
    std::shuffle(batch.begin(), batch.end(), rng);
    for (const auto& [idx, frame] : batch) {
        CHECK(host.decrypt_frame(frame, dec) == LH_OK);
        const std::string want = "pkt-" + std::to_string(idx);
        CHECK(std::string(dec.payload.begin(), dec.payload.end()) == want);
        // Replay of the exact same frame must fail.
        CHECK(host.decrypt_frame(frame, dec) == LH_ERR_REPLAY_DETECTED);
    }

    // Continuous multi-round rekey stress test.
    for (int round = 0; round < 5; ++round) {
        std::vector<std::uint8_t> rekey_frame;
        CHECK(ctrl.maybe_rekey(rekey_frame, true) == LH_OK);
        CHECK(host.decrypt_frame(rekey_frame, dec) == LH_OK);
        CHECK(dec.inner_type == e2ee::kInnerRekeyAnnounce);
        CHECK(host.active_tx_key_id() == ctrl.active_tx_key_id());

        std::vector<std::uint8_t> data_frame;
        const std::string msg = "after-rekey-" + std::to_string(round);
        CHECK(ctrl.encrypt_inner(e2ee::kInnerAppData, to_bytes(msg), data_frame) == LH_OK);
        CHECK(host.decrypt_frame(data_frame, dec) == LH_OK);
        CHECK(std::string(dec.payload.begin(), dec.payload.end()) == msg);
    }

    return 0;
}

int test_negative_tamper_poison_replay_and_tofu() {
    crypto::InMemoryKeyStore ks;
    crypto::Ed25519KeyPair ctrl_id, host_id, rogue_host_id;
    CHECK(crypto::Ed25519KeyPair::generate(ctrl_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(host_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(rogue_host_id) == LH_OK);

    e2ee::SessionContext ctx{
        make_session_id(0x30),
        "user-1",
        "dev-ctrl",
        "dev-host",
        "https://ctrl.local",
    };

    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(ctx, ctrl_id.pk);

    e2ee::E2eeSession ctrl(e2ee::Role::Controller, ctx, ctrl_id);
    e2ee::E2eeSession host(e2ee::Role::Host, ctx, host_id);

    std::vector<std::uint8_t> msg1, msg2, ready;
    CHECK(ctrl.create_handshake_msg1(msg1) == LH_OK);
    CHECK(host.accept_handshake_msg1_and_create_msg2(msg1, auth, msg2) == LH_OK);

    // Negative 3a: replaying consumed HandshakeMsg1 fails.
    e2ee::E2eeSession host_replay(e2ee::Role::Host, ctx, host_id);
    std::vector<std::uint8_t> dummy_msg2;
    CHECK(host_replay.accept_handshake_msg1_and_create_msg2(msg1, auth, dummy_msg2) == LH_ERR_HANDSHAKE_FAILED);

    // Negative 3b: cross-session splice fails.
    e2ee::SessionContext other_ctx = ctx;
    other_ctx.session_id = make_session_id(0x88);
    e2ee::E2eeSession host_other(e2ee::Role::Host, other_ctx, host_id);
    CHECK(host_other.accept_handshake_msg1_and_create_msg2(msg1, auth, dummy_msg2) == LH_ERR_HANDSHAKE_FAILED);

    // Negative 3c: reflecting controller msg1 back to controller fails.
    crypto::TofuResult tofu{};
    std::vector<std::uint8_t> dummy_ready;
    CHECK(ctrl.process_handshake_msg2(msg1, ks, tofu, dummy_ready) == LH_ERR_HANDSHAKE_FAILED);

    CHECK(ctrl.process_handshake_msg2(msg2, ks, tofu, ready) == LH_OK);
    e2ee::DecryptedFrame dec{};
    CHECK(host.decrypt_frame(ready, dec) == LH_OK);
    const std::uint64_t watermark_before = host.highest_rx_seq();

    // Negative 1: flip 1 bit in ciphertext and in AAD -> decrypt fails and watermark never moves.
    std::vector<std::uint8_t> good_frame;
    CHECK(ctrl.encrypt_inner(e2ee::kInnerAppData, to_bytes("secret"), good_frame) == LH_OK);

    auto bad_ct = good_frame;
    bad_ct.back() ^= 0x01u;
    CHECK(host.decrypt_frame(bad_ct, dec) == LH_ERR_CRYPTO);
    CHECK(host.highest_rx_seq() == watermark_before);

    auto bad_aad = good_frame;
    bad_aad[2] ^= 0x01u;
    CHECK(host.decrypt_frame(bad_aad, dec) == LH_ERR_CRYPTO);
    CHECK(host.highest_rx_seq() == watermark_before);

    // Negative 2: forged tx_seq = 2^62 garbage packet does NOT poison replay window.
    auto poison = good_frame;
    write_u64_be(poison.data() + 24, std::uint64_t{1} << 62);
    CHECK(host.decrypt_frame(poison, dec) == LH_ERR_CRYPTO);
    CHECK(host.highest_rx_seq() == watermark_before);
    CHECK(host.decrypt_frame(good_frame, dec) == LH_OK);
    CHECK(std::string(dec.payload.begin(), dec.payload.end()) == "secret");

    // Negative 4: TOFU mismatch when host public key changes returns LH_ERR_PEER_KEY_MISMATCH.
    e2ee::SessionContext ctx2 = ctx;
    ctx2.session_id = make_session_id(0x55);
    auth.preauthorize(ctx2, ctrl_id.pk);
    e2ee::E2eeSession ctrl2(e2ee::Role::Controller, ctx2, ctrl_id);
    e2ee::E2eeSession rogue(e2ee::Role::Host, ctx2, rogue_host_id);
    CHECK(ctrl2.create_handshake_msg1(msg1) == LH_OK);
    CHECK(rogue.accept_handshake_msg1_and_create_msg2(msg1, auth, msg2) == LH_OK);
    CHECK(ctrl2.process_handshake_msg2(msg2, ks, tofu, ready) == LH_ERR_PEER_KEY_MISMATCH);
    CHECK(tofu.status == crypto::TofuStatus::Mismatch);
    CHECK(tofu.existing_pk == host_id.pk);
    CHECK(tofu.received_pk == rogue_host_id.pk);

    // Explicit trust updates pin.
    CHECK(ks.trust_new_peer_key(ctx2.server_origin, ctx2.host_device_id, rogue_host_id.pk) == LH_OK);
    CHECK(ks.check_or_pin_peer(ctx2.server_origin, ctx2.host_device_id, rogue_host_id.pk, tofu) == LH_OK);
    CHECK(tofu.status == crypto::TofuStatus::PinnedMatch);

    return 0;
}

int test_sealed_file_keystore_no_plaintext_seed() {
    const auto dir = std::filesystem::temp_directory_path() / ("lighthop-ks-test-" + crypto::random_hex(6));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);

    crypto::Ed25519KeyPair id1, id2;
    {
        crypto::SealedFileKeyStore ks(dir.string(), false);
        CHECK(ks.load_or_create_device_identity("device", id1) == LH_OK);
        crypto::TofuResult tofu{};
        CHECK(ks.check_or_pin_peer("https://s.local", "h1", id1.pk, tofu) == LH_OK);
        const std::vector<std::uint8_t> secret_blob = to_bytes("REFRESH_TOKEN_SECRET_XYZ_987");
        CHECK(ks.save_secret_blob("auth_refresh", secret_blob) == LH_OK);
    }
    // Verify raw secret key / token never appears in plaintext in any file on disk.
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        if (!entry.is_regular_file()) continue;
        std::ifstream ifs(entry.path(), std::ios::binary);
        std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        CHECK(content.find("REFRESH_TOKEN_SECRET_XYZ_987") == std::string::npos);
        const std::string sk_seed(reinterpret_cast<const char*>(id1.sk.data()), 32);
        CHECK(content.find(sk_seed) == std::string::npos);
    }
    {
        crypto::SealedFileKeyStore ks(dir.string(), false);
        CHECK(ks.load_or_create_device_identity("device", id2) == LH_OK);
        CHECK(id1.pk == id2.pk);
        std::vector<std::uint8_t> loaded;
        bool found = false;
        CHECK(ks.load_secret_blob("auth_refresh", loaded, found) == LH_OK);
        CHECK(found);
        CHECK(std::string(loaded.begin(), loaded.end()) == "REFRESH_TOKEN_SECRET_XYZ_987");
    }

    std::filesystem::remove_all(dir, ec);
    return 0;
}

int test_concurrent_encrypt_rekey_unique_nonces() {
    crypto::InMemoryKeyStore ks;
    crypto::Ed25519KeyPair ctrl_id, host_id;
    CHECK(ks.load_or_create_device_identity("ctrl-mt", ctrl_id) == LH_OK);
    CHECK(ks.load_or_create_device_identity("host-mt", host_id) == LH_OK);

    e2ee::SessionContext ctx{
        make_session_id(0x70),
        "user-mt",
        "dev-ctrl",
        "dev-host",
        "https://ctrl.local",
    };

    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(ctx, ctrl_id.pk);

    e2ee::E2eeSession ctrl(e2ee::Role::Controller, ctx, ctrl_id, 50);
    e2ee::E2eeSession host(e2ee::Role::Host, ctx, host_id, 50);

    std::vector<std::uint8_t> msg1, msg2, ready;
    CHECK(ctrl.create_handshake_msg1(msg1) == LH_OK);
    CHECK(host.accept_handshake_msg1_and_create_msg2(msg1, auth, msg2) == LH_OK);
    crypto::TofuResult tofu{};
    CHECK(ctrl.process_handshake_msg2(msg2, ks, tofu, ready) == LH_OK);
    e2ee::DecryptedFrame dec{};
    CHECK(host.decrypt_frame(ready, dec) == LH_OK);

    constexpr int kThreads = 4;
    constexpr int kFramesPerThread = 200;
    std::vector<std::vector<std::uint8_t>> produced;
    produced.reserve(kThreads * kFramesPerThread + 16);
    std::mutex vec_mu;
    std::atomic<bool> failed{false};

    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            for (int i = 0; i < kFramesPerThread; ++i) {
                std::vector<std::uint8_t> frame;
                const std::string body = "t" + std::to_string(t) + "-" + std::to_string(i);
                if (ctrl.encrypt_inner(e2ee::kInnerAppData, to_bytes(body), frame) != LH_OK) {
                    failed.store(true);
                    return;
                }
                {
                    std::lock_guard<std::mutex> lock(vec_mu);
                    produced.push_back(std::move(frame));
                }
                if (i == 100 && t < 2) {
                    std::vector<std::uint8_t> rk;
                    if (ctrl.maybe_rekey(rk, true) != LH_OK) {
                        failed.store(true);
                        return;
                    }
                    if (!rk.empty()) {
                        std::lock_guard<std::mutex> lock(vec_mu);
                        produced.push_back(std::move(rk));
                    }
                }
            }
        });
    }
    for (auto& w : workers) w.join();
    CHECK(!failed.load());
    CHECK(produced.size() == kThreads * kFramesPerThread + 2u);

    std::set<std::pair<std::uint32_t, std::uint64_t>> seen_nonces;
    for (const auto& f : produced) {
        wire::Header hdr{};
        CHECK(wire::validate_frame(f, &hdr) == wire::WireError::Ok);
        CHECK(seen_nonces.emplace(hdr.key_id, hdr.tx_seq).second);
    }

    std::sort(produced.begin(), produced.end(), [](const auto& a, const auto& b) {
        wire::Header ha{}, hb{};
        (void)wire::validate_frame(a, &ha);
        (void)wire::validate_frame(b, &hb);
        return ha.tx_seq < hb.tx_seq;
    });
    for (const auto& f : produced) {
        CHECK(host.decrypt_frame(f, dec) == LH_OK);
    }
    return 0;
}

#if defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
int test_macos_keychain_isolated_home_fail_closed() {
    const auto base = std::filesystem::temp_directory_path() / ("lighthop-kc-iso-" + crypto::random_hex(6));
    const auto fake_home = base / "home";
    const auto state_dir = base / "state";
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    std::filesystem::create_directories(fake_home, ec);
    CHECK(!ec);

    const char* prev_home = std::getenv("HOME");
    const std::string saved_home = prev_home != nullptr ? std::string(prev_home) : std::string{};
    const bool had_home = prev_home != nullptr;
    struct HomeGuard {
        bool had;
        std::string saved;
        std::filesystem::path dir;
        ~HomeGuard() {
            if (had) ::setenv("HOME", saved.c_str(), 1);
            else ::unsetenv("HOME");
            std::error_code rm_ec;
            std::filesystem::remove_all(dir, rm_ec);
        }
    } guard{had_home, saved_home, base};

    CHECK(::setenv("HOME", fake_home.c_str(), 1) == 0);
    crypto::Ed25519KeyPair id1, id2;
    lh_error_t first_rc = LH_OK;
    {
        crypto::SealedFileKeyStore ks(state_dir.string(), true);
        first_rc = ks.load_or_create_device_identity("device", id1);
        CHECK(!std::filesystem::exists(state_dir / "master.key"));
        CHECK(first_rc == LH_ERR_CRYPTO || first_rc == LH_OK);
        if (first_rc == LH_ERR_CRYPTO) {
            CHECK(ks.save_secret_blob("token", to_bytes("SHOULD_NOT_FALLBACK")) == LH_ERR_CRYPTO);
            CHECK(!std::filesystem::exists(state_dir / "master.key"));
            return 0;
        }
        CHECK(ks.save_secret_blob("token", to_bytes("KEYCHAIN_ONLY_TOKEN")) == LH_OK);
    }
    {
        crypto::SealedFileKeyStore ks(state_dir.string(), true);
        CHECK(ks.load_or_create_device_identity("device", id2) == LH_OK);
        CHECK(!std::filesystem::exists(state_dir / "master.key"));
        CHECK(id1.pk == id2.pk);
        std::vector<std::uint8_t> loaded;
        bool found = false;
        CHECK(ks.load_secret_blob("token", loaded, found) == LH_OK);
        CHECK(found);
        CHECK(std::string(loaded.begin(), loaded.end()) == "KEYCHAIN_ONLY_TOKEN");
    }
    return 0;
}
#endif

std::string slot_hash_hex_for_test(std::string_view kind, std::string_view name) {
    std::string raw;
    raw.append(kind);
    raw.push_back(':');
    raw.append(name);
    return crypto::blake2b_256_hex(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(raw.data()), raw.size()));
}

std::string pin_name_for_test(std::string_view server_origin, std::string_view host_device_id) {
    std::string raw;
    raw.append(server_origin);
    raw.push_back('\n');
    raw.append(host_device_id);
    return crypto::blake2b_256_hex(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(raw.data()), raw.size()));
}

std::vector<std::uint8_t> read_raw_file(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::vector<std::uint8_t>((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

bool write_raw_file(const std::filesystem::path& p, const std::vector<std::uint8_t>& data) {
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(ofs);
}

std::array<std::uint8_t, 32> digest_hs1_v1(
    const std::vector<std::uint8_t>& prologue,
    std::span<const std::uint8_t, 32> eph_c_pk,
    std::span<const std::uint8_t, 16> nonce_c
) {
    constexpr std::string_view kLabel = "lh-hs1-v1";
    std::vector<std::uint8_t> buf;
    buf.insert(buf.end(), kLabel.begin(), kLabel.end());
    buf.insert(buf.end(), prologue.begin(), prologue.end());
    buf.insert(buf.end(), eph_c_pk.begin(), eph_c_pk.end());
    buf.insert(buf.end(), nonce_c.begin(), nonce_c.end());
    std::array<std::uint8_t, 32> out{};
    crypto::blake2b_256(buf, out);
    return out;
}

std::array<std::uint8_t, 32> digest_hs1_v2(
    const std::vector<std::uint8_t>& prologue,
    std::span<const std::uint8_t, 32> ctrl_pk,
    std::span<const std::uint8_t, 32> eph_c_pk,
    std::span<const std::uint8_t, 16> nonce_c
) {
    constexpr std::string_view kLabel = "lh-hs1-v2";
    std::vector<std::uint8_t> buf;
    buf.insert(buf.end(), kLabel.begin(), kLabel.end());
    buf.push_back(0);
    buf.insert(buf.end(), prologue.begin(), prologue.end());
    buf.insert(buf.end(), ctrl_pk.begin(), ctrl_pk.end());
    buf.insert(buf.end(), eph_c_pk.begin(), eph_c_pk.end());
    buf.insert(buf.end(), nonce_c.begin(), nonce_c.end());
    std::array<std::uint8_t, 32> out{};
    crypto::blake2b_256(buf, out);
    return out;
}

std::array<std::uint8_t, 32> digest_hs2_v1(
    const std::vector<std::uint8_t>& prologue,
    std::span<const std::uint8_t, 32> eph_c_pk,
    std::span<const std::uint8_t, 16> nonce_c,
    std::span<const std::uint8_t, 32> eph_h_pk,
    std::span<const std::uint8_t, 16> nonce_h
) {
    constexpr std::string_view kLabel = "lh-hs2-v1";
    std::vector<std::uint8_t> buf;
    buf.insert(buf.end(), kLabel.begin(), kLabel.end());
    buf.insert(buf.end(), prologue.begin(), prologue.end());
    buf.insert(buf.end(), eph_c_pk.begin(), eph_c_pk.end());
    buf.insert(buf.end(), nonce_c.begin(), nonce_c.end());
    buf.insert(buf.end(), eph_h_pk.begin(), eph_h_pk.end());
    buf.insert(buf.end(), nonce_h.begin(), nonce_h.end());
    std::array<std::uint8_t, 32> out{};
    crypto::blake2b_256(buf, out);
    return out;
}

std::array<std::uint8_t, 32> digest_hs2_v2(
    const std::vector<std::uint8_t>& prologue,
    std::span<const std::uint8_t, 32> ctrl_pk,
    std::span<const std::uint8_t, 32> eph_c_pk,
    std::span<const std::uint8_t, 16> nonce_c,
    std::span<const std::uint8_t, 64> sig_c,
    std::span<const std::uint8_t, 32> host_pk,
    std::span<const std::uint8_t, 32> eph_h_pk,
    std::span<const std::uint8_t, 16> nonce_h
) {
    constexpr std::string_view kLabel = "lh-hs2-v2";
    std::vector<std::uint8_t> buf;
    buf.insert(buf.end(), kLabel.begin(), kLabel.end());
    buf.push_back(0);
    buf.insert(buf.end(), prologue.begin(), prologue.end());
    buf.insert(buf.end(), ctrl_pk.begin(), ctrl_pk.end());
    buf.insert(buf.end(), eph_c_pk.begin(), eph_c_pk.end());
    buf.insert(buf.end(), nonce_c.begin(), nonce_c.end());
    buf.insert(buf.end(), sig_c.begin(), sig_c.end());
    buf.insert(buf.end(), host_pk.begin(), host_pk.end());
    buf.insert(buf.end(), eph_h_pk.begin(), eph_h_pk.end());
    buf.insert(buf.end(), nonce_h.begin(), nonce_h.end());
    std::array<std::uint8_t, 32> out{};
    crypto::blake2b_256(buf, out);
    return out;
}

std::vector<std::uint8_t> build_hs_frame(
    wire::MessageType type,
    const std::array<std::uint8_t, 16>& sid,
    std::span<const std::uint8_t, 32> pk,
    std::span<const std::uint8_t, 32> eph_pk,
    std::span<const std::uint8_t, 16> nonce,
    std::span<const std::uint8_t, 64> sig
) {
    wire::Frame frame{};
    frame.header.type = type;
    frame.header.session_tag = sid;
    frame.payload.resize(e2ee::kHandshakeMsgBytes);
    std::copy(pk.begin(), pk.end(), frame.payload.begin());
    std::copy(eph_pk.begin(), eph_pk.end(), frame.payload.begin() + 32);
    std::copy(nonce.begin(), nonce.end(), frame.payload.begin() + 64);
    std::copy(sig.begin(), sig.end(), frame.payload.begin() + 80);
    std::vector<std::uint8_t> encoded;
    (void)wire::encode_frame(frame, encoded);
    return encoded;
}

class CountingKeyStore final : public crypto::IKeyStore {
public:
    int check_or_pin_calls = 0;

    lh_error_t load_or_create_device_identity(std::string_view slot_name, crypto::Ed25519KeyPair& out) override {
        return inner_.load_or_create_device_identity(slot_name, out);
    }
    lh_error_t save_secret_blob(std::string_view key, std::span<const std::uint8_t> data) override {
        return inner_.save_secret_blob(key, data);
    }
    lh_error_t load_secret_blob(std::string_view key, std::vector<std::uint8_t>& out, bool& found) override {
        return inner_.load_secret_blob(key, out, found);
    }
    lh_error_t delete_secret_blob(std::string_view key) override {
        return inner_.delete_secret_blob(key);
    }
    lh_error_t check_or_pin_peer(
        std::string_view server_origin,
        std::string_view host_device_id,
        std::span<const std::uint8_t, crypto::kEd25519PublicKeyBytes> peer_pk,
        crypto::TofuResult& out
    ) override {
        ++check_or_pin_calls;
        return inner_.check_or_pin_peer(server_origin, host_device_id, peer_pk, out);
    }
    lh_error_t trust_new_peer_key(
        std::string_view server_origin,
        std::string_view host_device_id,
        std::span<const std::uint8_t, crypto::kEd25519PublicKeyBytes> expected_new_pk
    ) override {
        return inner_.trust_new_peer_key(server_origin, host_device_id, expected_new_pk);
    }

private:
    crypto::InMemoryKeyStore inner_;
};

int test_sealed_file_keystore_v2_aad_and_dir_hardening() {
    const auto base = std::filesystem::temp_directory_path() / ("lighthop-ks-v2-" + crypto::random_hex(6));
    const auto dir = base / "store";
    std::error_code ec;
    std::filesystem::remove_all(base, ec);

    crypto::Ed25519KeyPair id1, peer_id, rogue_id, id_reload;
    CHECK(crypto::Ed25519KeyPair::generate(peer_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(rogue_id) == LH_OK);

    {
        crypto::SealedFileKeyStore ks(dir.string(), false);
        CHECK(ks.load_or_create_device_identity("device", id1) == LH_OK);
        crypto::TofuResult tofu{};
        CHECK(ks.check_or_pin_peer("https://s.local", "victim", peer_id.pk, tofu) == LH_OK);
        CHECK(ks.save_secret_blob("alpha", to_bytes("SECRET_ALPHA")) == LH_OK);
        CHECK(ks.save_secret_blob("beta", to_bytes("SECRET_BETA")) == LH_OK);
    }

    const auto id_path = dir / (slot_hash_hex_for_test("id", "device") + ".seal");
    const auto pin_path = dir / (slot_hash_hex_for_test("pin", pin_name_for_test("https://s.local", "victim")) + ".seal");
    const auto alpha_path = dir / (slot_hash_hex_for_test("blob", "alpha") + ".seal");
    const auto beta_path = dir / (slot_hash_hex_for_test("blob", "beta") + ".seal");

    const auto id_bytes = read_raw_file(id_path);
    const auto pin_bytes = read_raw_file(pin_path);
    const auto alpha_bytes = read_raw_file(alpha_path);
    // Cross-slot swap attacks (P0-03) must fail AEAD auth rather than decrypting another slot.
    CHECK(write_raw_file(pin_path, id_bytes));
    CHECK(write_raw_file(beta_path, alpha_bytes));
    {
        crypto::SealedFileKeyStore ks(dir.string(), false);
        crypto::TofuResult tofu{};
        CHECK(ks.check_or_pin_peer("https://s.local", "victim", rogue_id.pk, tofu) == LH_ERR_CRYPTO);
        CHECK(std::memcmp(tofu.existing_pk.data(), id1.sk.data(), 32) != 0);

        std::vector<std::uint8_t> loaded;
        bool found = false;
        CHECK(ks.load_secret_blob("beta", loaded, found) == LH_ERR_CRYPTO);
    }

    CHECK(write_raw_file(id_path, pin_bytes));
    {
        crypto::SealedFileKeyStore ks(dir.string(), false);
        CHECK(ks.load_or_create_device_identity("device", id_reload) == LH_ERR_CRYPTO);
    }

    CHECK(id_bytes.size() >= 4u && std::memcmp(id_bytes.data(), "LHS2", 4) == 0);
    CHECK(pin_bytes.size() >= 4u && std::memcmp(pin_bytes.data(), "LHS2", 4) == 0);
    CHECK(alpha_bytes.size() >= 4u && std::memcmp(alpha_bytes.data(), "LHS2", 4) == 0);

    // Legacy / non-LHS2 magic must be rejected.
    auto bad_magic = alpha_bytes;
    bad_magic[3] = '1';
    CHECK(write_raw_file(alpha_path, bad_magic));
    {
        crypto::SealedFileKeyStore ks(dir.string(), false);
        std::vector<std::uint8_t> loaded;
        bool found = false;
        CHECK(ks.load_secret_blob("alpha", loaded, found) == LH_ERR_CRYPTO);
    }

#ifndef _WIN32
    // Tighten permissive real directory to 0700.
    const auto loose_dir = base / "loose";
    std::filesystem::create_directories(loose_dir, ec);
    CHECK(!ec);
    CHECK(::chmod(loose_dir.c_str(), static_cast<mode_t>(0755)) == 0);
    {
        crypto::SealedFileKeyStore ks(loose_dir.string(), false);
        crypto::Ed25519KeyPair tmp_id{};
        CHECK(ks.load_or_create_device_identity("device", tmp_id) == LH_OK);
    }
    struct stat st{};
    CHECK(::lstat(loose_dir.c_str(), &st) == 0);
    CHECK(S_ISDIR(st.st_mode));
    CHECK((st.st_mode & 0777) == 0700);

    // Reject symlink keystore directory (with and without trailing slash) and regular file paths.
    const auto link_dir = base / "symlink_store";
    std::filesystem::create_directory_symlink(loose_dir, link_dir, ec);
    CHECK(!ec);
    {
        crypto::SealedFileKeyStore ks_link(link_dir.string(), false);
        crypto::Ed25519KeyPair tmp_id{};
        std::vector<std::uint8_t> loaded;
        bool found = false;
        CHECK(ks_link.load_or_create_device_identity("device", tmp_id) == LH_ERR_IO);
        CHECK(ks_link.load_secret_blob("alpha", loaded, found) == LH_ERR_IO);
        CHECK(ks_link.delete_secret_blob("alpha") == LH_ERR_IO);

        crypto::SealedFileKeyStore ks_link_slash(link_dir.string() + "/", false);
        CHECK(ks_link_slash.load_or_create_device_identity("device", tmp_id) == LH_ERR_IO);
    }

    const auto regular_file = base / "not_a_dir";
    CHECK(write_raw_file(regular_file, to_bytes("x")));
    {
        crypto::SealedFileKeyStore ks_file(regular_file.string(), false);
        crypto::Ed25519KeyPair tmp_id{};
        CHECK(ks_file.load_or_create_device_identity("device", tmp_id) == LH_ERR_IO);
    }

    if (::geteuid() != 0 && ::lstat("/usr/share", &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) != 0700) {
        crypto::SealedFileKeyStore ks_ro("/usr/share", false);
        crypto::Ed25519KeyPair tmp_id{};
        std::vector<std::uint8_t> loaded;
        bool found = false;
        CHECK(ks_ro.load_or_create_device_identity("device", tmp_id) == LH_ERR_IO);
        CHECK(ks_ro.load_secret_blob("alpha", loaded, found) == LH_ERR_IO);
    }
#endif

    std::filesystem::remove_all(base, ec);
    return 0;
}

int test_p0_04_uks_and_origin_independence() {
    crypto::InMemoryKeyStore ks;
    crypto::Ed25519KeyPair ctrl_id, host_id, attacker_id;
    CHECK(crypto::Ed25519KeyPair::generate(ctrl_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(host_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(attacker_id) == LH_OK);

    e2ee::SessionContext ctrl_ctx{
        make_session_id(0xA1),
        "user-1",
        "dev-ctrl",
        "dev-host",
        "https://127.0.0.1:8443",
    };
    e2ee::SessionContext host_ctx = ctrl_ctx;
    host_ctx.server_origin = "https://lan.example:8443";

    // server_origin must NOT be included in build_prologue so endpoints using different URLs interoperate.
    CHECK(e2ee::build_prologue(ctrl_ctx) == e2ee::build_prologue(host_ctx));

    // Unknown Key-Share (UKS): attacker relays ctrl's (eph_c_pk, nonce_c) under attacker_id to a host expecting attacker_id.
    {
        e2ee::SessionContext uks_ctx = ctrl_ctx;
        uks_ctx.session_id = make_session_id(0xA2);
        e2ee::HostSessionAuthorizer auth;
        auth.preauthorize(uks_ctx, attacker_id.pk);
        e2ee::E2eeSession ctrl(e2ee::Role::Controller, uks_ctx, ctrl_id);
        e2ee::E2eeSession host(e2ee::Role::Host, uks_ctx, host_id);
        std::vector<std::uint8_t> m1, m2, ready;
        CHECK(ctrl.create_handshake_msg1(m1) == LH_OK);

        std::array<std::uint8_t, 32> eph_c{};
        std::array<std::uint8_t, 16> nonce_c{};
        std::copy_n(m1.begin() + 64, 32, eph_c.begin());
        std::copy_n(m1.begin() + 96, 16, nonce_c.begin());
        const auto prologue = e2ee::build_prologue(uks_ctx);

        crypto::TofuResult tofu{};
        std::array<std::uint8_t, 64> sig_v1{};
        CHECK(attacker_id.sign(digest_hs1_v1(prologue, eph_c, nonce_c), sig_v1) == LH_OK);
        const auto uks_m1_v1 = build_hs_frame(wire::MessageType::HandshakeMsg1, uks_ctx.session_id, attacker_id.pk, eph_c, nonce_c, sig_v1);
        if (host.accept_handshake_msg1_and_create_msg2(uks_m1_v1, auth, m2) == LH_OK) {
            CHECK(ctrl.process_handshake_msg2(m2, ks, tofu, ready) != LH_OK);
        } else {
            std::array<std::uint8_t, 64> sig_v2{};
            CHECK(attacker_id.sign(digest_hs1_v2(prologue, attacker_id.pk, eph_c, nonce_c), sig_v2) == LH_OK);
            const auto uks_m1_v2 = build_hs_frame(wire::MessageType::HandshakeMsg1, uks_ctx.session_id, attacker_id.pk, eph_c, nonce_c, sig_v2);
            CHECK(host.accept_handshake_msg1_and_create_msg2(uks_m1_v2, auth, m2) == LH_OK);
            CHECK(ctrl.process_handshake_msg2(m2, ks, tofu, ready) == LH_ERR_HANDSHAKE_FAILED);
        }
    }

    // Confirm our test digest_hs2_v2 matches the host's actual signature byte-for-byte.
    {
        e2ee::HostSessionAuthorizer auth;
        auth.preauthorize(host_ctx, ctrl_id.pk);
        e2ee::E2eeSession ctrl(e2ee::Role::Controller, ctrl_ctx, ctrl_id);
        e2ee::E2eeSession host(e2ee::Role::Host, host_ctx, host_id);
        std::vector<std::uint8_t> m1, m2, r, app;
        crypto::TofuResult tofu{};
        e2ee::DecryptedFrame dec{};
        CHECK(ctrl.create_handshake_msg1(m1) == LH_OK);
        CHECK(host.accept_handshake_msg1_and_create_msg2(m1, auth, m2) == LH_OK);
        CHECK(ctrl.process_handshake_msg2(m2, ks, tofu, r) == LH_OK);
        CHECK(host.decrypt_frame(r, dec) == LH_OK);
        CHECK(ctrl.encrypt_inner(e2ee::kInnerAppData, to_bytes("cross-origin-ok"), app) == LH_OK);
        CHECK(host.decrypt_frame(app, dec) == LH_OK);
        CHECK(std::string(dec.payload.begin(), dec.payload.end()) == "cross-origin-ok");

        std::array<std::uint8_t, 32> eph_c{}, eph_h{};
        std::array<std::uint8_t, 16> nonce_c{}, nonce_h{};
        std::array<std::uint8_t, 64> sig_c{}, sig_h_actual{}, sig_h_expected{};
        std::copy_n(m1.begin() + 64, 32, eph_c.begin());
        std::copy_n(m1.begin() + 96, 16, nonce_c.begin());
        std::copy_n(m1.begin() + 112, 64, sig_c.begin());
        std::copy_n(m2.begin() + 64, 32, eph_h.begin());
        std::copy_n(m2.begin() + 96, 16, nonce_h.begin());
        std::copy_n(m2.begin() + 112, 64, sig_h_actual.begin());
        const auto d2 = digest_hs2_v2(e2ee::build_prologue(host_ctx), ctrl_id.pk, eph_c, nonce_c, sig_c, host_id.pk, eph_h, nonce_h);
        CHECK(host_id.sign(d2, sig_h_expected) == LH_OK);
        CHECK(sig_h_actual == sig_h_expected);
    }
    return 0;
}

int test_p1_14_expected_peer_pk_self_signed_spoof() {
    crypto::InMemoryKeyStore ks;
    crypto::Ed25519KeyPair ctrl_id, host_id, attacker_id;
    CHECK(crypto::Ed25519KeyPair::generate(ctrl_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(host_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(attacker_id) == LH_OK);

    e2ee::SessionContext ctx{
        make_session_id(0xB1),
        "user-1",
        "dev-ctrl",
        "dev-host",
        "https://ctrl.local",
    };
    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(ctx, ctrl_id.pk);

    e2ee::E2eeSession ctrl(e2ee::Role::Controller, ctx, ctrl_id);
    e2ee::E2eeSession host(e2ee::Role::Host, ctx, host_id);
    e2ee::E2eeSession attacker_src(e2ee::Role::Controller, ctx, attacker_id);
    ctrl.set_expected_peer_pk(host_id.pk);

    std::vector<std::uint8_t> m1, good_m2, attacker_m1, ready;
    CHECK(ctrl.create_handshake_msg1(m1) == LH_OK);
    CHECK(host.accept_handshake_msg1_and_create_msg2(m1, auth, good_m2) == LH_OK);
    CHECK(attacker_src.create_handshake_msg1(attacker_m1) == LH_OK);

    std::array<std::uint8_t, 32> eph_c{}, eph_atk{};
    std::array<std::uint8_t, 16> nonce_c{}, nonce_atk{};
    std::array<std::uint8_t, 64> sig_c{};
    std::copy_n(m1.begin() + 64, 32, eph_c.begin());
    std::copy_n(m1.begin() + 96, 16, nonce_c.begin());
    std::copy_n(m1.begin() + 112, 64, sig_c.begin());
    std::copy_n(attacker_m1.begin() + 64, 32, eph_atk.begin());
    std::copy_n(attacker_m1.begin() + 96, 16, nonce_atk.begin());

    const auto prologue = e2ee::build_prologue(ctx);
    std::array<std::uint8_t, 64> sig_v1{}, sig_v2{};
    CHECK(attacker_id.sign(digest_hs2_v1(prologue, eph_c, nonce_c, eph_atk, nonce_atk), sig_v1) == LH_OK);
    CHECK(attacker_id.sign(digest_hs2_v2(prologue, ctrl_id.pk, eph_c, nonce_c, sig_c, attacker_id.pk, eph_atk, nonce_atk), sig_v2) == LH_OK);

    const auto spoof_v1 = build_hs_frame(wire::MessageType::HandshakeMsg2, ctx.session_id, attacker_id.pk, eph_atk, nonce_atk, sig_v1);
    const auto spoof_v2 = build_hs_frame(wire::MessageType::HandshakeMsg2, ctx.session_id, attacker_id.pk, eph_atk, nonce_atk, sig_v2);

    crypto::TofuResult tofu{};
    tofu.status = crypto::TofuStatus::PinnedMatch;
    CHECK(ctrl.process_handshake_msg2(spoof_v1, ks, tofu, ready) == LH_ERR_HANDSHAKE_FAILED);
    CHECK(tofu.status == crypto::TofuStatus::PinnedMatch);
    CHECK(ctrl.process_handshake_msg2(spoof_v2, ks, tofu, ready) == LH_ERR_HANDSHAKE_FAILED);
    CHECK(tofu.status == crypto::TofuStatus::PinnedMatch);

    // Genuine Msg2 arriving afterwards must still complete the handshake.
    CHECK(ctrl.process_handshake_msg2(good_m2, ks, tofu, ready) == LH_OK);
    CHECK(tofu.status == crypto::TofuStatus::FirstUsePinned);
    CHECK(tofu.existing_pk == host_id.pk);
    e2ee::DecryptedFrame dec{};
    CHECK(host.decrypt_frame(ready, dec) == LH_OK);
    return 0;
}

int test_p1_14_low_order_point_before_tofu() {
    CountingKeyStore ks;
    crypto::Ed25519KeyPair ctrl_id, host_id, attacker_id;
    CHECK(crypto::Ed25519KeyPair::generate(ctrl_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(host_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(attacker_id) == LH_OK);

    e2ee::SessionContext ctx{
        make_session_id(0xB2),
        "user-1",
        "dev-ctrl",
        "dev-host",
        "https://ctrl.local",
    };
    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(ctx, ctrl_id.pk);

    e2ee::E2eeSession ctrl(e2ee::Role::Controller, ctx, ctrl_id);
    e2ee::E2eeSession host(e2ee::Role::Host, ctx, host_id);
    std::vector<std::uint8_t> m1, good_m2, ready;
    CHECK(ctrl.create_handshake_msg1(m1) == LH_OK);
    CHECK(host.accept_handshake_msg1_and_create_msg2(m1, auth, good_m2) == LH_OK);

    std::array<std::uint8_t, 32> eph_c{}, low_order_eph{};
    std::array<std::uint8_t, 16> nonce_c{}, nonce_atk{};
    nonce_atk.fill(0x42);
    std::array<std::uint8_t, 64> sig_c{};
    std::copy_n(m1.begin() + 64, 32, eph_c.begin());
    std::copy_n(m1.begin() + 96, 16, nonce_c.begin());
    std::copy_n(m1.begin() + 112, 64, sig_c.begin());

    const auto prologue = e2ee::build_prologue(ctx);
    std::array<std::uint8_t, 64> sig_v1{}, sig_v2{};
    CHECK(attacker_id.sign(digest_hs2_v1(prologue, eph_c, nonce_c, low_order_eph, nonce_atk), sig_v1) == LH_OK);
    CHECK(attacker_id.sign(digest_hs2_v2(prologue, ctrl_id.pk, eph_c, nonce_c, sig_c, attacker_id.pk, low_order_eph, nonce_atk), sig_v2) == LH_OK);

    const auto low_v1 = build_hs_frame(wire::MessageType::HandshakeMsg2, ctx.session_id, attacker_id.pk, low_order_eph, nonce_atk, sig_v1);
    const auto low_v2 = build_hs_frame(wire::MessageType::HandshakeMsg2, ctx.session_id, attacker_id.pk, low_order_eph, nonce_atk, sig_v2);

    crypto::TofuResult tofu{};
    CHECK(ctrl.process_handshake_msg2(low_v1, ks, tofu, ready) == LH_ERR_HANDSHAKE_FAILED);
    CHECK(ks.check_or_pin_calls == 0);
    CHECK(ctrl.process_handshake_msg2(low_v2, ks, tofu, ready) == LH_ERR_HANDSHAKE_FAILED);
    CHECK(ks.check_or_pin_calls == 0);

    // Genuine Msg2 must still succeed and pin host_id.pk on first use.
    CHECK(ctrl.process_handshake_msg2(good_m2, ks, tofu, ready) == LH_OK);
    CHECK(ks.check_or_pin_calls == 1);
    CHECK(tofu.status == crypto::TofuStatus::FirstUsePinned);
    CHECK(tofu.existing_pk == host_id.pk);
    e2ee::DecryptedFrame dec{};
    CHECK(host.decrypt_frame(ready, dec) == LH_OK);
    return 0;
}

int test_handshake_spoof_and_lost_ready_recovery() {
    crypto::InMemoryKeyStore ks;
    crypto::Ed25519KeyPair ctrl_id, host_id, attacker_id;
    CHECK(crypto::Ed25519KeyPair::generate(ctrl_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(host_id) == LH_OK);
    CHECK(crypto::Ed25519KeyPair::generate(attacker_id) == LH_OK);

    e2ee::SessionContext ctx{
        make_session_id(0x70),
        "user-1",
        "dev-ctrl",
        "dev-host",
        "https://ctrl.local",
    };

    e2ee::HostSessionAuthorizer auth;
    auth.preauthorize(ctx, ctrl_id.pk);

    // Spoofed msg1 with wrong key or bad signature must not consume the preauth slot.
    e2ee::E2eeSession attacker(e2ee::Role::Controller, ctx, attacker_id);
    std::vector<std::uint8_t> spoof_msg1, msg2;
    CHECK(attacker.create_handshake_msg1(spoof_msg1) == LH_OK);
    e2ee::E2eeSession host(e2ee::Role::Host, ctx, host_id);
    CHECK(host.accept_handshake_msg1_and_create_msg2(spoof_msg1, auth, msg2) == LH_ERR_HANDSHAKE_FAILED);

    e2ee::E2eeSession ctrl(e2ee::Role::Controller, ctx, ctrl_id);
    std::vector<std::uint8_t> good_msg1;
    CHECK(ctrl.create_handshake_msg1(good_msg1) == LH_OK);
    auto bad_sig_msg1 = good_msg1;
    bad_sig_msg1.back() ^= 0x5Au;
    CHECK(host.accept_handshake_msg1_and_create_msg2(bad_sig_msg1, auth, msg2) == LH_ERR_HANDSHAKE_FAILED);

    CHECK(host.accept_handshake_msg1_and_create_msg2(good_msg1, auth, msg2) == LH_OK);

    // Forged msg2 with invalid signature and mismatched host_pk must return LH_ERR_HANDSHAKE_FAILED, not TOFU mismatch.
    ctrl.set_expected_peer_pk(host_id.pk);
    auto forged_msg2 = msg2;
    std::copy(attacker_id.pk.begin(), attacker_id.pk.end(), forged_msg2.begin() + 32);
    crypto::TofuResult tofu{};
    std::vector<std::uint8_t> ready;
    CHECK(ctrl.process_handshake_msg2(forged_msg2, ks, tofu, ready) == LH_ERR_HANDSHAKE_FAILED);
    CHECK(tofu.status != crypto::TofuStatus::Mismatch);

    // Valid msg2 completes controller side; simulate dropped SessionReady and verify first valid c2h frame unlocks host.
    CHECK(ctrl.process_handshake_msg2(msg2, ks, tofu, ready) == LH_OK);
    CHECK(!host.is_ready());
    std::vector<std::uint8_t> app_frame, host_reply;
    CHECK(ctrl.encrypt_inner(e2ee::kInnerAppData, to_bytes("recover"), app_frame) == LH_OK);
    e2ee::DecryptedFrame dec{};
    CHECK(host.decrypt_frame(app_frame, dec) == LH_OK);
    CHECK(host.is_ready());
    CHECK(host.encrypt_inner(e2ee::kInnerAppData, to_bytes("reply"), host_reply) == LH_OK);
    CHECK(ctrl.decrypt_frame(host_reply, dec) == LH_OK);
    CHECK(std::string(dec.payload.begin(), dec.payload.end()) == "reply");

    // RekeyAnnounce arriving before SessionReady must both unlock ready_ and advance key_id.
    e2ee::SessionContext ctx2 = ctx;
    ctx2.session_id = make_session_id(0x91);
    auth.preauthorize(ctx2, ctrl_id.pk);
    e2ee::E2eeSession ctrl2(e2ee::Role::Controller, ctx2, ctrl_id);
    e2ee::E2eeSession host2(e2ee::Role::Host, ctx2, host_id);
    std::vector<std::uint8_t> m1, m2, r2, rk;
    CHECK(ctrl2.create_handshake_msg1(m1) == LH_OK);
    CHECK(host2.accept_handshake_msg1_and_create_msg2(m1, auth, m2) == LH_OK);
    CHECK(ctrl2.process_handshake_msg2(m2, ks, tofu, r2) == LH_OK);
    CHECK(ctrl2.maybe_rekey(rk, true) == LH_OK);
    CHECK(host2.decrypt_frame(rk, dec) == LH_OK);
    CHECK(host2.is_ready());
    CHECK(host2.active_tx_key_id() == ctrl2.active_tx_key_id());
    return 0;
}

}

int main() {
    int rc = 0;
    if (test_full_handshake_out_of_order_and_rekey() != 0) rc = 1;
    if (test_negative_tamper_poison_replay_and_tofu() != 0) rc = 1;
    if (test_sealed_file_keystore_no_plaintext_seed() != 0) rc = 1;
    if (test_sealed_file_keystore_v2_aad_and_dir_hardening() != 0) rc = 1;
    if (test_concurrent_encrypt_rekey_unique_nonces() != 0) rc = 1;
    if (test_p0_04_uks_and_origin_independence() != 0) rc = 1;
    if (test_p1_14_expected_peer_pk_self_signed_spoof() != 0) rc = 1;
    if (test_p1_14_low_order_point_before_tofu() != 0) rc = 1;
    if (test_handshake_spoof_and_lost_ready_recovery() != 0) rc = 1;
#if defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
    if (test_macos_keychain_isolated_home_fail_closed() != 0) rc = 1;
#endif
    if (rc == 0) std::puts("e2ee_test: ok");
    return rc;
}
