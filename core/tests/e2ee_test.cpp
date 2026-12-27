#include "lighthop/e2ee.hpp"
#include "lighthop/keystore.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <vector>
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
int test_macos_keychain_isolated_home_fallback() {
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
    {
        crypto::SealedFileKeyStore ks(state_dir.string(), true);
        CHECK(ks.load_or_create_device_identity("device", id1) == LH_OK);
        const auto payload = to_bytes("ISOLATED_HOME_FALLBACK_TOKEN");
        CHECK(ks.save_secret_blob("token", payload) == LH_OK);
    }
    {
        crypto::SealedFileKeyStore ks(state_dir.string(), true);
        CHECK(ks.load_or_create_device_identity("device", id2) == LH_OK);
        CHECK(id1.pk == id2.pk);
        std::vector<std::uint8_t> loaded;
        bool found = false;
        CHECK(ks.load_secret_blob("token", loaded, found) == LH_OK);
        CHECK(found);
        CHECK(std::string(loaded.begin(), loaded.end()) == "ISOLATED_HOME_FALLBACK_TOKEN");
    }
    return 0;
}
#endif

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
    if (test_full_handshake_out_of_order_and_rekey() != 0) return 1;
    if (test_negative_tamper_poison_replay_and_tofu() != 0) return 1;
    if (test_sealed_file_keystore_no_plaintext_seed() != 0) return 1;
    if (test_concurrent_encrypt_rekey_unique_nonces() != 0) return 1;
    if (test_handshake_spoof_and_lost_ready_recovery() != 0) return 1;
#if defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
    if (test_macos_keychain_isolated_home_fallback() != 0) return 1;
#endif
    std::puts("e2ee_test: ok");
    return 0;
}
