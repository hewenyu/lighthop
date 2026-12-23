#include "lighthop/audio_codec.hpp"
#include "lighthop/crypto.hpp"
#include "lighthop_core.h"

#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

int failures = 0;
int checks = 0;

void check(bool condition, const char* expr, const char* file, int line) {
    ++checks;
    if (!condition) {
        ++failures;
        std::fprintf(stderr, "FAIL %s:%d: %s\n", file, line, expr);
    }
}

#define CHECK(expr) check((expr), #expr, __FILE__, __LINE__)

void test_sodium_idempotent_engine_init() {
    lh_engine_config_t config{};
    config.struct_size = static_cast<std::uint32_t>(sizeof(config));
    config.abi_version = LH_ABI_VERSION;

    for (int i = 0; i < 5; ++i) {
        lh_engine_t* engine = nullptr;
        CHECK(lh_engine_create(&config, &engine) == LH_OK);
        CHECK(engine != nullptr);
        CHECK(lh_engine_destroy(engine) == LH_OK);
    }
    CHECK(lighthop::crypto::ensure_initialized());
}

void test_aead_and_constant_time_helpers() {
    std::array<std::uint8_t, lighthop::crypto::kAeadKeyBytes> key{};
    std::array<std::uint8_t, lighthop::crypto::kAeadNonceBytes> nonce{};
    CHECK(lighthop::crypto::random_bytes(key.data(), key.size()));
    CHECK(lighthop::crypto::random_bytes(nonce.data(), nonce.size()));

    const std::string hex_a = lighthop::crypto::random_hex(32);
    const std::string hex_b = lighthop::crypto::random_hex(32);
    CHECK(hex_a.size() == 64u);
    CHECK(hex_b.size() == 64u);
    CHECK(hex_a != hex_b);

    CHECK(lighthop::crypto::constant_time_equals(hex_a, hex_a));
    CHECK(!lighthop::crypto::constant_time_equals(hex_a, hex_b));
    CHECK(!lighthop::crypto::constant_time_equals(hex_a, hex_a.substr(0, 63)));

    const std::vector<std::uint8_t> aad = {'l', 'i', 'g', 'h', 't', 'h', 'o', 'p', '-', 'v', '1'};
    const std::vector<std::uint8_t> plaintext = {
        'h', 'e', 'l', 'l', 'o', ' ', 'e', '2', 'e', 'e', ' ', 'p', 'a', 'y', 'l', 'o', 'a', 'd'
    };

    std::vector<std::uint8_t> ciphertext;
    CHECK(lighthop::crypto::aead_encrypt(key, nonce, aad, plaintext, ciphertext) == LH_OK);
    CHECK(ciphertext.size() == plaintext.size() + lighthop::crypto::kAeadTagBytes);

    std::vector<std::uint8_t> decrypted;
    CHECK(lighthop::crypto::aead_decrypt(key, nonce, aad, ciphertext, decrypted) == LH_OK);
    CHECK(decrypted == plaintext);

    std::vector<std::uint8_t> tampered_ct = ciphertext;
    tampered_ct[0] ^= 0x01u;
    std::vector<std::uint8_t> bad_out;
    CHECK(lighthop::crypto::aead_decrypt(key, nonce, aad, tampered_ct, bad_out) == LH_ERR_CRYPTO);
    CHECK(bad_out.empty());

    std::vector<std::uint8_t> tampered_tag = ciphertext;
    tampered_tag.back() ^= 0x80u;
    CHECK(lighthop::crypto::aead_decrypt(key, nonce, aad, tampered_tag, bad_out) == LH_ERR_CRYPTO);

    std::vector<std::uint8_t> tampered_aad = aad;
    tampered_aad[0] ^= 0x01u;
    CHECK(lighthop::crypto::aead_decrypt(key, nonce, tampered_aad, ciphertext, bad_out) == LH_ERR_CRYPTO);

    std::string secret = hex_a;
    lighthop::crypto::secure_zero(secret);
    CHECK(secret.empty());
}

void test_opus_roundtrip_and_corrupt_packets() {
    for (int channels : {1, 2}) {
        for (int frame_size : {480, 960}) {
            lighthop::audio::OpusCodec codec;
            CHECK(lighthop::audio::OpusCodec::create(48000, channels, 64000, codec) == LH_OK);

            std::vector<std::int16_t> pcm(static_cast<std::size_t>(frame_size * channels));
            constexpr double kTwoPi = 6.283185307179586;
            for (int i = 0; i < frame_size; ++i) {
                const double sample = std::sin(kTwoPi * 440.0 * static_cast<double>(i) / 48000.0) * 12000.0;
                const auto s16 = static_cast<std::int16_t>(sample);
                for (int ch = 0; ch < channels; ++ch) {
                    pcm[static_cast<std::size_t>(i * channels + ch)] = s16;
                }
            }

            std::vector<std::uint8_t> packet;
            CHECK(codec.encode(pcm, frame_size, packet) == LH_OK);
            CHECK(!packet.empty());

            std::vector<std::int16_t> decoded;
            CHECK(codec.decode(packet, frame_size, decoded) == LH_OK);
            CHECK(decoded.size() == pcm.size());

            // Encode/decode a second frame to confirm steady-state non-silent output.
            CHECK(codec.encode(pcm, frame_size, packet) == LH_OK);
            CHECK(codec.decode(packet, frame_size, decoded) == LH_OK);
            std::int64_t energy = 0;
            for (std::int16_t s : decoded) {
                energy += std::abs(static_cast<int>(s));
            }
            CHECK(energy > 0);

            std::vector<std::uint8_t> empty_packet;
            std::vector<std::int16_t> bad_pcm;
            CHECK(codec.decode(empty_packet, frame_size, bad_pcm) == LH_ERR_CODEC);
            CHECK(bad_pcm.empty());

            // Code-3 Opus TOC without frame count byte must return OPUS_INVALID_PACKET -> LH_ERR_CODEC.
            const std::vector<std::uint8_t> truncated_code3 = {0x03u};
            CHECK(codec.decode(truncated_code3, frame_size, bad_pcm) == LH_ERR_CODEC);
            CHECK(bad_pcm.empty());

            // Code-3 Opus TOC with zero frame count byte must return OPUS_INVALID_PACKET -> LH_ERR_CODEC.
            const std::vector<std::uint8_t> zero_count_code3 = {0xffu, 0x00u};
            CHECK(codec.decode(zero_count_code3, frame_size, bad_pcm) == LH_ERR_CODEC);
            CHECK(bad_pcm.empty());
        }
    }

    lighthop::audio::OpusCodec invalid_codec;
    CHECK(lighthop::audio::OpusCodec::create(44100, 1, 64000, invalid_codec) == LH_ERR_INVALID_ARG);
    CHECK(lighthop::audio::OpusCodec::create(48000, 3, 64000, invalid_codec) == LH_ERR_INVALID_ARG);
}

}

int main() {
    test_sodium_idempotent_engine_init();
    test_aead_and_constant_time_helpers();
    test_opus_roundtrip_and_corrupt_packets();

    if (failures != 0) {
        std::fprintf(stderr, "crypto_audio_test: %d failure(s) across %d checks\n", failures, checks);
        return 1;
    }
    std::printf("crypto_audio_test: %d checks passed\n", checks);
    return 0;
}
