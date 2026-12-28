#include "lighthop/av_pipeline.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <vector>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

using namespace lighthop;

int main() {
    // 1. MTU-safe fragmentation, reassembly, and 1-RTT NACK recovery.
    {
        av::VideoFragmenter frag;
        av::VideoReassembler reasm;
        const auto rgba = av::SyntheticAvBackend::generate_code_grid_rgba(128, 72, 1, true);
        const auto src = av::SyntheticAvBackend::encode_synthetic_frame(
            1u, 16667u, av::VideoCodec::HEVC_444, 128, 72, rgba, true, false);
        const auto pkts = frag.fragment(src);
        CHECK(pkts.size() >= 3u);
        for (const auto& p : pkts) {
            CHECK(p.size() <= 1200u);
        }

        av::VideoFrame out{};
        std::vector<av::NackRequest> nacks;
        CHECK(reasm.ingest(pkts[0], 1000u, out, nacks) == av::ReassemblyStatus::Incomplete);
        CHECK(reasm.ingest(pkts[2], 2000u, out, nacks) == av::ReassemblyStatus::Incomplete);
        CHECK(nacks.size() == 1u && nacks[0].frame_id == 1u && nacks[0].frag_idx == 1u);

        auto retx = frag.handle_nack(nacks[0]);
        CHECK(retx.has_value());
        CHECK(!frag.handle_nack(nacks[0]).has_value());
        CHECK(reasm.ingest(*retx, 5000u, out, nacks) == av::ReassemblyStatus::Complete);
        CHECK(out.bitstream == src.bitstream && out.keyframe);
        std::uint32_t w = 0, h = 0;
        std::uint64_t hash = 0;
        CHECK(av::SyntheticAvBackend::decode_synthetic_frame(out, w, h, hash));
        CHECK(w == 128u && h == 72u && hash == av::SyntheticAvBackend::hash_rgba(rgba));
    }

    // 2. Large IDR (>600 fragments up to kMaxVideoFragCount = 2048) fragments and recovers via NACK.
    {
        av::VideoFragmenter frag{1024u};
        av::VideoReassembler reasm;
        av::VideoFrame big{};
        big.frame_id = 77u;
        big.pts_us = 33333u;
        big.codec = av::VideoCodec::H264_420;
        big.keyframe = true;
        big.bitstream.assign(650u * av::kMaxVideoFragPayloadBytes, 0x5Au);
        const auto pkts = frag.fragment(big);
        CHECK(pkts.size() == 650u);
        av::VideoFrame out{};
        std::vector<av::NackRequest> nacks;
        for (std::size_t i = 0; i < pkts.size(); ++i) {
            if (i == 300u) continue;
            (void)reasm.ingest(pkts[i], 10000u + i, out, nacks);
        }
        CHECK(nacks.size() == 1u && nacks[0].frame_id == 77u && nacks[0].frag_idx == 300u);
        auto retx = frag.handle_nack(nacks[0]);
        CHECK(retx.has_value());
        CHECK(reasm.ingest(*retx, 20000u, out, nacks) == av::ReassemblyStatus::Complete);
        CHECK(out.bitstream == big.bitstream && out.keyframe);
    }

    // 3. Continuous 10% loss over 3s respects >= 250ms PLI cooldown (no keyframe storm).
    {
        av::VideoFragmenter frag;
        av::VideoReassembler reasm;
        const auto rgba = av::SyntheticAvBackend::generate_code_grid_rgba(64, 64, 0, false);
        std::uint64_t last_pli_ts = 0;
        bool saw_pli = false;
        int pli_count = 0;
        int pkt_counter = 0;
        for (std::uint32_t f = 1; f <= 90; ++f) {
            const std::uint64_t t_us = static_cast<std::uint64_t>(f) * 33333u;
            const auto vf = av::SyntheticAvBackend::encode_synthetic_frame(
                f, t_us, av::VideoCodec::H264_420, 64, 64, rgba, true, false);
            const auto pkts = frag.fragment(vf);
            for (const auto& p : pkts) {
                ++pkt_counter;
                if ((pkt_counter % 10) == 0) continue;
                av::VideoFrame out{};
                std::vector<av::NackRequest> nacks;
                (void)reasm.ingest(p, t_us, out, nacks);
            }
            if (auto pli = reasm.poll_timeout_pli(t_us)) {
                if (saw_pli) {
                    CHECK(pli->ts_us >= last_pli_ts + av::kMinPliIntervalUs);
                }
                saw_pli = true;
                last_pli_ts = pli->ts_us;
                ++pli_count;
            }
        }
        CHECK(pli_count >= 1 && pli_count <= 13);
    }

    // 4. Opus 48kHz stereo encode/decode round-trip retained for future audio pipeline.
    {
        audio::OpusCodec opus;
        CHECK(audio::OpusCodec::create(48000, 2, 64000, opus) == LH_OK);
        const auto pcm = av::SyntheticAvBackend::generate_sine_pcm_440hz(48000, 2, 960, 0);
        std::vector<std::uint8_t> pkt;
        CHECK(opus.encode(pcm, 960, pkt) == LH_OK && !pkt.empty());
        std::vector<std::int16_t> dec_pcm;
        CHECK(opus.decode(pkt, 960, dec_pcm) == LH_OK && dec_pcm.size() == pcm.size());
    }

    // 5. Malformed/truncated/OOB fragment headers safely discarded.
    {
        av::VideoReassembler reasm;
        av::VideoFrame out{};
        std::vector<av::NackRequest> nacks;
        const std::vector<std::uint8_t> short_pkt(8u, 0u);
        CHECK(reasm.ingest(short_pkt, 0u, out, nacks) == av::ReassemblyStatus::Invalid);

        // frag_cnt == 0
        std::vector<std::uint8_t> zero_cnt(av::kVideoFragHeaderBytes + 4u, 0u);
        zero_cnt[12] = 1u; zero_cnt[19] = 4u;
        CHECK(reasm.ingest(zero_cnt, 0u, out, nacks) == av::ReassemblyStatus::Invalid);

        // frag_idx >= frag_cnt
        std::vector<std::uint8_t> oob_idx(av::kVideoFragHeaderBytes + 4u, 0u);
        oob_idx[12] = 1u; oob_idx[15] = 2u; oob_idx[17] = 2u; oob_idx[19] = 4u;
        CHECK(reasm.ingest(oob_idx, 0u, out, nacks) == av::ReassemblyStatus::Invalid);

        // Valid first fragment, mismatched frag_cnt on second fragment for same frame_id.
        std::vector<std::uint8_t> valid0(av::kVideoFragHeaderBytes + 4u, 0u);
        valid0[3] = 99u; valid0[12] = 1u; valid0[15] = 0u; valid0[17] = 2u; valid0[19] = 4u;
        CHECK(reasm.ingest(valid0, 0u, out, nacks) == av::ReassemblyStatus::Incomplete);
        std::vector<std::uint8_t> mismatch = valid0;
        mismatch[15] = 1u; mismatch[17] = 3u;
        CHECK(reasm.ingest(mismatch, 1u, out, nacks) == av::ReassemblyStatus::Invalid);
        CHECK(reasm.dropped_invalid_count() == 4u);
    }

    // 6. Late fragments for already-completed frames must not create ghost frames or fake NACKs (wrap-safe uint32_t).
    {
        av::VideoFragmenter frag;
        av::VideoReassembler reasm;
        const auto rgba = av::SyntheticAvBackend::generate_code_grid_rgba(128, 72, 2, false);
        const auto f9 = av::SyntheticAvBackend::encode_synthetic_frame(
            9u, 9000u, av::VideoCodec::H264_420, 128, 72, rgba, true, false);
        const auto f10 = av::SyntheticAvBackend::encode_synthetic_frame(
            10u, 10000u, av::VideoCodec::H264_420, 128, 72, rgba, true, false);
        const auto p9 = frag.fragment(f9);
        const auto p10 = frag.fragment(f10);
        CHECK(p9.size() >= 3u && p10.size() >= 3u);

        av::VideoFrame out{};
        std::vector<av::NackRequest> nacks;
        for (const auto& p : p10) {
            (void)reasm.ingest(p, 10000u, out, nacks);
        }
        CHECK(out.frame_id == 10u);
        nacks.clear();
        CHECK(reasm.ingest(p10[2], 15000u, out, nacks) == av::ReassemblyStatus::Duplicate);
        CHECK(reasm.incomplete_frame_count() == 0u);
        CHECK(nacks.empty());
        CHECK(reasm.ingest(p9[2], 16000u, out, nacks) == av::ReassemblyStatus::Duplicate);
        CHECK(reasm.incomplete_frame_count() == 0u);
        CHECK(nacks.empty());
        CHECK(!reasm.poll_timeout_pli(500000u).has_value());

        av::VideoFrame w_prev{};
        w_prev.frame_id = 0xFFFFFFFEu;
        w_prev.pts_us = 1u;
        w_prev.codec = av::VideoCodec::H264_420;
        w_prev.bitstream.assign(64u, 0x11u);
        av::VideoFrame w_max = w_prev;
        w_max.frame_id = 0xFFFFFFFFu;
        av::VideoFrame w_zero = w_prev;
        w_zero.frame_id = 0u;
        const auto pw_prev = frag.fragment(w_prev);
        const auto pw_max = frag.fragment(w_max);
        const auto pw_zero = frag.fragment(w_zero);
        av::VideoReassembler wrap_reasm;
        CHECK(wrap_reasm.ingest(pw_max[0], 1000u, out, nacks) == av::ReassemblyStatus::Complete);
        CHECK(wrap_reasm.ingest(pw_prev[0], 1001u, out, nacks) == av::ReassemblyStatus::Duplicate);
        CHECK(wrap_reasm.ingest(pw_max[0], 1002u, out, nacks) == av::ReassemblyStatus::Duplicate);
        CHECK(wrap_reasm.ingest(pw_zero[0], 1003u, out, nacks) == av::ReassemblyStatus::Complete);
        CHECK(wrap_reasm.ingest(pw_max[0], 1004u, out, nacks) == av::ReassemblyStatus::Duplicate);
        CHECK(wrap_reasm.incomplete_frame_count() == 0u);

        reasm.reset();
        const auto f1 = av::SyntheticAvBackend::encode_synthetic_frame(
            1u, 1000u, av::VideoCodec::H264_420, 128, 72, rgba, true, false);
        const auto p1 = frag.fragment(f1);
        for (const auto& p : p1) {
            (void)reasm.ingest(p, 2000u, out, nacks);
        }
        CHECK(out.frame_id == 1u);
        CHECK(reasm.incomplete_frame_count() == 0u);
    }

    std::puts("av_pipeline_test: ok");
    return 0;
}
