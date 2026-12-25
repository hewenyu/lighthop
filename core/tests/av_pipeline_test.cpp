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
    // 1. Codec capability intersection.
    {
        CHECK(av::negotiate_codec({true, true, true}, {true, true, true}, av::ProfileMode::OfficeClarity) == av::VideoCodec::HEVC_444);
        CHECK(av::negotiate_codec({true, true, true}, {true, true, false}, av::ProfileMode::OfficeClarity) == av::VideoCodec::HEVC_420);
        CHECK(av::negotiate_codec({true, true, true}, {true, false, false}, av::ProfileMode::GamingLowLatency) == av::VideoCodec::H264_420);
    }

    // 2. MTU-safe fragmentation, reassembly, and 1-RTT NACK recovery.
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

        // Drop fragment #1 to trigger NACK.
        av::VideoFrame out{};
        std::vector<av::NackRequest> nacks;
        CHECK(reasm.ingest(pkts[0], 1000u, out, nacks) == av::ReassemblyStatus::Incomplete);
        CHECK(reasm.ingest(pkts[2], 2000u, out, nacks) == av::ReassemblyStatus::Incomplete);
        CHECK(nacks.size() == 1u && nacks[0].frame_id == 1u && nacks[0].frag_idx == 1u);

        auto retx = frag.handle_nack(nacks[0]);
        CHECK(retx.has_value());
        // Second NACK for same fragment refused (1-RTT cap).
        CHECK(!frag.handle_nack(nacks[0]).has_value());
        CHECK(reasm.ingest(*retx, 5000u, out, nacks) == av::ReassemblyStatus::Complete);
        CHECK(out.bitstream == src.bitstream && out.keyframe);
        std::uint32_t w = 0, h = 0;
        std::uint64_t hash = 0;
        CHECK(av::SyntheticAvBackend::decode_synthetic_frame(out, w, h, hash));
        CHECK(w == 128u && h == 72u && hash == av::SyntheticAvBackend::hash_rgba(rgba));
    }

    // 3. Negative Case 1: Continuous 10% loss over 3s respects >= 250ms PLI cooldown (no keyframe storm).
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
                if ((pkt_counter % 10) == 0) continue; // 10% loss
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

    // 4. AIMD congestion controller + OfficeClarity static refinement / Gaming 60-120fps.
    {
        av::ProfileConfig office_cfg{};
        office_cfg.mode = av::ProfileMode::OfficeClarity;
        office_cfg.active_fps = 30u;
        office_cfg.idle_fps = 10u;
        office_cfg.refinement_delay_us = 150000u;
        av::AdaptivePacer pacer(office_cfg);

        const std::uint64_t h1 = 0x1111ULL;
        const auto d0 = pacer.evaluate(h1, 0u);
        CHECK(d0.encode_now && d0.high_qp_sharp && !d0.is_refinement);
        // After 150ms static image -> emit static high-QP refinement frame and drop FPS to idle range.
        const auto d1 = pacer.evaluate(h1, 160000u);
        CHECK(d1.encode_now && d1.is_refinement && d1.target_fps <= 15u);

        av::ProfileConfig game_cfg{};
        game_cfg.mode = av::ProfileMode::GamingLowLatency;
        game_cfg.active_fps = 120u;
        game_cfg.min_bitrate_bps = 1000000u;
        game_cfg.max_bitrate_bps = 15000000u;
        av::CongestionController cc(game_cfg);
        CHECK(!cc.allow_b_frames());
        cc.on_feedback(10000u, 0.0, 250000u);
        const std::uint32_t before = cc.target_bitrate_bps();
        cc.on_feedback(65000u, 0.08, 300000u);
        CHECK(cc.target_bitrate_bps() < before);
        CHECK(cc.target_fps() == 120u);
    }

    // 5. Negative Case 2: Opus 48kHz stereo + mid-session audio stop/resume seamless clock switch.
    {
        audio::OpusCodec opus;
        CHECK(audio::OpusCodec::create(48000, 2, 64000, opus) == LH_OK);
        const auto pcm = av::SyntheticAvBackend::generate_sine_pcm_440hz(48000, 2, 960, 0);
        std::vector<std::uint8_t> pkt;
        CHECK(opus.encode(pcm, 960, pkt) == LH_OK && !pkt.empty());
        std::vector<std::int16_t> dec_pcm;
        CHECK(opus.decode(pkt, 960, dec_pcm) == LH_OK && dec_pcm.size() == pcm.size());

        av::AvSyncClock clock;
        clock.on_audio_pts(100000u, 100000u);
        CHECK(clock.mode(120000u) == av::SyncClockMode::AudioMaster);
        std::int64_t drift = 0;
        CHECK(clock.evaluate_video_frame(130000u, false, 120000u, drift) == av::PresentationAction::Present);
        CHECK(std::llabs(drift) <= av::kMaxAvDriftUs);

        // Late non-keyframe dropped; late keyframe still presented.
        CHECK(clock.evaluate_video_frame(50000u, false, 120000u, drift) == av::PresentationAction::DropLate);
        CHECK(clock.evaluate_video_frame(50000u, true, 120000u, drift) == av::PresentationAction::Present);

        // Audio stops for 500ms -> seamless fallback to monotonic clock, PTS never moves backwards.
        const std::uint64_t m1 = clock.master_pts_us(120000u);
        CHECK(clock.mode(620000u) == av::SyncClockMode::MonotonicFallback);
        const std::uint64_t m2 = clock.master_pts_us(620000u);
        CHECK(m2 >= m1);
        CHECK(clock.evaluate_video_frame(m2, false, 620000u, drift) == av::PresentationAction::Present);

        // Audio resumes -> re-locks smoothly to AudioMaster.
        clock.on_audio_pts(m2 + 10000u, 640000u);
        CHECK(clock.mode(650000u) == av::SyncClockMode::AudioMaster);
        CHECK(clock.master_pts_us(650000u) >= m2);
    }

    // 6. Negative Case 3: Malformed/truncated/OOB fragment headers safely discarded.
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

    std::puts("av_pipeline_test: ok");
    return 0;
}
