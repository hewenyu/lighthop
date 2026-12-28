#include "lighthop/clipboard_sync.hpp"
#include "lighthop/input_ledger.hpp"
#include "lighthop/mux.hpp"

#include <cstdio>
#include <deque>
#include <limits>
#include <random>
#include <string>
#include <utility>
#include <vector>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

using namespace lighthop;

namespace {

struct RecordingSink final : public input::IInputSink {
    std::vector<std::pair<std::uint16_t, bool>> keys;
    std::vector<std::pair<std::uint8_t, bool>> buttons;

    void on_key(std::uint16_t hid_usage, bool pressed) override {
        keys.emplace_back(hid_usage, pressed);
    }

    void on_mouse_button(std::uint8_t button_bit, bool pressed) override {
        buttons.emplace_back(button_bit, pressed);
    }

    bool released_key(std::uint16_t hid_usage) const {
        bool state = false;
        for (const auto& [k, p] : keys) {
            if (k == hid_usage) state = p;
        }
        return !state;
    }

    bool released_button(std::uint8_t button_bit) const {
        bool state = false;
        for (const auto& [b, p] : buttons) {
            if (b == button_bit) state = p;
        }
        return !state;
    }
};

std::vector<std::uint8_t> bytes_of(std::string_view s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

}

int main() {
    // 1. Dual-lane PriorityMux under 5% deterministic packet loss & reordering.
    {
        mux::PriorityMux tx(25);
        mux::PriorityMux rx(25);
        constexpr int kCtrlMsgs = 80;
        constexpr int kBulkMsgs = 40;
        for (int i = 0; i < kCtrlMsgs; ++i) {
            tx.send_reliable(mux::Lane::ControlInput, bytes_of("c" + std::to_string(i)), 0);
        }
        for (int i = 0; i < kBulkMsgs; ++i) {
            tx.send_reliable(mux::Lane::BulkClipboard, bytes_of("b" + std::to_string(i)), 0);
        }
        tx.queue_motion(mux::MotionEvent{10, -5, 0, 1, 0, 0, false});
        tx.queue_motion(mux::MotionEvent{7, 15, 0, 2, 0, 0, false});

        std::mt19937 rng(42u);
        std::vector<std::string> got_ctrl;
        std::vector<std::string> got_bulk;
        bool got_motion = false;
        mux::MotionEvent last_motion{};
        std::deque<std::vector<std::uint8_t>> delayed_tx_to_rx;
        std::uint64_t now_ms = 0;
        int pkt_idx = 0;

        for (int tick = 0; tick < 8000 && (got_ctrl.size() < kCtrlMsgs || got_bulk.size() < kBulkMsgs); ++tick) {
            while (auto out = tx.poll_tx(now_ms)) {
                ++pkt_idx;
                if ((pkt_idx % 20) == 0) {
                    continue;
                }
                if ((rng() % 5u) == 0u) {
                    delayed_tx_to_rx.push_back(std::move(out->bytes));
                } else {
                    std::vector<mux::PriorityMux::Delivery> deliv;
                    std::optional<mux::MotionEvent> mot;
                    std::vector<std::vector<std::uint8_t>> media;
                    CHECK(rx.on_rx(out->bytes, now_ms, deliv, mot, media));
                    for (auto& d : deliv) {
                        std::string s(d.payload.begin(), d.payload.end());
                        if (d.lane == mux::Lane::ControlInput) got_ctrl.push_back(std::move(s));
                        else got_bulk.push_back(std::move(s));
                    }
                    if (mot) { got_motion = true; last_motion = *mot; }
                }
            }
            if (!delayed_tx_to_rx.empty()) {
                auto pkt = std::move(delayed_tx_to_rx.front());
                delayed_tx_to_rx.pop_front();
                std::vector<mux::PriorityMux::Delivery> deliv;
                std::optional<mux::MotionEvent> mot;
                std::vector<std::vector<std::uint8_t>> media;
                CHECK(rx.on_rx(pkt, now_ms, deliv, mot, media));
                for (auto& d : deliv) {
                    std::string s(d.payload.begin(), d.payload.end());
                    if (d.lane == mux::Lane::ControlInput) got_ctrl.push_back(std::move(s));
                    else got_bulk.push_back(std::move(s));
                }
                if (mot) { got_motion = true; last_motion = *mot; }
            }
            while (auto ack = rx.poll_tx(now_ms)) {
                std::vector<mux::PriorityMux::Delivery> deliv;
                std::optional<mux::MotionEvent> mot;
                std::vector<std::vector<std::uint8_t>> media;
                CHECK(tx.on_rx(ack->bytes, now_ms, deliv, mot, media));
            }
            now_ms += 10;
        }
        CHECK(got_motion);
        CHECK(last_motion.dx == 17 && last_motion.dy == 10 && last_motion.wheel_y == 3);
        CHECK(got_ctrl.size() == kCtrlMsgs);
        CHECK(got_bulk.size() == kBulkMsgs);
        for (int i = 0; i < kCtrlMsgs; ++i) CHECK(got_ctrl[static_cast<std::size_t>(i)] == "c" + std::to_string(i));
        for (int i = 0; i < kBulkMsgs; ++i) CHECK(got_bulk[static_cast<std::size_t>(i)] == "b" + std::to_string(i));
    }

    // 2. Negative Case 1: Shift+W+MouseLeft abrupt disconnect / INPUT_RESET / timeout / desktop switch.
    {
        constexpr std::uint16_t kHidW = 0x1A;
        auto hold_combo = [](input::AntiStuckKeyLedger& ledger, RecordingSink& sink, std::uint32_t gen) -> int {
            CHECK(ledger.apply_key({input::kHidLShift, true, input::kModLShift, gen}, 1000u, sink));
            CHECK(ledger.apply_key({kHidW, true, input::kModLShift, gen}, 2000u, sink));
            CHECK(ledger.apply_mouse_button({input::kMouseLeft, true, gen}, 3000u, sink));
            CHECK(!ledger.empty() && ledger.held_key_count() == 2u && ledger.held_mouse_mask() == input::kMouseLeft);
            return 0;
        };

        input::AntiStuckKeyLedger ledger(1500000u);
        RecordingSink sink;
        CHECK(hold_combo(ledger, sink, 1u) == 0);
        ledger.on_disconnect(sink);
        CHECK(ledger.empty());
        CHECK(sink.released_key(input::kHidLShift) && sink.released_key(kHidW) && sink.released_button(input::kMouseLeft));

        CHECK(hold_combo(ledger, sink, 1u) == 0);
        ledger.on_input_reset(sink);
        CHECK(ledger.empty());
        CHECK(sink.released_key(input::kHidLShift) && sink.released_key(kHidW) && sink.released_button(input::kMouseLeft));

        CHECK(hold_combo(ledger, sink, 1u) == 0);
        ledger.check_timeout(1503000u, sink);
        CHECK(ledger.empty());

        CHECK(hold_combo(ledger, sink, 1u) == 0);
        const auto held = input::encode_input_hold(input::kMouseLeft, {input::kHidLShift, kHidW});
        CHECK(held == std::vector<std::uint8_t>({1, 0, 0x1A, 0, 0xE1}));
        const auto key_count = sink.keys.size();
        const auto button_count = sink.buttons.size();
        ledger.confirm_held(held, 1200000u, sink);
        ledger.check_timeout(2000000u, sink);
        CHECK(ledger.held_key_count() == 2u && ledger.held_mouse_mask() == input::kMouseLeft);
        CHECK(sink.keys.size() == key_count && sink.buttons.size() == button_count);
        ledger.confirm_held(input::encode_input_hold(0, {input::kHidLShift, kHidW}), 2100000u, sink);
        CHECK(ledger.held_mouse_mask() == 0u && sink.released_button(input::kMouseLeft));
        CHECK(ledger.held_key_count() == 2u);
        ledger.confirm_held(input::encode_input_hold(0, {input::kHidLShift}), 2200000u, sink);
        CHECK(ledger.held_key_count() == 1u && sink.released_key(kHidW));
        ledger.confirm_held({}, 2300000u, sink);
        CHECK(ledger.empty() && sink.released_key(input::kHidLShift));
        ledger.confirm_held(held, 2800000u, sink);
        CHECK(ledger.empty());

        CHECK(hold_combo(ledger, sink, 1u) == 0);
        const std::uint32_t old_gen = ledger.desktop_generation();
        ledger.on_desktop_switch(sink);
        CHECK(ledger.empty());
        CHECK(ledger.desktop_generation() == old_gen + 1u);
        // Stale desktop generation event must be rejected.
        CHECK(!ledger.apply_key({kHidW, true, 0u, old_gen}, 2000000u, sink));
        CHECK(ledger.empty());

        // Modifier reconciliation releases missed Shift KeyUp when next key reports modifier_mask == 0.
        CHECK(ledger.apply_key({input::kHidLShift, true, input::kModLShift, ledger.desktop_generation()}, 2100000u, sink));
        CHECK(ledger.apply_key({kHidW, true, 0u, ledger.desktop_generation()}, 2200000u, sink));
        CHECK(sink.released_key(input::kHidLShift));

        ledger.on_input_reset(sink);
        sink.keys.clear();
        CHECK(ledger.apply_key({kHidW, true, input::kModLCtrl, 0}, 2300000u, sink));
        CHECK(sink.keys.size() == 2u && sink.keys.front().first == input::kHidLCtrl);
        CHECK(ledger.apply_key({kHidW, false, 0u, 0}, 2400000u, sink));
        CHECK(ledger.empty() && sink.released_key(input::kHidLCtrl));
    }

    // 3. Key/Mouse event wire roundtrip.
    {
        const input::KeyEvent kev{0x1A, true, input::kModLShift | input::kModLCtrl, 7u};
        const auto enc = input::encode_key_event(kev);
        input::KeyEvent dec{};
        CHECK(input::decode_key_event(enc.data(), enc.size(), dec));
        CHECK(dec.hid_usage == kev.hid_usage && dec.pressed == kev.pressed &&
              dec.modifier_mask == kev.modifier_mask && dec.desktop_generation == kev.desktop_generation);
        CHECK(!input::decode_key_event(enc.data(), enc.size() - 1u, dec));

        const input::MouseButtonEvent mev{input::kMouseRight, true, 9u};
        const auto menc = input::encode_mouse_button_event(mev);
        input::MouseButtonEvent mdec{};
        CHECK(input::decode_mouse_button_event(menc.data(), menc.size(), mdec));
        CHECK(mdec.button_bit == mev.button_bit && mdec.pressed == mev.pressed && mdec.desktop_generation == mev.desktop_generation);
        CHECK(!input::decode_mouse_button_event(menc.data(), 3u, mdec));
    }

    // 4. Negative Case 2: CRLF <-> LF single-sync convergence with zero echo storm + legitimate re-copy.
    {
        clipboard::ClipboardSyncEngine win_peer;
        clipboard::ClipboardSyncEngine mac_peer;
        std::vector<clipboard::OutgoingChunk> chunks;
        CHECK(win_peer.prepare_outbound("line1\r\nline2\r\n", 10u, false, chunks, 1000000u) == clipboard::SyncStatus::Accepted);
        CHECK(!chunks.empty());

        std::string mac_applied;
        for (const auto& c : chunks) {
            const auto st = mac_peer.ingest_inbound_chunk(c.bytes, mac_applied, 1000000u);
            CHECK(st == clipboard::SyncStatus::Accepted || st == clipboard::SyncStatus::Incomplete);
        }
        CHECK(mac_applied == "line1\nline2\n");
        mac_peer.mark_host_applied(mac_applied, 42u);

        // Readback on macOS with same sequence or same normalized text produces zero echo chunks.
        CHECK(mac_peer.prepare_outbound("line1\nline2\n", 42u, false, chunks, 1100000u) == clipboard::SyncStatus::SkippedEcho);
        CHECK(chunks.empty());
        CHECK(mac_peer.prepare_outbound("line1\r\nline2\r\n", 42u, false, chunks, 1200000u) == clipboard::SyncStatus::SkippedEcho);
        CHECK(chunks.empty());
        // Same text read back on Windows within 2s cooldown is suppressed, after 2s is allowed.
        CHECK(win_peer.prepare_outbound("line1\r\nline2\r\n", 10u, false, chunks, 2000000u) == clipboard::SyncStatus::SkippedEcho);
        CHECK(chunks.empty());
        CHECK(win_peer.prepare_outbound("line1\r\nline2\r\n", 10u, false, chunks, 3100000u) == clipboard::SyncStatus::Accepted);
        CHECK(!chunks.empty());

        // Copying a new value then re-copying the first value works cleanly.
        CHECK(mac_peer.prepare_outbound("second-value", 43u, false, chunks, 3200000u) == clipboard::SyncStatus::Accepted);
        std::string win_applied;
        CHECK(win_peer.ingest_inbound_chunk(chunks.front().bytes, win_applied, 3200000u) == clipboard::SyncStatus::Accepted);
        CHECK(win_applied == "second-value");
        win_peer.mark_host_applied(win_applied, 11u);
        CHECK(win_peer.prepare_outbound("line1\r\nline2\r\n", 12u, false, chunks, 3300000u) == clipboard::SyncStatus::Accepted);
        CHECK(!chunks.empty());
        win_peer.outbound_failed();
        CHECK(win_peer.prepare_outbound("line1\nline2\n", 12u, false, chunks, 3400000u) == clipboard::SyncStatus::Accepted);
        CHECK(!chunks.empty());
        CHECK(win_peer.prepare_outbound("line1\nline2\n", 12u, false, chunks, 3500000u) == clipboard::SyncStatus::SkippedEcho);
    }

    // 5. Negative Case 3: oversize, invalid UTF-8, sensitive, secure desktop, TTL/cap, and non-preemption of Lane 0.
    {
        clipboard::ClipboardSyncEngine eng;
        std::vector<clipboard::OutgoingChunk> chunks;
        const std::string oversize(clipboard::kMaxClipboardBytes + 1u, 'A');
        CHECK(eng.prepare_outbound(oversize, 1u, false, chunks) == clipboard::SyncStatus::RejectedOversize);
        CHECK(eng.prepare_outbound(std::string("\xFF\xFE", 2), 2u, false, chunks) == clipboard::SyncStatus::RejectedInvalidUtf8);
        CHECK(eng.prepare_outbound(std::string("\xC0\xAF", 2), 3u, false, chunks) == clipboard::SyncStatus::RejectedInvalidUtf8);
        CHECK(eng.prepare_outbound(std::string("\xED\xA0\x80", 3), 4u, false, chunks) == clipboard::SyncStatus::RejectedInvalidUtf8);
        CHECK(eng.prepare_outbound("secret-password", 5u, true, chunks) == clipboard::SyncStatus::SkippedSensitive);
        eng.set_secure_desktop(true);
        CHECK(eng.prepare_outbound("normal-text", 6u, false, chunks) == clipboard::SyncStatus::SkippedSecureDesktop);
        eng.set_secure_desktop(false);

        // Zero-byte chunk for non-empty transfer must be rejected; concurrent transfers bounded to 4 and pruned after 10s.
        const std::vector<std::uint8_t> empty_non_zero_chunk{0, 0, 0, 1, 0, 0, 0, 4, 0, 1, 0, 0, 0, 0};
        std::string tmp_clip;
        CHECK(eng.ingest_inbound_chunk(empty_non_zero_chunk, tmp_clip, 1000u) == clipboard::SyncStatus::RejectedInvalidUtf8);
        for (std::uint8_t id = 1; id <= 6; ++id) {
            const std::vector<std::uint8_t> part{0, 0, 0, id, 0, 0, 0, 2, 0, 2, 0, 0, 0, 1, 'x'};
            CHECK(eng.ingest_inbound_chunk(part, tmp_clip, 1000000u + id) == clipboard::SyncStatus::Incomplete);
        }
        CHECK(eng.pending_transfer_count() == clipboard::kMaxIncomingTransfers);
        const std::vector<std::uint8_t> later{0, 0, 0, 99, 0, 0, 0, 2, 0, 2, 0, 0, 0, 1, 'y'};
        CHECK(eng.ingest_inbound_chunk(later, tmp_clip, 12000000u) == clipboard::SyncStatus::Incomplete);
        CHECK(eng.pending_transfer_count() == 1u);

        const std::string max_clip(clipboard::kMaxClipboardBytes, 'x');
        CHECK(eng.prepare_outbound(max_clip, 7u, false, chunks) == clipboard::SyncStatus::Accepted);
        CHECK(chunks.size() == 256u);

        mux::PriorityMux mux_tx(25);
        for (const auto& c : chunks) {
            CHECK(mux_tx.send_reliable(mux::Lane::BulkClipboard, c.bytes, 0u));
        }
        auto first = mux_tx.poll_tx(0u);
        CHECK(first.has_value() && first->lane == static_cast<std::uint8_t>(mux::Lane::BulkClipboard));
        CHECK(mux_tx.send_reliable(mux::Lane::ControlInput, bytes_of("KEY_DOWN_ESC"), 1u));
        auto next = mux_tx.poll_tx(1u);
        CHECK(next.has_value() && next->lane == static_cast<std::uint8_t>(mux::Lane::ControlInput));
        CHECK(mux_tx.queued_count(mux::Lane::BulkClipboard) == 255u);
    }

    // 6. PriorityMux dynamic RTT RTO, inflight cap, and abs/rel motion separation.
    {
        mux::PriorityMux m(30);
        m.update_rtt(100000u);
        CHECK(m.rto_ms() == 170u);
        m.update_rtt(2000000u);
        CHECK(m.rto_ms() == 1000u);
        m.update_rtt(1000u);
        CHECK(m.rto_ms() == 30u);

        for (int i = 0; i < 40; ++i) {
            CHECK(m.send_reliable(mux::Lane::ControlInput, bytes_of("k"), 0u));
        }
        int sent = 0;
        while (auto p = m.poll_tx(0u)) {
            (void)p;
            ++sent;
        }
        CHECK(sent == static_cast<int>(mux::kMaxInflightControl));
        CHECK(m.inflight_count(mux::Lane::ControlInput) == mux::kMaxInflightControl);

        mux::PriorityMux mm(30);
        mm.queue_motion(mux::MotionEvent{5, -3, 0, 1, 0, 0, false});
        mm.queue_motion(mux::MotionEvent{0, 0, 0, 2, 1000, 2000, true});
        auto p1 = mm.poll_tx(0u);
        auto p2 = mm.poll_tx(0u);
        CHECK(p1.has_value() && p2.has_value());
        mux::PriorityMux rx(30);
        std::vector<mux::PriorityMux::Delivery> deliv;
        std::optional<mux::MotionEvent> mot1, mot2;
        std::vector<std::vector<std::uint8_t>> media;
        CHECK(rx.on_rx(p1->bytes, 0u, deliv, mot1, media) && mot1.has_value() && mot1->is_absolute && mot1->abs_x == 1000 && mot1->abs_y == 2000);
        CHECK(rx.on_rx(p2->bytes, 0u, deliv, mot2, media) && mot2.has_value() && !mot2->is_absolute && mot2->dx == 5 && mot2->dy == -3);
    }

    // 7. PriorityMux::send_reliable rejects payloads > kMaxReliableChunkBytes instead of silently slicing.
    {
        mux::PriorityMux tx(30);
        const std::vector<std::uint8_t> oversize(mux::kMaxReliableChunkBytes + 1u, 0x41u);
        CHECK(!tx.send_reliable(mux::Lane::ControlInput, oversize, 0u));
        CHECK(tx.queued_count(mux::Lane::ControlInput) == 0u);
        const std::vector<std::uint8_t> exact(mux::kMaxReliableChunkBytes, 0x42u);
        CHECK(tx.send_reliable(mux::Lane::BulkClipboard, exact, 0u));
        CHECK(tx.queued_count(mux::Lane::BulkClipboard) == 1u);
    }

    // 8. PriorityMux::on_rx rejects far-ahead out-of-order packets so they cannot starve the receive window.
    {
        auto make_reliable = [](std::uint32_t seq, std::string_view payload) {
            std::vector<std::uint8_t> pkt(mux::kReliableHeaderBytes + payload.size(), 0u);
            pkt[0] = static_cast<std::uint8_t>(mux::FrameKind::ReliableData);
            pkt[1] = static_cast<std::uint8_t>(mux::Lane::ControlInput);
            const auto len = static_cast<std::uint16_t>(payload.size());
            pkt[2] = static_cast<std::uint8_t>((len >> 8) & 0xFFu);
            pkt[3] = static_cast<std::uint8_t>(len & 0xFFu);
            pkt[4] = static_cast<std::uint8_t>((seq >> 24) & 0xFFu);
            pkt[5] = static_cast<std::uint8_t>((seq >> 16) & 0xFFu);
            pkt[6] = static_cast<std::uint8_t>((seq >> 8) & 0xFFu);
            pkt[7] = static_cast<std::uint8_t>(seq & 0xFFu);
            std::copy(payload.begin(), payload.end(), pkt.begin() + static_cast<std::ptrdiff_t>(mux::kReliableHeaderBytes));
            return pkt;
        };

        mux::PriorityMux rx(30);
        std::vector<mux::PriorityMux::Delivery> deliv;
        std::optional<mux::MotionEvent> mot;
        std::vector<std::vector<std::uint8_t>> media;
        for (std::uint32_t seq = 1000u; seq < 1256u; ++seq) {
            (void)rx.on_rx(make_reliable(seq, "spam"), 0u, deliv, mot, media);
        }
        CHECK(deliv.empty());
        CHECK(rx.on_rx(make_reliable(2u, "m2"), 0u, deliv, mot, media));
        CHECK(rx.on_rx(make_reliable(1u, "m1"), 0u, deliv, mot, media));
        CHECK(deliv.size() == 2u);
        CHECK(std::string(deliv[0].payload.begin(), deliv[0].payload.end()) == "m1");
        CHECK(std::string(deliv[1].payload.begin(), deliv[1].payload.end()) == "m2");
    }

    // 9. PointerEvent::valid accepts mouse back/forward side buttons and modifier reconciliation preserves held modifiers.
    {
        for (std::uint32_t action : {LH_POINTER_BUTTON_DOWN, LH_POINTER_BUTTON_UP, LH_POINTER_CLICK}) {
            for (std::uint8_t btn : {input::kMouseBack, input::kMouseFwd}) {
                const input::PointerEvent ev{action, btn, 0};
                CHECK(ev.valid());
                const auto enc = input::encode_pointer(ev);
                input::PointerEvent dec{};
                CHECK(input::decode_pointer(enc.data(), enc.size(), dec));
                CHECK(dec.action == action && dec.x == btn && dec.y == 0);
            }
            CHECK(!(input::PointerEvent{action, input::kMouseBack, 1}).valid());
            CHECK(!(input::PointerEvent{action, 1 << 5, 0}).valid());
        }

        constexpr std::uint16_t kHidA = 0x04;
        input::AntiStuckKeyLedger ledger(1500000u);
        RecordingSink sink;
        const std::uint32_t gen = ledger.desktop_generation();
        // Explicit LShift held + key tap up with modifier_mask=0 must keep LShift held.
        CHECK(ledger.apply_key({input::kHidLShift, true, input::kModLShift, gen}, 1000u, sink));
        CHECK(ledger.apply_key({kHidA, true, input::kModLShift | input::kModLCtrl, gen}, 2000u, sink));
        CHECK(ledger.apply_key({kHidA, false, 0u, gen}, 3000u, sink));
        CHECK(!sink.released_key(input::kHidLShift));
        CHECK(sink.released_key(input::kHidLCtrl));

        // Explicit LAlt held + LShift press omitting kModLAlt keeps LAlt held.
        ledger.on_input_reset(sink);
        sink.keys.clear();
        CHECK(ledger.apply_key({input::kHidLAlt, true, input::kModLAlt, gen}, 4000u, sink));
        CHECK(ledger.apply_key({input::kHidLShift, true, input::kModLShift, gen}, 5000u, sink));
        CHECK(ledger.apply_key({input::kHidLShift, false, 0u, gen}, 6000u, sink));
        CHECK(!sink.released_key(input::kHidLAlt));
        CHECK(sink.released_key(input::kHidLShift));

        // Modifier press carrying another modifier bit synthetically presses the carried modifier.
        ledger.on_input_reset(sink);
        sink.keys.clear();
        CHECK(ledger.apply_key({input::kHidLShift, true, input::kModLAlt | input::kModLShift, gen}, 7000u, sink));
        CHECK(sink.keys.size() == 2u && sink.keys[0].first == input::kHidLAlt && sink.keys[0].second);
        CHECK(sink.keys[1].first == input::kHidLShift && sink.keys[1].second);
        CHECK(ledger.apply_key({input::kHidLShift, false, 0u, gen}, 8000u, sink));
        CHECK(ledger.empty() && sink.released_key(input::kHidLAlt) && sink.released_key(input::kHidLShift));
    }

    // 10. clipboard::is_valid_utf8 rejects embedded NUL bytes on both outbound and inbound paths.
    {
        const std::string_view with_nul("abc\0def", 7);
        CHECK(!clipboard::is_valid_utf8(with_nul));
        clipboard::ClipboardSyncEngine eng;
        std::vector<clipboard::OutgoingChunk> chunks;
        CHECK(eng.prepare_outbound(with_nul, 1u, false, chunks) == clipboard::SyncStatus::RejectedInvalidUtf8);
        const std::vector<std::uint8_t> inbound_nul{0, 0, 0, 7, 0, 0, 0, 3, 0, 1, 0, 0, 0, 3, 'a', 0, 'b'};
        std::string out_text;
        CHECK(eng.ingest_inbound_chunk(inbound_nul, out_text, 1000u) == clipboard::SyncStatus::RejectedInvalidUtf8);
    }

    // 11. PriorityMux::next_wakeup_ms computes exact sleep duration across pending, ACK, motion, media, and RTO backoff.
    {
        mux::PriorityMux tx(30);
        mux::PriorityMux rx(30);
        CHECK(tx.next_wakeup_ms(100u) == std::numeric_limits<std::uint64_t>::max());
        CHECK(tx.send_reliable(mux::Lane::ControlInput, bytes_of("ping"), 100u));
        CHECK(tx.next_wakeup_ms(100u) == 0u);
        auto pkt = tx.poll_tx(100u);
        CHECK(pkt.has_value());
        CHECK(tx.next_wakeup_ms(100u) == 30u);
        CHECK(tx.next_wakeup_ms(112u) == 18u);
        CHECK(tx.next_wakeup_ms(130u) == 0u);
        CHECK(tx.next_wakeup_ms(150u) == 0u);
        auto retx = tx.poll_tx(130u);
        CHECK(retx.has_value());
        CHECK(tx.next_wakeup_ms(130u) == 60u);
        CHECK(tx.next_wakeup_ms(185u) == 5u);

        std::vector<mux::PriorityMux::Delivery> deliv;
        std::optional<mux::MotionEvent> mot;
        std::vector<std::vector<std::uint8_t>> media;
        CHECK(rx.on_rx(pkt->bytes, 100u, deliv, mot, media));
        CHECK(rx.next_wakeup_ms(100u) == 0u);
        CHECK(rx.poll_tx(100u).has_value());
        CHECK(rx.next_wakeup_ms(100u) == std::numeric_limits<std::uint64_t>::max());

        rx.queue_motion(mux::MotionEvent{1, 2, 0, 0, 0, 0, false});
        CHECK(rx.next_wakeup_ms(100u) == 0u);
        CHECK(rx.poll_tx(100u).has_value());
        rx.queue_media(bytes_of("m"));
        CHECK(rx.next_wakeup_ms(100u) == 0u);

        // Full inflight window with pending queued must wait for earliest RTO instead of spinning at 0ms.
        mux::PriorityMux full_tx(30);
        for (std::size_t i = 0; i < mux::kMaxInflightControl + 1u; ++i) {
            CHECK(full_tx.send_reliable(mux::Lane::ControlInput, bytes_of("x"), 100u));
        }
        while (full_tx.poll_tx(100u).has_value()) {}
        CHECK(full_tx.inflight_count(mux::Lane::ControlInput) == mux::kMaxInflightControl);
        CHECK(full_tx.queued_count(mux::Lane::ControlInput) == 1u);
        CHECK(full_tx.next_wakeup_ms(105u) == 25u);
    }

    std::puts("mux_input_clipboard_test: ok");
    return 0;
}
