#include "lighthop/mux.hpp"

#include <algorithm>
#include <limits>

namespace lighthop::mux {

namespace {

void write_u32_be(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_i32_be(std::uint8_t* dst, std::int32_t v) noexcept {
    write_u32_be(dst, static_cast<std::uint32_t>(v));
}

void write_u16_be(std::uint8_t* dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>(v & 0xFFu);
}

std::uint32_t read_u32_be(const std::uint8_t* src) noexcept {
    return (static_cast<std::uint32_t>(src[0]) << 24)
        | (static_cast<std::uint32_t>(src[1]) << 16)
        | (static_cast<std::uint32_t>(src[2]) << 8)
        | static_cast<std::uint32_t>(src[3]);
}

std::int32_t read_i32_be(const std::uint8_t* src) noexcept {
    return static_cast<std::int32_t>(read_u32_be(src));
}

std::uint16_t read_u16_be(const std::uint8_t* src) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(src[0]) << 8) | src[1]);
}

std::size_t lane_idx(Lane lane) noexcept {
    return lane == Lane::ControlInput ? 0u : 1u;
}

std::int32_t sat_add(std::int32_t a, std::int32_t b) noexcept {
    const std::int64_t sum = static_cast<std::int64_t>(a) + static_cast<std::int64_t>(b);
    if (sum > std::numeric_limits<std::int32_t>::max()) return std::numeric_limits<std::int32_t>::max();
    if (sum < std::numeric_limits<std::int32_t>::min()) return std::numeric_limits<std::int32_t>::min();
    return static_cast<std::int32_t>(sum);
}

std::vector<std::uint8_t> encode_motion(const MotionEvent& ev) {
    std::vector<std::uint8_t> out(22u);
    out[0] = static_cast<std::uint8_t>(FrameKind::UnreliableMotion);
    out[1] = ev.is_absolute ? 1u : 0u;
    write_i32_be(out.data() + 2, ev.dx);
    write_i32_be(out.data() + 6, ev.dy);
    write_i32_be(out.data() + 10, ev.wheel_x);
    write_i32_be(out.data() + 14, ev.wheel_y);
    write_u16_be(out.data() + 18, ev.abs_x);
    write_u16_be(out.data() + 20, ev.abs_y);
    return out;
}

std::uint64_t entry_rto_ms(std::uint32_t base_rto_ms, std::uint32_t retries) noexcept {
    const std::uint32_t shift = std::min<std::uint32_t>(retries, 6u);
    return std::min<std::uint64_t>(2000u, static_cast<std::uint64_t>(base_rto_ms) << shift);
}

}

PriorityMux::PriorityMux(std::uint32_t rto_ms) : rto_ms_(rto_ms == 0 ? 1 : rto_ms) {}

std::size_t PriorityMux::max_inflight(Lane lane) noexcept {
    return lane == Lane::ControlInput ? kMaxInflightControl : kMaxInflightBulk;
}

void PriorityMux::update_rtt(std::uint64_t rtt_us) noexcept {
    if (rtt_us == 0u) return;
    const std::uint64_t rtt_ms = rtt_us / 1000u;
    const std::uint64_t computed = (rtt_ms * 3u) / 2u + 20u;
    rto_ms_ = static_cast<std::uint32_t>(std::clamp<std::uint64_t>(computed, 30u, 1000u));
}

bool PriorityMux::send_reliable(Lane lane, std::span<const std::uint8_t> payload, std::uint64_t) {
    if (payload.size() > kMaxReliableChunkBytes) {
        return false;
    }
    auto& q = tx_[lane_idx(lane)].pending;
    if (q.size() >= kMaxPendingPerLane) {
        return false;
    }
    q.emplace_back(payload.begin(), payload.end());
    return true;
}

void PriorityMux::queue_motion(const MotionEvent& ev) {
    if (ev.is_absolute) {
        if (!has_abs_motion_) {
            pending_abs_motion_ = ev;
            pending_abs_motion_.dx = 0;
            pending_abs_motion_.dy = 0;
            has_abs_motion_ = true;
        } else {
            pending_abs_motion_.abs_x = ev.abs_x;
            pending_abs_motion_.abs_y = ev.abs_y;
            pending_abs_motion_.wheel_x = sat_add(pending_abs_motion_.wheel_x, ev.wheel_x);
            pending_abs_motion_.wheel_y = sat_add(pending_abs_motion_.wheel_y, ev.wheel_y);
        }
    } else {
        if (!has_rel_motion_) {
            pending_rel_motion_ = ev;
            pending_rel_motion_.abs_x = 0;
            pending_rel_motion_.abs_y = 0;
            has_rel_motion_ = true;
        } else {
            pending_rel_motion_.dx = sat_add(pending_rel_motion_.dx, ev.dx);
            pending_rel_motion_.dy = sat_add(pending_rel_motion_.dy, ev.dy);
            pending_rel_motion_.wheel_x = sat_add(pending_rel_motion_.wheel_x, ev.wheel_x);
            pending_rel_motion_.wheel_y = sat_add(pending_rel_motion_.wheel_y, ev.wheel_y);
        }
    }
}

void PriorityMux::queue_media(std::span<const std::uint8_t> payload) {
    if (payload.size() > kMaxUnreliableBytes) return;
    if (media_tx_.size() >= 64u) {
        media_tx_.pop_front();
    }
    media_tx_.emplace_back(payload.begin(), payload.end());
}

std::vector<std::uint8_t> PriorityMux::encode_reliable_data(
    Lane lane,
    std::uint32_t seq,
    std::span<const std::uint8_t> payload
) const {
    std::vector<std::uint8_t> out(kReliableHeaderBytes + payload.size());
    out[0] = static_cast<std::uint8_t>(FrameKind::ReliableData);
    out[1] = static_cast<std::uint8_t>(lane);
    write_u16_be(out.data() + 2, static_cast<std::uint16_t>(payload.size()));
    write_u32_be(out.data() + 4, seq);
    write_u32_be(out.data() + 8, rx_[lane_idx(lane)].expected_seq - 1u);
    if (!payload.empty()) {
        std::copy(payload.begin(), payload.end(), out.begin() + static_cast<std::ptrdiff_t>(kReliableHeaderBytes));
    }
    return out;
}

std::vector<std::uint8_t> PriorityMux::encode_ack(Lane lane) const {
    const auto& rx = rx_[lane_idx(lane)];
    const std::uint32_t ack_base = rx.expected_seq - 1u;
    std::uint32_t sack_mask = 0;
    for (const auto& [seq, _] : rx.ooo) {
        if (seq > rx.expected_seq) {
            const std::uint32_t bit = seq - rx.expected_seq - 1u;
            if (bit < 32u) {
                sack_mask |= (1u << bit);
            }
        }
    }
    std::vector<std::uint8_t> out(12u);
    out[0] = static_cast<std::uint8_t>(FrameKind::ReliableAck);
    out[1] = static_cast<std::uint8_t>(lane);
    out[2] = 0;
    out[3] = 0;
    write_u32_be(out.data() + 4, ack_base);
    write_u32_be(out.data() + 8, sack_mask);
    return out;
}

void PriorityMux::apply_ack(Lane lane, std::uint32_t ack_base, std::uint32_t sack_mask) {
    auto& inflight = tx_[lane_idx(lane)].inflight;
    for (auto it = inflight.begin(); it != inflight.end();) {
        const std::uint32_t seq = it->first;
        bool acked = (seq <= ack_base);
        if (!acked && seq > ack_base + 1u) {
            const std::uint32_t bit = seq - (ack_base + 2u);
            if (bit < 32u && (sack_mask & (1u << bit)) != 0u) {
                acked = true;
            }
        }
        if (acked) it = inflight.erase(it);
        else ++it;
    }
}

std::optional<OutgoingPacket> PriorityMux::poll_tx(std::uint64_t now_ms) {
    auto poll_lane = [&](Lane lane) -> std::optional<OutgoingPacket> {
        const std::size_t idx = lane_idx(lane);
        auto& ltx = tx_[idx];
        if (ltx.need_ack) {
            ltx.need_ack = false;
            return OutgoingPacket{encode_ack(lane), static_cast<std::uint8_t>(lane), 0, false};
        }
        for (auto& [seq, entry] : ltx.inflight) {
            const std::uint64_t entry_rto = entry_rto_ms(rto_ms_, entry.retries);
            if (now_ms >= entry.sent_ms + entry_rto) {
                entry.sent_ms = now_ms;
                ++entry.retries;
                return OutgoingPacket{entry.wire_bytes, static_cast<std::uint8_t>(lane), seq, true};
            }
        }
        if (!ltx.pending.empty() && ltx.inflight.size() < max_inflight(lane)) {
            const std::uint32_t seq = ltx.next_seq++;
            auto payload = std::move(ltx.pending.front());
            ltx.pending.pop_front();
            auto wire = encode_reliable_data(lane, seq, payload);
            ltx.inflight.emplace(seq, SentEntry{seq, wire, now_ms, 0});
            return OutgoingPacket{std::move(wire), static_cast<std::uint8_t>(lane), seq, true};
        }
        return std::nullopt;
    };

    if (auto pkt = poll_lane(Lane::ControlInput)) return pkt;

    if (has_abs_motion_) {
        auto out = encode_motion(pending_abs_motion_);
        has_abs_motion_ = false;
        pending_abs_motion_ = {};
        return OutgoingPacket{std::move(out), 0, 0, false};
    }
    if (has_rel_motion_) {
        auto out = encode_motion(pending_rel_motion_);
        has_rel_motion_ = false;
        pending_rel_motion_ = {};
        return OutgoingPacket{std::move(out), 0, 0, false};
    }

    if (!media_tx_.empty()) {
        auto payload = std::move(media_tx_.front());
        media_tx_.pop_front();
        std::vector<std::uint8_t> out(4u + payload.size());
        out[0] = static_cast<std::uint8_t>(FrameKind::UnreliableMedia);
        out[1] = 0;
        write_u16_be(out.data() + 2, static_cast<std::uint16_t>(payload.size()));
        std::copy(payload.begin(), payload.end(), out.begin() + 4);
        return OutgoingPacket{std::move(out), 2, 0, false};
    }

    return poll_lane(Lane::BulkClipboard);
}

std::uint64_t PriorityMux::next_wakeup_ms(std::uint64_t now_ms) const noexcept {
    if (has_abs_motion_ || has_rel_motion_ || !media_tx_.empty()) {
        return 0u;
    }
    std::uint64_t min_wait = std::numeric_limits<std::uint64_t>::max();
    for (const Lane lane : {Lane::ControlInput, Lane::BulkClipboard}) {
        const auto& ltx = tx_[lane_idx(lane)];
        if (ltx.need_ack) return 0u;
        if (!ltx.pending.empty() && ltx.inflight.size() < max_inflight(lane)) return 0u;
        for (const auto& [_, entry] : ltx.inflight) {
            const std::uint64_t entry_rto = entry_rto_ms(rto_ms_, entry.retries);
            if (now_ms >= entry.sent_ms) {
                const std::uint64_t elapsed = now_ms - entry.sent_ms;
                if (elapsed >= entry_rto) return 0u;
                min_wait = std::min(min_wait, entry_rto - elapsed);
            } else {
                const std::uint64_t ahead = entry.sent_ms - now_ms;
                const std::uint64_t wait = (ahead > std::numeric_limits<std::uint64_t>::max() - entry_rto)
                    ? std::numeric_limits<std::uint64_t>::max()
                    : entry_rto + ahead;
                min_wait = std::min(min_wait, wait);
            }
        }
    }
    return min_wait;
}

bool PriorityMux::on_rx(
    std::span<const std::uint8_t> packet,
    std::uint64_t,
    std::vector<Delivery>& out_reliable,
    std::optional<MotionEvent>& out_motion,
    std::vector<std::vector<std::uint8_t>>& out_media
) {
    if (packet.empty()) return false;
    const auto kind = static_cast<FrameKind>(packet[0]);
    if (kind == FrameKind::ReliableData) {
        if (packet.size() < kReliableHeaderBytes) return false;
        const std::uint8_t lane_byte = packet[1];
        if (lane_byte > 1u) return false;
        const Lane lane = lane_byte == 0u ? Lane::ControlInput : Lane::BulkClipboard;
        const std::uint16_t payload_len = read_u16_be(packet.data() + 2);
        if (kReliableHeaderBytes + payload_len != packet.size()) return false;
        const std::uint32_t seq = read_u32_be(packet.data() + 4);
        const std::uint32_t piggy_ack = read_u32_be(packet.data() + 8);
        apply_ack(lane, piggy_ack, 0u);

        auto& rx = rx_[lane_idx(lane)];
        tx_[lane_idx(lane)].need_ack = true;
        if (seq < rx.expected_seq || seq == 0u) {
            return true;
        }
        if (seq == rx.expected_seq) {
            std::vector<std::uint8_t> payload(
                packet.begin() + static_cast<std::ptrdiff_t>(kReliableHeaderBytes), packet.end());
            out_reliable.push_back(Delivery{lane, std::move(payload)});
            ++rx.expected_seq;
            while (true) {
                auto it = rx.ooo.find(rx.expected_seq);
                if (it == rx.ooo.end()) break;
                out_reliable.push_back(Delivery{lane, std::move(it->second)});
                rx.ooo.erase(it);
                ++rx.expected_seq;
            }
        } else if (seq - rx.expected_seq <= kMaxOooWindow &&
                   rx.ooo.size() < kMaxOooWindow &&
                   rx.ooo.find(seq) == rx.ooo.end()) {
            rx.ooo.emplace(seq, std::vector<std::uint8_t>(
                packet.begin() + static_cast<std::ptrdiff_t>(kReliableHeaderBytes), packet.end()));
        }
        return true;
    }

    if (kind == FrameKind::ReliableAck) {
        if (packet.size() != 12u) return false;
        const std::uint8_t lane_byte = packet[1];
        if (lane_byte > 1u) return false;
        const Lane lane = lane_byte == 0u ? Lane::ControlInput : Lane::BulkClipboard;
        const std::uint32_t ack_base = read_u32_be(packet.data() + 4);
        const std::uint32_t sack_mask = read_u32_be(packet.data() + 8);
        apply_ack(lane, ack_base, sack_mask);
        return true;
    }

    if (kind == FrameKind::UnreliableMotion) {
        if (packet.size() != 22u) return false;
        MotionEvent ev{};
        ev.is_absolute = (packet[1] != 0u);
        ev.dx = read_i32_be(packet.data() + 2);
        ev.dy = read_i32_be(packet.data() + 6);
        ev.wheel_x = read_i32_be(packet.data() + 10);
        ev.wheel_y = read_i32_be(packet.data() + 14);
        ev.abs_x = read_u16_be(packet.data() + 18);
        ev.abs_y = read_u16_be(packet.data() + 20);
        out_motion = ev;
        return true;
    }

    if (kind == FrameKind::UnreliableMedia) {
        if (packet.size() < 4u) return false;
        const std::uint16_t len = read_u16_be(packet.data() + 2);
        if (4u + len != packet.size()) return false;
        out_media.emplace_back(packet.begin() + 4, packet.end());
        return true;
    }

    return false;
}

std::size_t PriorityMux::inflight_count(Lane lane) const noexcept {
    return tx_[lane_idx(lane)].inflight.size();
}

std::size_t PriorityMux::queued_count(Lane lane) const noexcept {
    return tx_[lane_idx(lane)].pending.size();
}

}
