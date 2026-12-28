#pragma once

#include "lighthop_core.h"

#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <vector>

namespace lighthop::mux {

inline constexpr std::size_t kMaxInnerPlaintextBytes = 1151;
inline constexpr std::size_t kReliableHeaderBytes = 12;
inline constexpr std::size_t kMaxReliableChunkBytes = 1100;
inline constexpr std::size_t kMaxUnreliableBytes = 1136;
inline constexpr std::size_t kMaxInflightControl = 32;
inline constexpr std::size_t kMaxInflightBulk = 16;
inline constexpr std::size_t kMaxPendingPerLane = 256;
inline constexpr std::size_t kMaxOooWindow = 256;

enum class FrameKind : std::uint8_t {
    ReliableData = 1,
    ReliableAck = 2,
    UnreliableMotion = 3,
    UnreliableMedia = 4,
};

enum class Lane : std::uint8_t {
    ControlInput = 0,
    BulkClipboard = 1,
};

struct MotionEvent {
    std::int32_t dx = 0;
    std::int32_t dy = 0;
    std::int32_t wheel_x = 0;
    std::int32_t wheel_y = 0;
    std::uint16_t abs_x = 0;
    std::uint16_t abs_y = 0;
    bool is_absolute = false;
};

struct OutgoingPacket {
    std::vector<std::uint8_t> bytes;
    std::uint8_t lane = 0;
    std::uint32_t seq = 0;
    bool reliable = false;
};

class PriorityMux {
public:
    explicit PriorityMux(std::uint32_t rto_ms = 30);

    void update_rtt(std::uint64_t rtt_us) noexcept;
    std::uint32_t rto_ms() const noexcept { return rto_ms_; }

    bool send_reliable(Lane lane, std::span<const std::uint8_t> payload, std::uint64_t now_ms);
    void queue_motion(const MotionEvent& ev);
    void queue_media(std::span<const std::uint8_t> payload);

    std::optional<OutgoingPacket> poll_tx(std::uint64_t now_ms);
    // Returns ms to wait from now_ms (0 if sendable now, UINT64_MAX if idle).
    std::uint64_t next_wakeup_ms(std::uint64_t now_ms) const noexcept;

    struct Delivery {
        Lane lane = Lane::ControlInput;
        std::vector<std::uint8_t> payload;
    };

    bool on_rx(
        std::span<const std::uint8_t> packet,
        std::uint64_t now_ms,
        std::vector<Delivery>& out_reliable,
        std::optional<MotionEvent>& out_motion,
        std::vector<std::vector<std::uint8_t>>& out_media
    );

    std::size_t inflight_count(Lane lane) const noexcept;
    std::size_t queued_count(Lane lane) const noexcept;

private:
    struct SentEntry {
        std::uint32_t seq = 0;
        std::vector<std::uint8_t> wire_bytes;
        std::uint64_t sent_ms = 0;
        std::uint32_t retries = 0;
    };

    struct LaneTx {
        std::uint32_t next_seq = 1;
        std::deque<std::vector<std::uint8_t>> pending;
        std::map<std::uint32_t, SentEntry> inflight;
        bool need_ack = false;
    };

    struct LaneRx {
        std::uint32_t expected_seq = 1;
        std::map<std::uint32_t, std::vector<std::uint8_t>> ooo;
    };

    static std::size_t max_inflight(Lane lane) noexcept;
    std::vector<std::uint8_t> encode_reliable_data(Lane lane, std::uint32_t seq, std::span<const std::uint8_t> payload) const;
    std::vector<std::uint8_t> encode_ack(Lane lane) const;
    void apply_ack(Lane lane, std::uint32_t ack_base, std::uint32_t sack_mask);

    std::uint32_t rto_ms_;
    LaneTx tx_[2];
    LaneRx rx_[2];
    bool has_abs_motion_ = false;
    MotionEvent pending_abs_motion_{};
    bool has_rel_motion_ = false;
    MotionEvent pending_rel_motion_{};
    std::deque<std::vector<std::uint8_t>> media_tx_;
};

}
