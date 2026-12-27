#pragma once

#include "lighthop_core.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace lighthop::clipboard {

inline constexpr std::size_t kMaxClipboardBytes = 256u * 1024u;
inline constexpr std::size_t kMaxChunkPayloadBytes = 1024u;
inline constexpr std::uint16_t kMaxChunkCount = 256u;
inline constexpr std::size_t kMaxIncomingTransfers = 4u;
inline constexpr std::uint64_t kIncomingTransferTtlUs = 10'000'000u;
inline constexpr std::uint64_t kResendCooldownUs = 2'000'000u;

bool is_valid_utf8(std::string_view text) noexcept;
std::string normalize_newlines_lf(std::string_view text);
std::array<std::uint8_t, 32> digest_normalized_lf(std::string_view text);

struct OutgoingChunk {
    std::vector<std::uint8_t> bytes;
};

enum class SyncStatus {
    Accepted,
    SkippedEcho,
    SkippedSensitive,
    SkippedSecureDesktop,
    RejectedOversize,
    RejectedInvalidUtf8,
    Incomplete,
};

class ClipboardSyncEngine {
public:
    void set_secure_desktop(bool active) noexcept { secure_desktop_ = active; }
    bool is_secure_desktop() const noexcept { return secure_desktop_; }
    void outbound_failed() noexcept { has_last_sent_ = false; }
    void clear_last_sent() noexcept { has_last_sent_ = false; }

    SyncStatus prepare_outbound(
        std::string_view utf8_text,
        std::uint64_t host_change_seq,
        bool is_sensitive,
        std::vector<OutgoingChunk>& out_chunks,
        std::uint64_t now_us = 0
    );

    SyncStatus ingest_inbound_chunk(
        std::span<const std::uint8_t> chunk_bytes,
        std::string& out_normalized_text,
        std::uint64_t now_us = 0
    );

    void mark_host_applied(std::string_view normalized_text, std::uint64_t resulting_host_change_seq);
    std::size_t pending_transfer_count() const noexcept { return incoming_.size(); }

private:
    struct Transfer {
        std::uint32_t total_bytes = 0;
        std::uint16_t chunk_count = 0;
        std::uint64_t first_seen_us = 0;
        std::map<std::uint16_t, std::vector<std::uint8_t>> chunks;
        std::size_t received_bytes = 0;
    };

    void prune_incoming(std::uint64_t now_us);

    bool secure_desktop_ = false;
    std::uint32_t next_transfer_id_ = 1;
    bool has_last_sent_ = false;
    std::array<std::uint8_t, 32> last_sent_digest_{};
    std::uint64_t last_sent_us_ = 0;
    bool has_last_applied_ = false;
    std::array<std::uint8_t, 32> last_applied_digest_{};
    std::uint64_t last_applied_host_seq_ = 0;
    std::map<std::uint32_t, Transfer> incoming_;
};

}
