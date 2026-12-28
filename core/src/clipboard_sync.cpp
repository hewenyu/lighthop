#include "lighthop/clipboard_sync.hpp"

#include <sodium.h>

#include <algorithm>

namespace lighthop::clipboard {

namespace {

constexpr std::size_t kChunkHeaderBytes = 14;

std::array<std::uint8_t, 32> sha256_bytes(std::string_view text) noexcept {
    std::array<std::uint8_t, 32> out{};
    (void)::crypto_hash_sha256(out.data(), reinterpret_cast<const unsigned char*>(text.data()), text.size());
    return out;
}

void write_u16_be(std::uint8_t* dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>(v & 0xFFu);
}

void write_u32_be(std::uint8_t* dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

std::uint16_t read_u16_be(const std::uint8_t* src) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(src[0]) << 8) | src[1]);
}

std::uint32_t read_u32_be(const std::uint8_t* src) noexcept {
    return (static_cast<std::uint32_t>(src[0]) << 24)
        | (static_cast<std::uint32_t>(src[1]) << 16)
        | (static_cast<std::uint32_t>(src[2]) << 8)
        | static_cast<std::uint32_t>(src[3]);
}

}

bool is_valid_utf8(std::string_view text) noexcept {
    const auto* p = reinterpret_cast<const std::uint8_t*>(text.data());
    const std::size_t n = text.size();
    std::size_t i = 0;
    while (i < n) {
        const std::uint8_t c = p[i];
        if (c == 0x00u) {
            return false;
        }
        if (c < 0x80u) {
            ++i;
            continue;
        }
        if ((c & 0xE0u) == 0xC0u) {
            if (i + 1 >= n || c < 0xC2u) return false;
            if ((p[i + 1] & 0xC0u) != 0x80u) return false;
            i += 2;
        } else if ((c & 0xF0u) == 0xE0u) {
            if (i + 2 >= n) return false;
            const std::uint8_t c1 = p[i + 1];
            const std::uint8_t c2 = p[i + 2];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) return false;
            if (c == 0xE0u && c1 < 0xA0u) return false;
            if (c == 0xEDu && c1 >= 0xA0u) return false;
            i += 3;
        } else if ((c & 0xF8u) == 0xF0u) {
            if (i + 3 >= n || c > 0xF4u) return false;
            const std::uint8_t c1 = p[i + 1];
            const std::uint8_t c2 = p[i + 2];
            const std::uint8_t c3 = p[i + 3];
            if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) return false;
            if (c == 0xF0u && c1 < 0x90u) return false;
            if (c == 0xF4u && c1 >= 0x90u) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

std::string normalize_newlines_lf(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\r') {
            out.push_back('\n');
            if (i + 1 < text.size() && text[i + 1] == '\n') {
                ++i;
            }
        } else {
            out.push_back(text[i]);
        }
    }
    return out;
}

std::array<std::uint8_t, 32> digest_normalized_lf(std::string_view text) {
    const std::string lf = normalize_newlines_lf(text);
    return sha256_bytes(lf);
}

void ClipboardSyncEngine::prune_incoming(std::uint64_t now_us) {
    if (now_us == 0u) return;
    for (auto it = incoming_.begin(); it != incoming_.end();) {
        if (it->second.first_seen_us != 0u && now_us >= it->second.first_seen_us + kIncomingTransferTtlUs) {
            it = incoming_.erase(it);
        } else {
            ++it;
        }
    }
}

SyncStatus ClipboardSyncEngine::prepare_outbound(
    std::string_view utf8_text,
    std::uint64_t host_change_seq,
    bool is_sensitive,
    std::vector<OutgoingChunk>& out_chunks,
    std::uint64_t now_us
) {
    out_chunks.clear();
    if (secure_desktop_) return SyncStatus::SkippedSecureDesktop;
    if (is_sensitive) return SyncStatus::SkippedSensitive;
    if (utf8_text.size() > kMaxClipboardBytes) return SyncStatus::RejectedOversize;
    if (!is_valid_utf8(utf8_text)) return SyncStatus::RejectedInvalidUtf8;

    const std::string lf = normalize_newlines_lf(utf8_text);
    if (lf.size() > kMaxClipboardBytes) return SyncStatus::RejectedOversize;
    const auto digest = sha256_bytes(lf);

    if (has_last_applied_ && digest == last_applied_digest_ &&
        (host_change_seq == last_applied_host_seq_ || host_change_seq == 0u)) {
        return SyncStatus::SkippedEcho;
    }
    if (has_last_sent_ && digest == last_sent_digest_) {
        const bool cooled_down = (now_us != 0u && last_sent_us_ != 0u && now_us >= last_sent_us_ + kResendCooldownUs);
        if (!cooled_down) return SyncStatus::SkippedEcho;
    }

    has_last_sent_ = true;
    last_sent_digest_ = digest;
    last_sent_us_ = now_us;

    const std::uint32_t transfer_id = next_transfer_id_++;
    const std::size_t chunk_count_sz = lf.empty() ? 1u : ((lf.size() + kMaxChunkPayloadBytes - 1u) / kMaxChunkPayloadBytes);
    const std::uint16_t chunk_count = static_cast<std::uint16_t>(chunk_count_sz);
    for (std::uint16_t idx = 0; idx < chunk_count; ++idx) {
        const std::size_t off = static_cast<std::size_t>(idx) * kMaxChunkPayloadBytes;
        const std::size_t len = lf.empty() ? 0u : std::min(kMaxChunkPayloadBytes, lf.size() - off);
        OutgoingChunk c{};
        c.bytes.resize(kChunkHeaderBytes + len);
        write_u32_be(c.bytes.data(), transfer_id);
        write_u32_be(c.bytes.data() + 4, static_cast<std::uint32_t>(lf.size()));
        write_u16_be(c.bytes.data() + 8, chunk_count);
        write_u16_be(c.bytes.data() + 10, idx);
        write_u16_be(c.bytes.data() + 12, static_cast<std::uint16_t>(len));
        if (len > 0u) {
            std::copy(lf.data() + off, lf.data() + off + len, c.bytes.data() + kChunkHeaderBytes);
        }
        out_chunks.push_back(std::move(c));
    }
    return SyncStatus::Accepted;
}

SyncStatus ClipboardSyncEngine::ingest_inbound_chunk(
    std::span<const std::uint8_t> chunk_bytes,
    std::string& out_normalized_text,
    std::uint64_t now_us
) {
    out_normalized_text.clear();
    if (secure_desktop_) return SyncStatus::SkippedSecureDesktop;
    if (chunk_bytes.size() < kChunkHeaderBytes) return SyncStatus::RejectedInvalidUtf8;

    prune_incoming(now_us);

    const std::uint32_t transfer_id = read_u32_be(chunk_bytes.data());
    const std::uint32_t total_bytes = read_u32_be(chunk_bytes.data() + 4);
    const std::uint16_t chunk_count = read_u16_be(chunk_bytes.data() + 8);
    const std::uint16_t chunk_index = read_u16_be(chunk_bytes.data() + 10);
    const std::uint16_t payload_len = read_u16_be(chunk_bytes.data() + 12);

    if (total_bytes > kMaxClipboardBytes) return SyncStatus::RejectedOversize;
    if (chunk_count == 0u || chunk_count > kMaxChunkCount || chunk_index >= chunk_count) {
        return SyncStatus::RejectedInvalidUtf8;
    }
    if (total_bytes == 0u && chunk_count != 1u) return SyncStatus::RejectedInvalidUtf8;
    if (payload_len == 0u && total_bytes != 0u) return SyncStatus::RejectedInvalidUtf8;
    if (kChunkHeaderBytes + payload_len != chunk_bytes.size()) return SyncStatus::RejectedInvalidUtf8;

    auto it = incoming_.find(transfer_id);
    if (it == incoming_.end()) {
        if (incoming_.size() >= kMaxIncomingTransfers) {
            auto oldest = incoming_.begin();
            for (auto cand = incoming_.begin(); cand != incoming_.end(); ++cand) {
                if (cand->second.first_seen_us < oldest->second.first_seen_us) oldest = cand;
            }
            incoming_.erase(oldest);
        }
        Transfer created{};
        created.total_bytes = total_bytes;
        created.chunk_count = chunk_count;
        created.first_seen_us = now_us;
        it = incoming_.emplace(transfer_id, std::move(created)).first;
    } else if (it->second.total_bytes != total_bytes || it->second.chunk_count != chunk_count) {
        incoming_.erase(it);
        return SyncStatus::RejectedInvalidUtf8;
    }

    auto& tr = it->second;
    if (tr.chunks.find(chunk_index) == tr.chunks.end()) {
        if (tr.received_bytes + payload_len > kMaxClipboardBytes) {
            incoming_.erase(it);
            return SyncStatus::RejectedOversize;
        }
        tr.received_bytes += payload_len;
        tr.chunks.emplace(chunk_index, std::vector<std::uint8_t>(
            chunk_bytes.begin() + static_cast<std::ptrdiff_t>(kChunkHeaderBytes), chunk_bytes.end()));
    }

    if (tr.chunks.size() < tr.chunk_count) {
        return SyncStatus::Incomplete;
    }

    std::string assembled;
    assembled.reserve(tr.total_bytes);
    for (std::uint16_t i = 0; i < tr.chunk_count; ++i) {
        const auto& part = tr.chunks.at(i);
        assembled.append(reinterpret_cast<const char*>(part.data()), part.size());
    }
    const std::uint32_t expected_total = tr.total_bytes;
    incoming_.erase(it);

    if (assembled.size() != expected_total) return SyncStatus::RejectedOversize;
    if (!is_valid_utf8(assembled)) return SyncStatus::RejectedInvalidUtf8;

    out_normalized_text = normalize_newlines_lf(assembled);
    const auto digest = sha256_bytes(out_normalized_text);
    has_last_applied_ = true;
    last_applied_digest_ = digest;
    has_last_sent_ = false;
    last_sent_us_ = 0;
    last_applied_host_seq_ = 0;
    return SyncStatus::Accepted;
}

void ClipboardSyncEngine::mark_host_applied(std::string_view normalized_text, std::uint64_t resulting_host_change_seq) {
    has_last_applied_ = true;
    last_applied_digest_ = digest_normalized_lf(normalized_text);
    last_applied_host_seq_ = resulting_host_change_seq;
    has_last_sent_ = false;
    last_sent_us_ = 0;
}

}
