#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace lighthop::e2ee {

// RFC 6479 style 4096-bit sliding anti-replay window.
// Call can_accept() before AEAD verification and accept() only after AEAD authentication succeeds.
class ReplayWindow4096 {
public:
    static constexpr std::size_t kWindowBits = 4096;
    static constexpr std::size_t kWordBits = 64;
    static constexpr std::size_t kWordCount = (kWindowBits / kWordBits) + 1u;

    void reset() noexcept {
        highest_ = 0;
        words_.fill(0);
    }

    std::uint64_t highest() const noexcept { return highest_; }

    bool can_accept(std::uint64_t seq) const noexcept {
        if (seq == 0u) return false;
        if (highest_ == 0u || seq > highest_) return true;
        const std::uint64_t diff = highest_ - seq;
        if (diff >= kWindowBits) return false;
        const std::size_t word_index = (seq >> 6) % kWordCount;
        const std::uint64_t bit = std::uint64_t{1} << (seq & 63u);
        return (words_[word_index] & bit) == 0u;
    }

    void accept(std::uint64_t seq) noexcept {
        if (seq == 0u) return;
        if (highest_ == 0u) {
            highest_ = seq;
            words_.fill(0);
            words_[(seq >> 6) % kWordCount] = std::uint64_t{1} << (seq & 63u);
            return;
        }
        if (seq > highest_) {
            const std::uint64_t old_word = highest_ >> 6;
            const std::uint64_t new_word = seq >> 6;
            const std::uint64_t word_delta = new_word - old_word;
            if (word_delta >= kWordCount) {
                words_.fill(0);
            } else {
                for (std::uint64_t i = 1u; i <= word_delta; ++i) {
                    words_[(old_word + i) % kWordCount] = 0u;
                }
            }
            highest_ = seq;
        }
        const std::uint64_t diff = highest_ - seq;
        if (diff >= kWindowBits) return;
        const std::size_t word_index = (seq >> 6) % kWordCount;
        words_[word_index] |= std::uint64_t{1} << (seq & 63u);
    }

private:
    std::uint64_t highest_ = 0;
    std::array<std::uint64_t, kWordCount> words_{};
};

}
