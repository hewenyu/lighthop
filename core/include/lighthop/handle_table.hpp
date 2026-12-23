#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace lighthop {

template <typename T>
class HandleTable {
public:
    using Handle = std::uint64_t;
    static constexpr std::uint32_t kMaxGeneration = std::numeric_limits<std::uint32_t>::max();

    explicit HandleTable(std::uint32_t initial_generation = 1u) : initial_generation_(initial_generation) {
        if (initial_generation == 0u || initial_generation >= kMaxGeneration) {
            throw std::invalid_argument("HandleTable initial generation must be in 1..UINT32_MAX-1");
        }
    }

    HandleTable(const HandleTable&) = delete;
    HandleTable& operator=(const HandleTable&) = delete;

    Handle insert(T value) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!free_slots_.empty()) {
            const std::uint32_t slot = free_slots_.back();
            Slot& entry = slots_[slot - 1u];
            entry.value.emplace(std::move(value));
            free_slots_.pop_back();
            entry.occupied = true;
            ++occupied_;
            return encode(entry.generation, slot);
        }
        constexpr std::size_t kMaxSlots = static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max());
        if (slots_.size() >= kMaxSlots) {
            throw std::length_error("handle table slot limit reached");
        }
        const std::size_t required = slots_.size() + 1u;
        if (free_slots_.capacity() < required) {
            const std::size_t current_cap = free_slots_.capacity();
            const std::size_t doubled = current_cap > (kMaxSlots / 2u) ? kMaxSlots : current_cap * 2u;
            const std::size_t target = std::min(kMaxSlots, std::max(required, doubled));
            free_slots_.reserve(target);
        }
        slots_.emplace_back(std::move(value), initial_generation_, true);
        ++occupied_;
        return encode(initial_generation_, static_cast<std::uint32_t>(slots_.size()));
    }

    std::optional<T> get(Handle handle) const {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::uint32_t slot = slot_of(handle);
        const std::uint32_t generation = generation_of(handle);
        if (slot == 0u || generation == 0u || slot > slots_.size()) return std::nullopt;
        const Slot& entry = slots_[slot - 1u];
        if (!entry.occupied || entry.generation != generation) return std::nullopt;
        return entry.value;
    }

    bool erase(Handle handle) {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::uint32_t slot = slot_of(handle);
        const std::uint32_t generation = generation_of(handle);
        if (slot == 0u || generation == 0u || slot > slots_.size()) return false;
        Slot& entry = slots_[slot - 1u];
        if (!entry.occupied || entry.generation != generation) return false;
        const bool reusable = (entry.generation < kMaxGeneration - 1u);
        entry.value.reset();
        entry.occupied = false;
        --occupied_;
        if (!reusable) return true;
        entry.generation += 1u;
        free_slots_.push_back(slot);
        return true;
    }

    std::size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return occupied_;
    }

    std::vector<Handle> handles() const {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<Handle> active;
        active.reserve(occupied_);
        for (std::size_t i = 0; i < slots_.size(); ++i) {
            const Slot& entry = slots_[i];
            if (entry.occupied) {
                active.push_back(encode(entry.generation, static_cast<std::uint32_t>(i + 1u)));
            }
        }
        return active;
    }

    std::vector<std::pair<Handle, T>> snapshot() const {
        std::lock_guard<std::mutex> lock(mutex_);
        std::vector<std::pair<Handle, T>> active;
        active.reserve(occupied_);
        for (std::size_t i = 0; i < slots_.size(); ++i) {
            const Slot& entry = slots_[i];
            if (entry.occupied && entry.value.has_value()) {
                active.emplace_back(encode(entry.generation, static_cast<std::uint32_t>(i + 1u)), *entry.value);
            }
        }
        return active;
    }

    static constexpr std::uint32_t slot_of(Handle handle) noexcept {
        return static_cast<std::uint32_t>(handle & 0xffffffffu);
    }

    static constexpr std::uint32_t generation_of(Handle handle) noexcept {
        return static_cast<std::uint32_t>(handle >> 32);
    }

private:
    struct Slot {
        Slot(T&& initial_value, std::uint32_t initial_gen, bool is_occupied)
            : value(std::in_place, std::move(initial_value)), generation(initial_gen), occupied(is_occupied) {}

        std::optional<T> value;
        std::uint32_t generation;
        bool occupied;
    };

    static constexpr Handle encode(std::uint32_t generation, std::uint32_t slot) noexcept {
        return (static_cast<Handle>(generation) << 32) | static_cast<Handle>(slot);
    }

    mutable std::mutex mutex_;
    std::vector<Slot> slots_;
    std::vector<std::uint32_t> free_slots_;
    std::uint32_t initial_generation_;
    std::size_t occupied_ = 0;
};

}
