#include "lighthop/handle_table.hpp"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

int failures = 0;
int checks = 0;

void check(bool condition, const char* expression, const char* file, int line) {
    ++checks;
    if (!condition) {
        ++failures;
        std::fprintf(stderr, "FAIL %s:%d: %s\n", file, line, expression);
    }
}

}

#define CHECK(expression) check((expression), #expression, __FILE__, __LINE__)

namespace {

using Table = lighthop::HandleTable<std::string>;

std::uint32_t slot_of(std::uint64_t handle) {
    return static_cast<std::uint32_t>(handle & 0xffffffffu);
}

std::uint32_t generation_of(std::uint64_t handle) {
    return static_cast<std::uint32_t>(handle >> 32);
}

void test_basic_insert_get_erase(void) {
    Table table;
    CHECK(table.size() == 0);

    const auto handle = table.insert("alpha");
    CHECK(handle != 0);
    CHECK(slot_of(handle) == 1u);
    CHECK(generation_of(handle) == 1u);
    CHECK(table.size() == 1);

    const auto value = table.get(handle);
    CHECK(value.has_value());
    CHECK(value.has_value() && *value == "alpha");

    CHECK(table.erase(handle));
    CHECK(!table.erase(handle));
    CHECK(table.size() == 0);
    CHECK(!table.get(handle).has_value());
}

void test_slot_reuse_increments_generation(void) {
    Table table;
    const auto first = table.insert("first");
    CHECK(table.erase(first));

    const auto second = table.insert("second");
    CHECK(slot_of(second) == slot_of(first));
    CHECK(generation_of(second) == generation_of(first) + 1u);
    CHECK(!table.get(first).has_value());
    const auto value = table.get(second);
    CHECK(value.has_value() && *value == "second");
}

void test_multiple_slots_and_invalid_handles(void) {
    Table table;
    const auto first = table.insert("one");
    const auto second = table.insert("two");
    const auto third = table.insert("three");
    CHECK(slot_of(first) == 1u);
    CHECK(slot_of(second) == 2u);
    CHECK(slot_of(third) == 3u);
    CHECK(table.size() == 3);

    CHECK(table.erase(second));
    CHECK(table.get(first).has_value());
    CHECK(!table.get(second).has_value());
    CHECK(table.get(third).has_value());

    const auto reused = table.insert("replacement");
    CHECK(slot_of(reused) == 2u);
    CHECK(generation_of(reused) == 2u);
    CHECK(!table.get(second).has_value());
    const auto replacement = table.get(reused);
    CHECK(replacement.has_value() && *replacement == "replacement");

    CHECK(!table.get(0).has_value());
    CHECK(!table.get(third << 32).has_value());
    CHECK(!table.get(generation_of(third)).has_value());
    CHECK(!table.get((static_cast<std::uint64_t>(1u) << 32) | 99u).has_value());
    CHECK(!table.erase(0));
    CHECK(table.size() == 3);
}

void test_generation_retirement(void) {
    constexpr std::uint32_t max_generation = std::numeric_limits<std::uint32_t>::max();
    Table table(max_generation - 1u);

    const auto first = table.insert("first");
    CHECK(generation_of(first) == max_generation - 1u);
    CHECK(slot_of(first) == 1u);
    CHECK(table.erase(first));

    const auto second = table.insert("second");
    CHECK(slot_of(second) == 2u);
    CHECK(generation_of(second) == max_generation - 1u);
    CHECK(!table.get(first).has_value());
    CHECK(table.erase(second));

    const auto third = table.insert("third");
    CHECK(slot_of(third) == 3u);
    CHECK(table.erase(third));
}

void test_invalid_initial_generation(void) {
    constexpr std::uint32_t max_generation = std::numeric_limits<std::uint32_t>::max();
    bool threw_zero = false;
    try {
        Table table(0u);
        (void)table;
    } catch (const std::invalid_argument&) {
        threw_zero = true;
    }
    CHECK(threw_zero);

    bool threw_max = false;
    try {
        Table table(max_generation);
        (void)table;
    } catch (const std::invalid_argument&) {
        threw_max = true;
    }
    CHECK(threw_max);
}

void test_non_default_constructible_and_exception_safety(void) {
    struct NonDefault {
        int id;
        NonDefault() = delete;
        explicit NonDefault(int v) : id(v) {}
    };

    lighthop::HandleTable<NonDefault> nd_table;
    const auto nd_handle = nd_table.insert(NonDefault(7));
    CHECK(nd_table.size() == 1);
    const auto nd_val = nd_table.get(nd_handle);
    CHECK(nd_val.has_value() && nd_val->id == 7);
    CHECK(nd_table.erase(nd_handle));
    CHECK(nd_table.size() == 0);
    const auto nd_reused = nd_table.insert(NonDefault(11));
    CHECK(slot_of(nd_reused) == slot_of(nd_handle));
    CHECK(generation_of(nd_reused) == generation_of(nd_handle) + 1u);
    CHECK(nd_table.get(nd_reused).has_value() && nd_table.get(nd_reused)->id == 11);

    struct ThrowingMove {
        int id;
        bool fail_move;
        ThrowingMove() = delete;
        ThrowingMove(int v, bool should_fail) : id(v), fail_move(should_fail) {}
        ThrowingMove(const ThrowingMove&) = default;
        ThrowingMove& operator=(const ThrowingMove&) = default;
        ThrowingMove(ThrowingMove&& other) : id(other.id), fail_move(other.fail_move) {
            if (fail_move) throw std::runtime_error("boom");
        }
        ThrowingMove& operator=(ThrowingMove&&) = default;
    };

    lighthop::HandleTable<ThrowingMove> ex_table;
    const auto first = ex_table.insert(ThrowingMove(1, false));
    CHECK(slot_of(first) == 1u);
    CHECK(ex_table.erase(first));
    CHECK(ex_table.size() == 0);

    bool threw_reuse = false;
    try {
        (void)ex_table.insert(ThrowingMove(2, true));
    } catch (const std::runtime_error&) {
        threw_reuse = true;
    }
    CHECK(threw_reuse);
    CHECK(ex_table.size() == 0);

    const auto recovered = ex_table.insert(ThrowingMove(3, false));
    CHECK(slot_of(recovered) == 1u);
    CHECK(generation_of(recovered) == 2u);
    CHECK(ex_table.size() == 1);
    const auto got = ex_table.get(recovered);
    CHECK(got.has_value() && got->id == 3);

    bool threw_append = false;
    try {
        (void)ex_table.insert(ThrowingMove(4, true));
    } catch (const std::runtime_error&) {
        threw_append = true;
    }
    CHECK(threw_append);
    CHECK(ex_table.size() == 1);

    const auto second = ex_table.insert(ThrowingMove(5, false));
    CHECK(slot_of(second) == 2u);
    CHECK(ex_table.size() == 2);
}

void test_bulk_insert_and_erase(void) {
    lighthop::HandleTable<int> table;
    constexpr std::size_t count = 20000;
    std::vector<lighthop::HandleTable<int>::Handle> first_batch;
    first_batch.reserve(count);

    for (std::size_t i = 0; i < count; ++i) {
        const auto handle = table.insert(static_cast<int>(i));
        first_batch.push_back(handle);
        CHECK(slot_of(handle) == static_cast<std::uint32_t>(i + 1u));
        CHECK(generation_of(handle) == 1u);
    }
    CHECK(table.size() == count);

    for (std::size_t i = 0; i < count; ++i) {
        const auto value = table.get(first_batch[i]);
        CHECK(value.has_value() && *value == static_cast<int>(i));
    }

    for (std::size_t i = 0; i < count; ++i) {
        CHECK(table.erase(first_batch[i]));
        CHECK(!table.erase(first_batch[i]));
    }
    CHECK(table.size() == 0);

    std::vector<lighthop::HandleTable<int>::Handle> second_batch;
    second_batch.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const auto handle = table.insert(static_cast<int>(count + i));
        second_batch.push_back(handle);
        CHECK(generation_of(handle) == 2u);
        CHECK(slot_of(handle) >= 1u && slot_of(handle) <= static_cast<std::uint32_t>(count));
    }
    CHECK(table.size() == count);

    for (std::size_t i = 0; i < count; ++i) {
        CHECK(!table.get(first_batch[i]).has_value());
        const auto value = table.get(second_batch[i]);
        CHECK(value.has_value() && *value == static_cast<int>(count + i));
    }

    for (std::size_t i = 0; i < count; ++i) {
        CHECK(table.erase(second_batch[i]));
    }
    CHECK(table.size() == 0);
}

void test_thread_safety(void) {
    lighthop::HandleTable<int> table;
    constexpr int thread_count = 4;
    constexpr int iterations = 1000;
    std::atomic<int> local_failures{0};
    std::vector<std::thread> threads;
    threads.reserve(thread_count);
    for (int t = 0; t < thread_count; ++t) {
        threads.emplace_back([&table, t, &local_failures] {
            for (int i = 0; i < iterations; ++i) {
                const int expected = t * iterations + i;
                const auto handle = table.insert(expected);
                const auto value = table.get(handle);
                if (!value.has_value() || *value != expected) local_failures.fetch_add(1);
                if (!table.erase(handle)) local_failures.fetch_add(1);
            }
        });
    }
    for (auto& thread : threads) thread.join();
    CHECK(local_failures.load() == 0);
    CHECK(table.size() == 0);
}

}

int main() {
    test_basic_insert_get_erase();
    test_slot_reuse_increments_generation();
    test_multiple_slots_and_invalid_handles();
    test_generation_retirement();
    test_invalid_initial_generation();
    test_non_default_constructible_and_exception_safety();
    test_bulk_insert_and_erase();
    test_thread_safety();

    if (failures != 0) {
        std::fprintf(stderr, "handle_table_test: %d failure(s) across %d checks\n", failures, checks);
        return 1;
    }
    std::printf("handle_table_test: %d checks passed\n", checks);
    return 0;
}
