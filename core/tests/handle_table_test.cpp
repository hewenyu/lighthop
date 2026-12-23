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
    test_thread_safety();

    if (failures != 0) {
        std::fprintf(stderr, "handle_table_test: %d failure(s) across %d checks\n", failures, checks);
        return 1;
    }
    std::printf("handle_table_test: %d checks passed\n", checks);
    return 0;
}
