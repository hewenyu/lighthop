#include "lighthop_core.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string_view>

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

struct ExtendedConfig {
    lh_engine_config_t base;
    std::uint32_t reserved;
};

void test_version(void) {
    CHECK(lh_abi_version() == LH_ABI_VERSION);
    CHECK(LH_ABI_VERSION == 1u);
    CHECK(std::string_view(lh_core_version()) == "0.1.0");
    CHECK(lh_core_version() != nullptr);
}

void test_create_argument_validation(void) {
    lh_engine_config_t config{};
    config.struct_size = static_cast<std::uint32_t>(sizeof(config));
    config.abi_version = LH_ABI_VERSION;

    CHECK(lh_engine_create(&config, nullptr) == LH_ERR_INVALID_ARG);

    auto* sentinel = reinterpret_cast<lh_engine_t*>(static_cast<std::uintptr_t>(1));
    lh_engine_t* engine = sentinel;
    CHECK(lh_engine_create(nullptr, &engine) == LH_ERR_INVALID_ARG);
    CHECK(engine == nullptr);

    engine = sentinel;
    config.struct_size = 0;
    CHECK(lh_engine_create(&config, &engine) == LH_ERR_INVALID_ARG);
    CHECK(engine == nullptr);

    engine = sentinel;
    config.struct_size = 4;
    CHECK(lh_engine_create(&config, &engine) == LH_ERR_INVALID_ARG);
    CHECK(engine == nullptr);

    engine = sentinel;
    config.struct_size = 7;
    CHECK(lh_engine_create(&config, &engine) == LH_ERR_INVALID_ARG);
    CHECK(engine == nullptr);

    engine = sentinel;
    config.struct_size = static_cast<std::uint32_t>(sizeof(config));
    config.abi_version = LH_ABI_VERSION + 1;
    CHECK(lh_engine_create(&config, &engine) == LH_ERR_ABI_MISMATCH);
    CHECK(engine == nullptr);

    engine = sentinel;
    config.abi_version = 0;
    CHECK(lh_engine_create(&config, &engine) == LH_ERR_ABI_MISMATCH);
    CHECK(engine == nullptr);
}

void test_lifecycle(void) {
    lh_engine_config_t config{};
    config.struct_size = static_cast<std::uint32_t>(sizeof(config));
    config.abi_version = LH_ABI_VERSION;

    lh_engine_t* first = nullptr;
    lh_engine_t* second = nullptr;
    CHECK(lh_engine_create(&config, &first) == LH_OK);
    CHECK(first != nullptr);
    CHECK(lh_engine_create(&config, &second) == LH_OK);
    CHECK(second != nullptr);
    CHECK(first != second);
    CHECK(lh_engine_destroy(first) == LH_OK);
    CHECK(lh_engine_destroy(second) == LH_OK);
    CHECK(lh_engine_destroy(nullptr) == LH_ERR_INVALID_ARG);
}

void test_forward_compatible_config(void) {
    ExtendedConfig extended{};
    extended.base.struct_size = static_cast<std::uint32_t>(sizeof(extended));
    extended.base.abi_version = LH_ABI_VERSION;
    extended.reserved = 0x01020304u;

    lh_engine_t* engine = nullptr;
    CHECK(lh_engine_create(&extended.base, &engine) == LH_OK);
    CHECK(engine != nullptr);
    CHECK(lh_engine_destroy(engine) == LH_OK);
}

void test_legacy_and_state_dir_config(void) {
    struct LegacyConfig {
        std::uint32_t struct_size;
        std::uint32_t abi_version;
    };
    LegacyConfig legacy{static_cast<std::uint32_t>(sizeof(LegacyConfig)), LH_ABI_VERSION};
    static_assert(sizeof(LegacyConfig) == 8u);
    lh_engine_t* legacy_engine = nullptr;
    CHECK(lh_engine_create(reinterpret_cast<const lh_engine_config_t*>(&legacy), &legacy_engine) == LH_OK);
    CHECK(legacy_engine != nullptr);
    CHECK(lh_engine_destroy(legacy_engine) == LH_OK);

    lh_engine_config_t config{};
    config.struct_size = static_cast<std::uint32_t>(sizeof(config));
    config.abi_version = LH_ABI_VERSION;
    config.state_dir_utf8 = "/tmp/lighthop-abi-state-test";
    lh_engine_t* state_engine = nullptr;
    CHECK(lh_engine_create(&config, &state_engine) == LH_OK);
    CHECK(state_engine != nullptr);
    CHECK(lh_engine_destroy(state_engine) == LH_OK);
}

}

int main() {
#ifdef _WIN32
    (void)_putenv_s("LIGHTHOP_DISABLE_OS_KEYCHAIN", "1");
#else
    (void)::setenv("LIGHTHOP_DISABLE_OS_KEYCHAIN", "1", 1);
#endif
    test_version();
    test_create_argument_validation();
    test_lifecycle();
    test_forward_compatible_config();
    test_legacy_and_state_dir_config();

    if (failures != 0) {
        std::fprintf(stderr, "engine_abi_test: %d failure(s) across %d checks\n", failures, checks);
        return 1;
    }
    std::printf("engine_abi_test: %d checks passed\n", checks);
    return 0;
}
