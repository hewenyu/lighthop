#include "lighthop_core.h"

#include <cstdint>
#include <new>

struct lh_engine {
    std::uint32_t abi_version;
};

namespace {

constexpr char kCoreVersion[] = "0.1.0";

}

extern "C" {

uint32_t lh_abi_version(void) {
    return LH_ABI_VERSION;
}

const char* lh_core_version(void) {
    return kCoreVersion;
}

lh_error_t lh_engine_create(const lh_engine_config_t* config, lh_engine_t** out_engine) {
    if (out_engine != nullptr) *out_engine = nullptr;
    try {
        if (out_engine == nullptr || config == nullptr) return LH_ERR_INVALID_ARG;
        if (config->struct_size < sizeof(lh_engine_config_t)) return LH_ERR_INVALID_ARG;
        if (config->abi_version != LH_ABI_VERSION) return LH_ERR_ABI_MISMATCH;
        auto* engine = new (std::nothrow) lh_engine{config->abi_version};
        if (engine == nullptr) return LH_ERR_OUT_OF_MEMORY;
        *out_engine = engine;
        return LH_OK;
    } catch (...) {
        if (out_engine != nullptr) *out_engine = nullptr;
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_engine_destroy(lh_engine_t* engine) {
    if (engine == nullptr) return LH_ERR_INVALID_ARG;
    try {
        delete engine;
        return LH_OK;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

}
