#include "lighthop_core.h"

#include <stdio.h>

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
            return 1;                                                         \
        }                                                                     \
    } while (0)

int main(void) {
    lh_engine_config_t config;
    lh_engine_t* engine = NULL;

    CHECK(LH_ABI_VERSION == 1u);
    CHECK(LH_INVALID_HANDLE == 0);
    CHECK(lh_abi_version() == LH_ABI_VERSION);
    CHECK(lh_core_version() != NULL);
    CHECK(lh_core_version()[0] != '\0');
    CHECK(lh_engine_destroy(NULL) == LH_ERR_INVALID_ARG);

    engine = (lh_engine_t*)(uintptr_t)1;
    CHECK(lh_engine_create(NULL, &engine) == LH_ERR_INVALID_ARG);
    CHECK(engine == NULL);
    CHECK(lh_engine_create(NULL, NULL) == LH_ERR_INVALID_ARG);

    config.struct_size = (uint32_t)sizeof(config);
    config.abi_version = LH_ABI_VERSION;
    CHECK(lh_engine_create(&config, &engine) == LH_OK);
    CHECK(engine != NULL);
    CHECK(lh_engine_destroy(engine) == LH_OK);

    puts("c_abi_smoke_test: ok");
    return 0;
}
