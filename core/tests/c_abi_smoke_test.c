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
    lh_engine_config_t config = {0};
    lh_engine_t* engine = NULL;
    uint16_t ipc_port = 0u;

    CHECK(LH_ABI_VERSION == 1u);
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

    CHECK(lh_engine_set_video_sink(NULL, NULL, NULL) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_set_video_sink(engine, NULL, NULL) == LH_OK);
    CHECK(lh_engine_request_keyframe(NULL) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_request_keyframe(engine) == LH_ERR_INVALID_STATE);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_TAP, -1, 65535) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_RELATIVE, 1, 2) == LH_ERR_INVALID_STATE);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_CLICK, 3, 0) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_BUTTON_HELD, 1, 0) == LH_ERR_INVALID_STATE);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_BUTTON_HELD, 3, 0) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_BUTTON_HELD, 1, 2) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_reset_input(engine) == LH_OK);

    CHECK(lh_ipc_start(engine, NULL, &ipc_port) == LH_OK);
    CHECK(ipc_port > 0u);
    CHECK(lh_ipc_stop(engine) == LH_OK);

    CHECK(lh_engine_destroy(engine) == LH_OK);

    puts("c_abi_smoke_test: ok");
    return 0;
}
