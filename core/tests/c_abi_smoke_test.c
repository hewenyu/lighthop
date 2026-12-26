#include "lighthop_core.h"

#include <stdio.h>

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
            return 1;                                                         \
        }                                                                     \
    } while (0)

typedef struct smoke_ctx {
    int opens;
    int closes;
    int events;
} smoke_ctx_t;

static lh_error_t on_win_open(void* user_data, lh_handle_t session) {
    smoke_ctx_t* ctx = (smoke_ctx_t*)user_data;
    if (session == LH_INVALID_HANDLE) return LH_ERR_INVALID_HANDLE;
    ctx->opens += 1;
    return LH_OK;
}

static void on_win_close(void* user_data, lh_handle_t session) {
    smoke_ctx_t* ctx = (smoke_ctx_t*)user_data;
    if (session != LH_INVALID_HANDLE) {
        ctx->closes += 1;
    }
}

static void on_session_event(void* user_data, lh_handle_t session, uint32_t event_type, uint64_t event_value) {
    smoke_ctx_t* ctx = (smoke_ctx_t*)user_data;
    (void)event_type;
    (void)event_value;
    if (session != LH_INVALID_HANDLE) {
        ctx->events += 1;
    }
}

int main(void) {
    lh_engine_config_t config;
    lh_engine_t* engine = NULL;
    lh_handle_t session = LH_INVALID_HANDLE;
    lh_window_callbacks_t win_cbs;
    smoke_ctx_t ctx = {0, 0, 0};
    uint32_t state = 99u;
    uint16_t ipc_port = 0u;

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

    CHECK(lh_engine_set_video_sink(NULL, NULL, NULL) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_set_video_sink(engine, NULL, NULL) == LH_OK);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_TAP, -1, 65535) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_RELATIVE, 1, 2) == LH_ERR_INVALID_STATE);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_CLICK, 3, 0) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_BUTTON_HELD, 1, 0) == LH_ERR_INVALID_STATE);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_BUTTON_HELD, 3, 0) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_send_pointer(engine, LH_POINTER_BUTTON_HELD, 1, 2) == LH_ERR_INVALID_ARG);
    CHECK(lh_engine_reset_input(engine) == LH_OK);

    CHECK(lh_session_create(engine, &session) == LH_OK);
    CHECK(session != LH_INVALID_HANDLE);
    CHECK(lh_session_get_state(engine, session, &state) == LH_OK);
    CHECK(state == LH_SESSION_STOPPED);

    CHECK(lh_session_set_event_callback(engine, session, on_session_event, &ctx) == LH_OK);

    win_cbs.struct_size = (uint32_t)sizeof(win_cbs);
    win_cbs.abi_version = LH_ABI_VERSION;
    win_cbs.user_data = &ctx;
    win_cbs.on_open = on_win_open;
    win_cbs.on_close = on_win_close;
    CHECK(lh_session_set_window_callbacks(engine, session, &win_cbs) == LH_OK);

    CHECK(lh_session_start(engine, session) == LH_OK);
    CHECK(lh_session_get_state(engine, session, &state) == LH_OK);
    CHECK(state == LH_SESSION_RUNNING);
    CHECK(ctx.opens == 1);

    CHECK(lh_session_emit_event(engine, session, 1001u, 42u) == LH_OK);
    CHECK(lh_session_stop(engine, session) == LH_OK);
    CHECK(ctx.closes == 1);
    CHECK(ctx.events >= 3);

    CHECK(lh_session_set_event_callback(engine, session, NULL, NULL) == LH_OK);
    CHECK(lh_session_destroy(engine, session) == LH_OK);
    CHECK(lh_session_destroy(engine, session) == LH_ERR_INVALID_HANDLE);

    CHECK(lh_ipc_start(engine, NULL, &ipc_port) == LH_OK);
    CHECK(ipc_port > 0u);
    CHECK(lh_ipc_stop(engine) == LH_OK);

    CHECK(lh_engine_destroy(engine) == LH_OK);

    puts("c_abi_smoke_test: ok");
    return 0;
}
