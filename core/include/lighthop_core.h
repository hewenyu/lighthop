#ifndef LIGHTHOP_CORE_H
#define LIGHTHOP_CORE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LH_ABI_VERSION 1u
#define LH_INVALID_HANDLE ((lh_handle_t)0)

typedef struct lh_engine lh_engine_t;
typedef uint64_t lh_handle_t;
typedef int32_t lh_error_t;

#define LH_OK ((lh_error_t)0)
#define LH_ERR_INVALID_ARG ((lh_error_t)-1)
#define LH_ERR_ABI_MISMATCH ((lh_error_t)-2)
#define LH_ERR_OUT_OF_MEMORY ((lh_error_t)-3)
#define LH_ERR_INTERNAL ((lh_error_t)-4)
#define LH_ERR_INVALID_HANDLE ((lh_error_t)-5)
#define LH_ERR_WOULD_DEADLOCK ((lh_error_t)-6)
#define LH_ERR_INVALID_STATE ((lh_error_t)-7)
#define LH_ERR_AUTH_FAILED ((lh_error_t)-8)
#define LH_ERR_IO ((lh_error_t)-9)
#define LH_ERR_CRYPTO ((lh_error_t)-10)
#define LH_ERR_CODEC ((lh_error_t)-11)
#define LH_ERR_PEER_KEY_MISMATCH ((lh_error_t)-12)
#define LH_ERR_REPLAY_DETECTED ((lh_error_t)-13)
#define LH_ERR_HANDSHAKE_FAILED ((lh_error_t)-14)
#define LH_ERR_HOST_BUSY ((lh_error_t)-15)
#define LH_ERR_PERMISSION_DENIED ((lh_error_t)-16)
#define LH_ERR_UNSUPPORTED_ROLE ((lh_error_t)-17)
#define LH_ERR_TIMEOUT ((lh_error_t)-18)
#define LH_ERR_CLIPBOARD_REJECTED ((lh_error_t)-19)

#define LH_SESSION_STOPPED 0u
#define LH_SESSION_STARTING 1u
#define LH_SESSION_RUNNING 2u
#define LH_SESSION_STOPPING 3u

#define LH_ROLE_CONTROLLER 1u
#define LH_ROLE_HOST 2u

#define LH_PROFILE_OFFICE 1u
#define LH_PROFILE_GAMING 2u

#define LH_EVENT_SESSION_STATE 1u
#define LH_EVENT_AUTH_REVOKED 2u
#define LH_EVENT_TOFU_MISMATCH 3u
#define LH_EVENT_PATH_CHANGED 4u
#define LH_EVENT_CLIPBOARD_REJECTED 5u
#define LH_EVENT_INPUT_RESET 6u

typedef struct lh_engine_config {
    uint32_t struct_size;
    uint32_t abi_version;
} lh_engine_config_t;

typedef void (*lh_session_event_fn)(
    void* user_data,
    lh_handle_t session,
    uint32_t event_type,
    uint64_t event_value
);

typedef lh_error_t (*lh_window_open_fn)(void* user_data, lh_handle_t session);
typedef void (*lh_window_close_fn)(void* user_data, lh_handle_t session);

typedef struct lh_window_callbacks {
    uint32_t struct_size;
    uint32_t abi_version;
    void* user_data;
    lh_window_open_fn on_open;
    lh_window_close_fn on_close;
} lh_window_callbacks_t;

/** Returns the C ABI version implemented by the loaded core (LH_ABI_VERSION). */
uint32_t lh_abi_version(void);

/** Returns the static core version string. */
const char* lh_core_version(void);

/**
 * Creates an engine. Both pointers must be non-null, `config->struct_size` must be
 * at least 8 (trailing fields are reserved for compatible extension), and
 * `config->abi_version` must equal LH_ABI_VERSION. On failure `*out_engine` is NULL.
 */
lh_error_t lh_engine_create(const lh_engine_config_t* config, lh_engine_t** out_engine);

/**
 * Destroys an engine returned by lh_engine_create after stopping IPC and draining all
 * remaining sessions. NULL returns LH_ERR_INVALID_ARG. Calling from any callback thread
 * belonging to this engine returns LH_ERR_WOULD_DEADLOCK.
 */
lh_error_t lh_engine_destroy(lh_engine_t* engine);

/** Creates a stopped session owned by `engine`. On failure `*out_session` is LH_INVALID_HANDLE. */
lh_error_t lh_session_create(lh_engine_t* engine, lh_handle_t* out_session);

/**
 * Replaces or clears the session event callback. Blocks until all in-flight invocations of
 * the previous callback return so the caller can safely free the previous `user_data`.
 * Passing NULL detaches the callback. Calling from any callback thread of `engine` returns
 * LH_ERR_WOULD_DEADLOCK.
 */
lh_error_t lh_session_set_event_callback(
    lh_engine_t* engine,
    lh_handle_t session,
    lh_session_event_fn callback,
    void* user_data
);

/**
 * Sets or clears native session window lifecycle hooks. Only allowed while the session is in
 * LH_SESSION_STOPPED. Passing NULL detaches hooks.
 */
lh_error_t lh_session_set_window_callbacks(
    lh_engine_t* engine,
    lh_handle_t session,
    const lh_window_callbacks_t* callbacks
);

/**
 * Starts a stopped session and invokes `on_open` if configured. If `on_open` returns an error,
 * state rolls back to LH_SESSION_STOPPED and that error is returned.
 */
lh_error_t lh_session_start(lh_engine_t* engine, lh_handle_t session);

/** Stops a running session and invokes the paired `on_close` hook if configured. */
lh_error_t lh_session_stop(lh_engine_t* engine, lh_handle_t session);

/** Writes the current LH_SESSION_* state of `session` into `*out_state`. */
lh_error_t lh_session_get_state(lh_engine_t* engine, lh_handle_t session, uint32_t* out_state);

/**
 * Emits an event for `session` to its event callback (if bound) and connected IPC clients.
 * Unknown, stale-generation, or closing handles return LH_ERR_INVALID_HANDLE.
 */
lh_error_t lh_session_emit_event(
    lh_engine_t* engine,
    lh_handle_t session,
    uint32_t event_type,
    uint64_t event_value
);

/**
 * Destroys `session`. Closes the window hook if running, drains all in-flight callbacks, and
 * advances the handle generation only after draining completes. Calling from any callback
 * thread of `engine` returns LH_ERR_WOULD_DEADLOCK.
 */
lh_error_t lh_session_destroy(lh_engine_t* engine, lh_handle_t session);

/**
 * Starts the authenticated loopback 127.0.0.1 WebSocket IPC server on an ephemeral port.
 * When `endpoint_file_utf8` is non-null, writes endpoint metadata atomically with owner-only
 * permissions. Writes the bound port into `*out_port` when non-null.
 */
lh_error_t lh_ipc_start(lh_engine_t* engine, const char* endpoint_file_utf8, uint16_t* out_port);

/**
 * Stops the loopback IPC server, zeroes its bearer token in memory, and removes any endpoint
 * file written by lh_ipc_start. Calling from any callback thread of `engine` returns
 * LH_ERR_WOULD_DEADLOCK.
 */
lh_error_t lh_ipc_stop(lh_engine_t* engine);

#define LH_POINTER_ABSOLUTE 1u
#define LH_POINTER_RELATIVE 2u
#define LH_POINTER_SCROLL 3u
#define LH_POINTER_BUTTON_DOWN 4u
#define LH_POINTER_BUTTON_UP 5u
#define LH_POINTER_CLICK 6u
#define LH_POINTER_TAP 7u
#define LH_POINTER_BUTTON_HELD 8u

/** A complete H.264 Annex B access unit. Data is valid only during this call.
 * Copy it before returning. Do not re-enter the engine from the callback. */
typedef void (*lh_video_sink_fn)(
    void* user_data, const uint8_t* data, uint32_t size, uint32_t width, uint32_t height,
    uint64_t pts_us, uint32_t keyframe
);

/** Setting a null sink stops delivery and waits for any current callback. */
lh_error_t lh_engine_set_video_sink(lh_engine_t* engine, lh_video_sink_fn sink, void* user_data);

/** Absolute and tap coordinates range from 0 to 65535. Relative and scroll
 * use signed deltas. Button actions use x = 1 (left), 2 (right), 4 (middle), y = 0.
 * BUTTON_HELD confirms a continuing single-button drag without pressing the button again. */
lh_error_t lh_engine_send_pointer(lh_engine_t* engine, uint32_t action, int32_t x, int32_t y);
lh_error_t lh_engine_reset_input(lh_engine_t* engine);

#ifdef __cplusplus
}
#endif

#endif
