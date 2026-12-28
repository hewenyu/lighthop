#ifndef LIGHTHOP_CORE_H
#define LIGHTHOP_CORE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LH_ABI_VERSION 1u

typedef struct lh_engine lh_engine_t;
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

#define LH_ROLE_CONTROLLER 1u
#define LH_ROLE_HOST 2u

#define LH_PROFILE_OFFICE 1u
#define LH_PROFILE_GAMING 2u

typedef struct lh_engine_config {
    uint32_t struct_size;
    uint32_t abi_version;
    /** Optional UTF-8 state directory; read only when struct_size covers this field.
     *  Append new fields only at the end to preserve ABI compatibility. */
    const char* state_dir_utf8;
} lh_engine_config_t;

/** Returns the C ABI version implemented by the loaded core (LH_ABI_VERSION). */
uint32_t lh_abi_version(void);

/** Returns the static core version string. */
const char* lh_core_version(void);

/**
 * Creates an engine. Both pointers must be non-null, `config->struct_size` must be
 * at least 8 (trailing fields are read only when covered by `struct_size`), and
 * `config->abi_version` must equal LH_ABI_VERSION. On failure `*out_engine` is NULL.
 */
lh_error_t lh_engine_create(const lh_engine_config_t* config, lh_engine_t** out_engine);

/**
 * Destroys an engine returned by lh_engine_create after stopping IPC and draining active
 * callbacks. NULL returns LH_ERR_INVALID_ARG. Calling from any callback thread belonging
 * to this engine returns LH_ERR_WOULD_DEADLOCK.
 */
lh_error_t lh_engine_destroy(lh_engine_t* engine);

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

/** Requests an immediate keyframe (PLI) on the active controller session. */
lh_error_t lh_engine_request_keyframe(lh_engine_t* engine);

/** Absolute and tap coordinates range from 0 to 65535. Relative and scroll
 * use signed deltas. Button actions use x = 1 (left), 2 (right), 4 (middle), y = 0.
 * BUTTON_HELD confirms a continuing single-button drag without pressing the button again. */
lh_error_t lh_engine_send_pointer(lh_engine_t* engine, uint32_t action, int32_t x, int32_t y);
lh_error_t lh_engine_reset_input(lh_engine_t* engine);

#ifdef __cplusplus
}
#endif

#endif
