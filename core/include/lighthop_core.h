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

typedef struct lh_engine_config {
    uint32_t struct_size;
    uint32_t abi_version;
} lh_engine_config_t;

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

/** Destroys an engine returned by lh_engine_create. NULL returns LH_ERR_INVALID_ARG. */
lh_error_t lh_engine_destroy(lh_engine_t* engine);

#ifdef __cplusplus
}
#endif

#endif
