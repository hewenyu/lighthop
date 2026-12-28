#include "control_runtime.hpp"
#include "engine_internal.hpp"
#include "ipc_server.hpp"
#include "lighthop/crypto.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <string>
#include <utility>

namespace lighthop {

namespace {

#ifndef LIGHTHOP_CORE_VERSION
#define LIGHTHOP_CORE_VERSION "0.1.0"
#endif

constexpr char kCoreVersion[] = LIGHTHOP_CORE_VERSION;

class EngineCallGuard {
public:
    explicit EngineCallGuard(lh_engine_t* engine) noexcept : engine_(engine) {
        std::lock_guard<std::mutex> lock(engine_->lifecycle_mu);
        if (!engine_->shutting_down.load(std::memory_order_acquire)) {
            ++engine_->active_api_calls;
            acquired_ = true;
        }
    }

    ~EngineCallGuard() noexcept {
        if (!acquired_) return;
        std::lock_guard<std::mutex> lock(engine_->lifecycle_mu);
        --engine_->active_api_calls;
        if (engine_->active_api_calls == 0u) {
            engine_->lifecycle_cv.notify_all();
        }
    }

    EngineCallGuard(const EngineCallGuard&) = delete;
    EngineCallGuard& operator=(const EngineCallGuard&) = delete;

    bool acquired() const noexcept { return acquired_; }

private:
    lh_engine_t* engine_;
    bool acquired_ = false;
};

template<class Operation>
lh_error_t use_control_runtime(lh_engine_t* engine, Operation operation) {
    if (!engine) return LH_ERR_INVALID_ARG;
    if (is_in_engine_callback(engine)) return LH_ERR_WOULD_DEADLOCK;
    try {
        EngineCallGuard guard(engine);
        if (!guard.acquired()) return LH_ERR_INVALID_STATE;
        return operation(engine->ensure_control_runtime());
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t stop_ipc_serialized(lh_engine_t* engine) {
    std::lock_guard<std::mutex> lifecycle_lock(engine->ipc_lifecycle_mu);
    std::shared_ptr<IpcServer> server;
    {
        std::lock_guard<std::mutex> ptr_lock(engine->ipc_mu);
        server = engine->ipc_server;
    }
    if (!server) return LH_OK;
    const lh_error_t rc = server->stop();
    if (rc == LH_OK) {
        std::lock_guard<std::mutex> ptr_lock(engine->ipc_mu);
        if (engine->ipc_server == server) {
            engine->ipc_server.reset();
        }
    }
    return rc;
}

}

}

lighthop::ControlRuntime& lh_engine::ensure_control_runtime() {
    std::lock_guard<std::mutex> lock(control_mu);
    if (!control_runtime) {
        control_runtime = std::make_unique<lighthop::ControlRuntime>([this](std::string payload) {
            std::shared_ptr<lighthop::IpcServer> server;
            {
                std::lock_guard<std::mutex> ipc_lock(ipc_mu);
                server = ipc_server;
            }
            if (server) server->broadcast_json(std::move(payload));
        }, initial_state_dir);
    }
    return *control_runtime;
}

std::size_t lh_engine::active_session_count() const {
    std::lock_guard<std::mutex> lock(control_mu);
    if (!control_runtime) return 0u;
    return control_runtime->current_metrics().active ? 1u : 0u;
}

extern "C" {

uint32_t lh_abi_version(void) {
    return LH_ABI_VERSION;
}

const char* lh_core_version(void) {
    return lighthop::kCoreVersion;
}

lh_error_t lh_engine_create(const lh_engine_config_t* config, lh_engine_t** out_engine) {
    if (out_engine != nullptr) *out_engine = nullptr;
    try {
        if (out_engine == nullptr || config == nullptr) return LH_ERR_INVALID_ARG;
        constexpr std::size_t kMinConfigSize =
            offsetof(lh_engine_config_t, abi_version) + sizeof(config->abi_version);
        constexpr std::size_t kStateDirEnd =
            offsetof(lh_engine_config_t, state_dir_utf8) + sizeof(config->state_dir_utf8);
        if (config->struct_size < kMinConfigSize) return LH_ERR_INVALID_ARG;
        if (config->abi_version != LH_ABI_VERSION) return LH_ERR_ABI_MISMATCH;
        if (!lighthop::crypto::ensure_initialized()) return LH_ERR_CRYPTO;

        auto* engine = new (std::nothrow) lh_engine();
        if (engine == nullptr) return LH_ERR_OUT_OF_MEMORY;
        engine->abi_version = config->abi_version;
        if (config->struct_size >= kStateDirEnd && config->state_dir_utf8 != nullptr
            && config->state_dir_utf8[0] != '\0') {
            engine->initial_state_dir = config->state_dir_utf8;
        }
        *out_engine = engine;
        return LH_OK;
    } catch (...) {
        if (out_engine != nullptr) *out_engine = nullptr;
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_engine_destroy(lh_engine_t* engine) {
    if (engine == nullptr) return LH_ERR_INVALID_ARG;
    if (lighthop::is_in_engine_callback(engine)) return LH_ERR_WOULD_DEADLOCK;

    try {
        bool already_shutting_down = false;
        {
            std::lock_guard<std::mutex> lock(engine->lifecycle_mu);
            already_shutting_down = engine->shutting_down.exchange(true, std::memory_order_acq_rel);
        }
        if (already_shutting_down) {
            return LH_ERR_INVALID_STATE;
        }

        const lh_error_t ipc_rc = lighthop::stop_ipc_serialized(engine);
        if (ipc_rc == LH_ERR_WOULD_DEADLOCK) {
            std::lock_guard<std::mutex> lock(engine->lifecycle_mu);
            engine->shutting_down.store(false, std::memory_order_release);
            return LH_ERR_WOULD_DEADLOCK;
        }

        {
            std::unique_lock<std::mutex> lock(engine->lifecycle_mu);
            engine->lifecycle_cv.wait(lock, [engine]() {
                return engine->active_api_calls == 0u;
            });
        }

        engine->control_runtime.reset();
        delete engine;
        return LH_OK;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_engine_set_video_sink(lh_engine_t* engine, lh_video_sink_fn sink, void* user_data) {
    return lighthop::use_control_runtime(engine, [=](lighthop::ControlRuntime& runtime) {
        if (!sink) {
            runtime.set_video_sink({});
        } else {
            runtime.set_video_sink([=](const lighthop::av::VideoFrame& frame, uint32_t width, uint32_t height) {
                lighthop::ScopedCallbackFrame guard(engine);
                sink(user_data, frame.bitstream.data(), static_cast<uint32_t>(frame.bitstream.size()),
                     width, height, frame.pts_us, frame.keyframe ? 1u : 0u);
            });
        }
        return LH_OK;
    });
}

lh_error_t lh_engine_request_keyframe(lh_engine_t* engine) {
    return lighthop::use_control_runtime(engine, [](lighthop::ControlRuntime& runtime) {
        return runtime.request_keyframe();
    });
}

lh_error_t lh_engine_send_pointer(lh_engine_t* engine, uint32_t action, int32_t x, int32_t y) {
    return lighthop::use_control_runtime(engine, [=](lighthop::ControlRuntime& runtime) {
        return runtime.send_pointer(action, x, y);
    });
}

lh_error_t lh_engine_reset_input(lh_engine_t* engine) {
    return lighthop::use_control_runtime(engine, [](lighthop::ControlRuntime& runtime) {
        return runtime.reset_input_state();
    });
}

lh_error_t lh_ipc_start(lh_engine_t* engine, const char* endpoint_file_utf8, uint16_t* out_port) {
    if (out_port != nullptr) *out_port = 0;
    if (engine == nullptr) return LH_ERR_INVALID_ARG;
    if (lighthop::is_in_engine_callback(engine)) return LH_ERR_WOULD_DEADLOCK;

    try {
        lighthop::EngineCallGuard call_guard(engine);
        if (!call_guard.acquired()) return LH_ERR_INVALID_STATE;

        std::lock_guard<std::mutex> lifecycle_lock(engine->ipc_lifecycle_mu);
        if (engine->is_shutting_down()) return LH_ERR_INVALID_STATE;

        {
            std::lock_guard<std::mutex> ptr_lock(engine->ipc_mu);
            if (engine->ipc_server != nullptr) return LH_ERR_INVALID_STATE;
        }

        auto server = std::make_shared<lighthop::IpcServer>(engine);
        std::uint16_t bound_port = 0;
        const lh_error_t rc = server->start(endpoint_file_utf8, &bound_port);
        if (rc != LH_OK) return rc;

        bool publish_aborted = false;
        {
            std::lock_guard<std::mutex> ptr_lock(engine->ipc_mu);
            if (engine->is_shutting_down()) {
                publish_aborted = true;
            } else {
                engine->ipc_server = std::move(server);
            }
        }
        if (publish_aborted) {
            (void)server->stop();
            return LH_ERR_INVALID_STATE;
        }

        if (out_port != nullptr) *out_port = bound_port;
        return LH_OK;
    } catch (const std::bad_alloc&) {
        return LH_ERR_OUT_OF_MEMORY;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_ipc_stop(lh_engine_t* engine) {
    if (engine == nullptr) return LH_ERR_INVALID_ARG;
    if (lighthop::is_in_engine_callback(engine)) return LH_ERR_WOULD_DEADLOCK;

    try {
        lighthop::EngineCallGuard call_guard(engine);
        if (!call_guard.acquired()) return LH_ERR_INVALID_STATE;
        return lighthop::stop_ipc_serialized(engine);
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

}
