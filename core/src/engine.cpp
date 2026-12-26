#include "control_runtime.hpp"
#include "engine_internal.hpp"
#include "ipc_server.hpp"
#include "lighthop/crypto.hpp"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <new>
#include <string>
#include <utility>

namespace lighthop {

const char* session_state_name(std::uint32_t state) noexcept {
    switch (state) {
        case LH_SESSION_STOPPED: return "stopped";
        case LH_SESSION_STARTING: return "starting";
        case LH_SESSION_RUNNING: return "running";
        case LH_SESSION_STOPPING: return "stopping";
        default: return "unknown";
    }
}

namespace {

constexpr char kCoreVersion[] = "0.1.0";

class EngineCallGuard {
public:
    explicit EngineCallGuard(lh_engine_t* engine) noexcept : engine_(engine) {
        std::lock_guard<std::mutex> lock(engine_->lifecycle_mu);
        if (!engine_->shutting_down) {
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

struct ScopedEventEpochGuard {
    const std::shared_ptr<SessionControl>& ctrl;
    std::uint64_t epoch;

    ScopedEventEpochGuard(const std::shared_ptr<SessionControl>& control, std::uint64_t active_epoch) noexcept
        : ctrl(control), epoch(active_epoch) {}

    ~ScopedEventEpochGuard() noexcept {
        std::lock_guard<std::mutex> lock(ctrl->mu);
        for (auto it = ctrl->active_event_epochs.begin(); it != ctrl->active_event_epochs.end(); ++it) {
            if (*it == epoch) {
                ctrl->active_event_epochs.erase(it);
                break;
            }
        }
        ctrl->cv.notify_all();
    }

    ScopedEventEpochGuard(const ScopedEventEpochGuard&) = delete;
    ScopedEventEpochGuard& operator=(const ScopedEventEpochGuard&) = delete;
};

struct ScopedWindowOpenGuard {
    const std::shared_ptr<SessionControl>& ctrl;
    bool completed = false;

    explicit ScopedWindowOpenGuard(const std::shared_ptr<SessionControl>& control) noexcept
        : ctrl(control) {}

    ~ScopedWindowOpenGuard() noexcept {
        if (completed) return;
        std::lock_guard<std::mutex> lock(ctrl->mu);
        --ctrl->window_in_flight;
        if (ctrl->state == LH_SESSION_STARTING) {
            ctrl->state = LH_SESSION_STOPPED;
        }
        ctrl->window_open = false;
        ctrl->cv.notify_all();
    }

    ScopedWindowOpenGuard(const ScopedWindowOpenGuard&) = delete;
    ScopedWindowOpenGuard& operator=(const ScopedWindowOpenGuard&) = delete;
};

struct ScopedWindowCloseGuard {
    const std::shared_ptr<SessionControl>& ctrl;
    bool has_in_flight = false;
    bool completed = false;

    ScopedWindowCloseGuard(const std::shared_ptr<SessionControl>& control, bool in_flight) noexcept
        : ctrl(control), has_in_flight(in_flight) {}

    ~ScopedWindowCloseGuard() noexcept {
        if (completed) return;
        std::lock_guard<std::mutex> lock(ctrl->mu);
        if (has_in_flight) --ctrl->window_in_flight;
        ctrl->state = LH_SESSION_STOPPED;
        ctrl->cv.notify_all();
    }

    ScopedWindowCloseGuard(const ScopedWindowCloseGuard&) = delete;
    ScopedWindowCloseGuard& operator=(const ScopedWindowCloseGuard&) = delete;
};

bool has_active_epoch_up_to(const std::vector<std::uint64_t>& epochs, std::uint64_t limit) noexcept {
    for (std::uint64_t epoch : epochs) {
        if (epoch <= limit) return true;
    }
    return false;
}

void invoke_session_event_callback(
    lh_engine_t* engine,
    const std::shared_ptr<SessionControl>& ctrl,
    lh_handle_t session,
    std::uint32_t event_type,
    std::uint64_t event_value
) {
    lh_session_event_fn cb = nullptr;
    void* ud = nullptr;
    std::uint64_t epoch = 0;

    {
        std::lock_guard<std::mutex> lock(ctrl->mu);
        if (ctrl->closing || ctrl->event_cb == nullptr) return;
        cb = ctrl->event_cb;
        ud = ctrl->event_user_data;
        epoch = ctrl->callback_epoch;
        ctrl->active_event_epochs.push_back(epoch);
    }

    ScopedEventEpochGuard epoch_guard{ctrl, epoch};
    ScopedCallbackFrame frame(engine);
    cb(ud, session, event_type, event_value);
}

lh_error_t destroy_session_control(
    lh_engine_t* engine,
    lh_handle_t session,
    const std::shared_ptr<SessionControl>& ctrl,
    bool wait_if_already_closing
) {
    bool was_window_open = false;
    lh_window_close_fn on_close = nullptr;
    void* win_ud = nullptr;

    {
        std::unique_lock<std::mutex> lock(ctrl->mu);
        if (ctrl->closing) {
            if (wait_if_already_closing) {
                ctrl->cv.wait(lock, [&ctrl]() { return ctrl->destroyed; });
                return LH_OK;
            }
            return LH_ERR_INVALID_HANDLE;
        }
        ctrl->closing = true;
        ctrl->event_cb = nullptr;
        ctrl->event_user_data = nullptr;

        ctrl->cv.wait(lock, [&ctrl]() { return ctrl->window_in_flight == 0u; });

        if (ctrl->window_open) {
            was_window_open = true;
            ctrl->window_open = false;
            ctrl->state = LH_SESSION_STOPPING;
            if (ctrl->window_on_close != nullptr) {
                on_close = ctrl->window_on_close;
                win_ud = ctrl->window_user_data;
                ++ctrl->window_in_flight;
            }
        }
    }

    bool on_close_threw = false;
    if (on_close != nullptr) {
        struct ScopedDestroyCloseGuard {
            const std::shared_ptr<SessionControl>& ctrl;
            ~ScopedDestroyCloseGuard() noexcept {
                std::lock_guard<std::mutex> lock(ctrl->mu);
                --ctrl->window_in_flight;
                ctrl->state = LH_SESSION_STOPPED;
                ctrl->cv.notify_all();
            }
        } close_guard{ctrl};
        try {
            ScopedCallbackFrame frame(engine);
            on_close(win_ud, session);
        } catch (...) {
            on_close_threw = true;
        }
    }

    {
        std::unique_lock<std::mutex> lock(ctrl->mu);
        ctrl->state = LH_SESSION_STOPPED;
        ctrl->cv.wait(lock, [&ctrl]() {
            return ctrl->active_event_epochs.empty() && ctrl->window_in_flight == 0u;
        });
        ctrl->window_on_open = nullptr;
        ctrl->window_on_close = nullptr;
        ctrl->window_user_data = nullptr;
    }

    engine->sessions.erase(session);

    {
        std::lock_guard<std::mutex> lock(ctrl->mu);
        ctrl->destroyed = true;
        ctrl->cv.notify_all();
    }

    if (was_window_open) {
        engine->broadcast_ipc_state(session, LH_SESSION_STOPPED, false);
    }
    return on_close_threw ? LH_ERR_INTERNAL : LH_OK;
}

lh_error_t stop_ipc_serialized(lh_engine_t* engine) {
    std::lock_guard<std::mutex> lifecycle_lock(engine->ipc_lifecycle_mu);
    std::shared_ptr<IpcServer> server;
    {
        std::lock_guard<std::mutex> ptr_lock(engine->ipc_mu);
        server = std::move(engine->ipc_server);
    }
    if (!server) return LH_OK;
    return server->stop();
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
        });
    }
    return *control_runtime;
}

std::size_t lh_engine::active_session_count() const {
    return sessions.size();
}

bool lh_engine::query_session_info(lh_handle_t session, std::uint32_t& out_state, bool& out_window_open) const {
    auto found = sessions.get(session);
    if (!found.has_value()) return false;
    const auto& ctrl = *found;
    std::lock_guard<std::mutex> lock(ctrl->mu);
    if (ctrl->closing) return false;
    out_state = ctrl->state;
    out_window_open = ctrl->window_open;
    return true;
}

void lh_engine::broadcast_ipc_state(lh_handle_t session, std::uint32_t state, bool window_open) {
    std::shared_ptr<lighthop::IpcServer> server;
    {
        std::lock_guard<std::mutex> lock(ipc_mu);
        server = ipc_server;
    }
    if (!server) return;
    const std::uint64_t seq = event_seq.fetch_add(1u, std::memory_order_relaxed) + 1u;
    std::string payload = "{\"v\":1,\"event\":\"session.state\",\"seq\":\""
        + std::to_string(seq)
        + "\",\"handle\":\""
        + std::to_string(session)
        + "\",\"state\":\""
        + lighthop::session_state_name(state)
        + "\",\"windowOpen\":"
        + (window_open ? "true" : "false")
        + "}";
    server->broadcast_json(std::move(payload));
}

void lh_engine::broadcast_ipc_custom(lh_handle_t session, std::uint32_t event_type, std::uint64_t event_value) {
    std::shared_ptr<lighthop::IpcServer> server;
    {
        std::lock_guard<std::mutex> lock(ipc_mu);
        server = ipc_server;
    }
    if (!server) return;
    const std::uint64_t seq = event_seq.fetch_add(1u, std::memory_order_relaxed) + 1u;
    std::string payload = "{\"v\":1,\"event\":\"session.custom\",\"seq\":\""
        + std::to_string(seq)
        + "\",\"handle\":\""
        + std::to_string(session)
        + "\",\"eventType\":"
        + std::to_string(event_type)
        + ",\"eventValue\":\""
        + std::to_string(event_value)
        + "\"}";
    server->broadcast_json(std::move(payload));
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
        if (config->struct_size < sizeof(lh_engine_config_t)) return LH_ERR_INVALID_ARG;
        if (config->abi_version != LH_ABI_VERSION) return LH_ERR_ABI_MISMATCH;
        if (!lighthop::crypto::ensure_initialized()) return LH_ERR_CRYPTO;

        auto* engine = new (std::nothrow) lh_engine();
        if (engine == nullptr) return LH_ERR_OUT_OF_MEMORY;
        engine->abi_version = config->abi_version;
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
        {
            std::lock_guard<std::mutex> lock(engine->lifecycle_mu);
            engine->shutting_down = true;
        }

        const lh_error_t ipc_rc = lighthop::stop_ipc_serialized(engine);
        if (ipc_rc == LH_ERR_WOULD_DEADLOCK) {
            return LH_ERR_WOULD_DEADLOCK;
        }

        const auto active_sessions = engine->sessions.snapshot();
        for (const auto& [handle, ctrl] : active_sessions) {
            (void)lighthop::destroy_session_control(engine, handle, ctrl, true);
        }

        {
            std::unique_lock<std::mutex> lock(engine->lifecycle_mu);
            engine->lifecycle_cv.wait(lock, [engine]() {
                return engine->active_api_calls == 0u;
            });
        }

        engine->control_runtime.reset();
        const auto stragglers = engine->sessions.snapshot();
        for (const auto& [handle, ctrl] : stragglers) {
            (void)lighthop::destroy_session_control(engine, handle, ctrl, true);
        }

        delete engine;
        return LH_OK;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_session_create(lh_engine_t* engine, lh_handle_t* out_session) {
    if (out_session != nullptr) *out_session = LH_INVALID_HANDLE;
    if (engine == nullptr || out_session == nullptr) return LH_ERR_INVALID_ARG;

    try {
        lighthop::EngineCallGuard call_guard(engine);
        if (!call_guard.acquired()) return LH_ERR_INVALID_STATE;
        auto ctrl = std::make_shared<lighthop::SessionControl>();
        const lh_handle_t handle = engine->sessions.insert(std::move(ctrl));
        *out_session = handle;
        return LH_OK;
    } catch (const std::bad_alloc&) {
        if (out_session != nullptr) *out_session = LH_INVALID_HANDLE;
        return LH_ERR_OUT_OF_MEMORY;
    } catch (...) {
        if (out_session != nullptr) *out_session = LH_INVALID_HANDLE;
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_session_set_event_callback(
    lh_engine_t* engine,
    lh_handle_t session,
    lh_session_event_fn callback,
    void* user_data
) {
    if (engine == nullptr) return LH_ERR_INVALID_ARG;
    if (lighthop::is_in_engine_callback(engine)) return LH_ERR_WOULD_DEADLOCK;

    try {
        lighthop::EngineCallGuard call_guard(engine);
        if (!call_guard.acquired()) return LH_ERR_INVALID_STATE;

        auto found = engine->sessions.get(session);
        if (!found.has_value()) return LH_ERR_INVALID_HANDLE;
        const auto& ctrl = *found;

        std::unique_lock<std::mutex> lock(ctrl->mu);
        if (ctrl->closing) return LH_ERR_INVALID_HANDLE;

        const std::uint64_t drain_up_to = ctrl->callback_epoch;
        ++ctrl->callback_epoch;
        ctrl->event_cb = callback;
        ctrl->event_user_data = (callback != nullptr) ? user_data : nullptr;

        ctrl->cv.wait(lock, [&ctrl, drain_up_to]() {
            return !lighthop::has_active_epoch_up_to(ctrl->active_event_epochs, drain_up_to);
        });
        return LH_OK;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_session_set_window_callbacks(
    lh_engine_t* engine,
    lh_handle_t session,
    const lh_window_callbacks_t* callbacks
) {
    if (engine == nullptr) return LH_ERR_INVALID_ARG;
    if (lighthop::is_in_engine_callback(engine)) return LH_ERR_WOULD_DEADLOCK;

    if (callbacks != nullptr) {
        if (callbacks->struct_size < sizeof(lh_window_callbacks_t)) return LH_ERR_INVALID_ARG;
        if (callbacks->abi_version != LH_ABI_VERSION) return LH_ERR_ABI_MISMATCH;
    }

    try {
        lighthop::EngineCallGuard call_guard(engine);
        if (!call_guard.acquired()) return LH_ERR_INVALID_STATE;

        auto found = engine->sessions.get(session);
        if (!found.has_value()) return LH_ERR_INVALID_HANDLE;
        const auto& ctrl = *found;

        std::lock_guard<std::mutex> lock(ctrl->mu);
        if (ctrl->closing) return LH_ERR_INVALID_HANDLE;
        if (ctrl->state != LH_SESSION_STOPPED || ctrl->window_in_flight != 0u) {
            return LH_ERR_INVALID_STATE;
        }

        if (callbacks == nullptr) {
            ctrl->window_user_data = nullptr;
            ctrl->window_on_open = nullptr;
            ctrl->window_on_close = nullptr;
        } else {
            ctrl->window_user_data = callbacks->user_data;
            ctrl->window_on_open = callbacks->on_open;
            ctrl->window_on_close = callbacks->on_close;
        }
        return LH_OK;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_session_start(lh_engine_t* engine, lh_handle_t session) {
    if (engine == nullptr) return LH_ERR_INVALID_ARG;
    if (lighthop::is_in_engine_callback(engine)) return LH_ERR_WOULD_DEADLOCK;

    try {
        lighthop::EngineCallGuard call_guard(engine);
        if (!call_guard.acquired()) return LH_ERR_INVALID_STATE;

        auto found = engine->sessions.get(session);
        if (!found.has_value()) return LH_ERR_INVALID_HANDLE;
        const auto& ctrl = *found;

        lh_window_open_fn on_open = nullptr;
        void* win_ud = nullptr;

        {
            std::lock_guard<std::mutex> lock(ctrl->mu);
            if (ctrl->closing) return LH_ERR_INVALID_HANDLE;
            if (ctrl->state != LH_SESSION_STOPPED) return LH_ERR_INVALID_STATE;
            ctrl->state = LH_SESSION_STARTING;
            on_open = ctrl->window_on_open;
            win_ud = ctrl->window_user_data;
            ++ctrl->window_in_flight;
        }

        lighthop::ScopedWindowOpenGuard open_guard{ctrl};

        lh_error_t open_rc = LH_OK;
        if (on_open != nullptr) {
            lighthop::ScopedCallbackFrame frame(engine);
            open_rc = on_open(win_ud, session);
        }

        {
            std::lock_guard<std::mutex> lock(ctrl->mu);
            open_guard.completed = true;
            --ctrl->window_in_flight;
            if (open_rc != LH_OK) {
                ctrl->state = LH_SESSION_STOPPED;
                ctrl->window_open = false;
                ctrl->cv.notify_all();
                return open_rc;
            }
            ctrl->window_open = true;
            if (ctrl->closing) {
                ctrl->cv.notify_all();
                return LH_ERR_INVALID_HANDLE;
            }
            ctrl->state = LH_SESSION_RUNNING;
            ctrl->cv.notify_all();
        }

        lighthop::invoke_session_event_callback(
            engine,
            ctrl,
            session,
            LH_EVENT_SESSION_STATE,
            static_cast<std::uint64_t>(LH_SESSION_RUNNING)
        );
        engine->broadcast_ipc_state(session, LH_SESSION_RUNNING, true);
        return LH_OK;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_session_stop(lh_engine_t* engine, lh_handle_t session) {
    if (engine == nullptr) return LH_ERR_INVALID_ARG;
    if (lighthop::is_in_engine_callback(engine)) return LH_ERR_WOULD_DEADLOCK;

    try {
        lighthop::EngineCallGuard call_guard(engine);
        if (!call_guard.acquired()) return LH_ERR_INVALID_STATE;

        auto found = engine->sessions.get(session);
        if (!found.has_value()) return LH_ERR_INVALID_HANDLE;
        const auto& ctrl = *found;

        bool need_close = false;
        lh_window_close_fn on_close = nullptr;
        void* win_ud = nullptr;

        {
            std::lock_guard<std::mutex> lock(ctrl->mu);
            if (ctrl->closing) return LH_ERR_INVALID_HANDLE;
            if (ctrl->state != LH_SESSION_RUNNING) return LH_ERR_INVALID_STATE;
            ctrl->state = LH_SESSION_STOPPING;
            need_close = ctrl->window_open;
            ctrl->window_open = false;
            if (need_close && ctrl->window_on_close != nullptr) {
                on_close = ctrl->window_on_close;
                win_ud = ctrl->window_user_data;
                ++ctrl->window_in_flight;
            }
        }

        lighthop::ScopedWindowCloseGuard close_guard{ctrl, on_close != nullptr};

        if (on_close != nullptr) {
            lighthop::ScopedCallbackFrame frame(engine);
            on_close(win_ud, session);
        }

        {
            std::lock_guard<std::mutex> lock(ctrl->mu);
            close_guard.completed = true;
            if (on_close != nullptr) --ctrl->window_in_flight;
            ctrl->state = LH_SESSION_STOPPED;
            ctrl->cv.notify_all();
        }

        lighthop::invoke_session_event_callback(
            engine,
            ctrl,
            session,
            LH_EVENT_SESSION_STATE,
            static_cast<std::uint64_t>(LH_SESSION_STOPPED)
        );
        engine->broadcast_ipc_state(session, LH_SESSION_STOPPED, false);
        return LH_OK;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_session_get_state(lh_engine_t* engine, lh_handle_t session, uint32_t* out_state) {
    if (engine == nullptr || out_state == nullptr) return LH_ERR_INVALID_ARG;

    try {
        lighthop::EngineCallGuard call_guard(engine);
        if (!call_guard.acquired()) return LH_ERR_INVALID_STATE;

        auto found = engine->sessions.get(session);
        if (!found.has_value()) return LH_ERR_INVALID_HANDLE;
        const auto& ctrl = *found;
        std::lock_guard<std::mutex> lock(ctrl->mu);
        if (ctrl->closing) return LH_ERR_INVALID_HANDLE;
        *out_state = ctrl->state;
        return LH_OK;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_session_emit_event(
    lh_engine_t* engine,
    lh_handle_t session,
    uint32_t event_type,
    uint64_t event_value
) {
    if (engine == nullptr) return LH_ERR_INVALID_ARG;

    try {
        lighthop::EngineCallGuard call_guard(engine);
        if (!call_guard.acquired()) return LH_ERR_INVALID_STATE;

        auto found = engine->sessions.get(session);
        if (!found.has_value()) return LH_ERR_INVALID_HANDLE;
        const auto& ctrl = *found;

        bool window_open = false;
        {
            std::lock_guard<std::mutex> lock(ctrl->mu);
            if (ctrl->closing) return LH_ERR_INVALID_HANDLE;
            window_open = ctrl->window_open;
        }

        lighthop::invoke_session_event_callback(engine, ctrl, session, event_type, event_value);

        if (event_type == LH_EVENT_SESSION_STATE) {
            engine->broadcast_ipc_state(session, static_cast<std::uint32_t>(event_value), window_open);
        } else {
            engine->broadcast_ipc_custom(session, event_type, event_value);
        }
        return LH_OK;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_session_destroy(lh_engine_t* engine, lh_handle_t session) {
    if (engine == nullptr) return LH_ERR_INVALID_ARG;
    if (lighthop::is_in_engine_callback(engine)) return LH_ERR_WOULD_DEADLOCK;

    try {
        lighthop::EngineCallGuard call_guard(engine);
        if (!call_guard.acquired()) return LH_ERR_INVALID_STATE;

        auto found = engine->sessions.get(session);
        if (!found.has_value()) return LH_ERR_INVALID_HANDLE;
        return lighthop::destroy_session_control(engine, session, *found, false);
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
