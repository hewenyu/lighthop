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

bool has_active_epoch_up_to(const std::vector<std::uint64_t>& epochs, std::uint64_t limit) noexcept {
    for (std::uint64_t epoch : epochs) {
        if (epoch <= limit) return true;
    }
    return false;
}

void remove_one_epoch(std::vector<std::uint64_t>& epochs, std::uint64_t target) noexcept {
    for (auto it = epochs.begin(); it != epochs.end(); ++it) {
        if (*it == target) {
            epochs.erase(it);
            return;
        }
    }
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

    {
        ScopedCallbackFrame frame(engine);
        cb(ud, session, event_type, event_value);
    }

    {
        std::lock_guard<std::mutex> lock(ctrl->mu);
        remove_one_epoch(ctrl->active_event_epochs, epoch);
        ctrl->cv.notify_all();
    }
}

}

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
        engine->shutting_down.store(true, std::memory_order_release);

        const lh_error_t ipc_rc = lh_ipc_stop(engine);
        if (ipc_rc == LH_ERR_WOULD_DEADLOCK) {
            return LH_ERR_WOULD_DEADLOCK;
        }

        const auto active_handles = engine->sessions.handles();
        for (lh_handle_t handle : active_handles) {
            (void)lh_session_destroy(engine, handle);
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
        if (engine->shutting_down.load(std::memory_order_acquire)) return LH_ERR_INVALID_STATE;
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
        if (engine->shutting_down.load(std::memory_order_acquire)) return LH_ERR_INVALID_STATE;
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

        lh_error_t open_rc = LH_OK;
        if (on_open != nullptr) {
            lighthop::ScopedCallbackFrame frame(engine);
            open_rc = on_open(win_ud, session);
        }

        {
            std::lock_guard<std::mutex> lock(ctrl->mu);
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

        if (on_close != nullptr) {
            lighthop::ScopedCallbackFrame frame(engine);
            on_close(win_ud, session);
        }

        {
            std::lock_guard<std::mutex> lock(ctrl->mu);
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
        auto found = engine->sessions.get(session);
        if (!found.has_value()) return LH_ERR_INVALID_HANDLE;
        const auto& ctrl = *found;

        bool was_window_open = false;
        lh_window_close_fn on_close = nullptr;
        void* win_ud = nullptr;

        {
            std::unique_lock<std::mutex> lock(ctrl->mu);
            if (ctrl->closing) return LH_ERR_INVALID_HANDLE;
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

        if (on_close != nullptr) {
            lighthop::ScopedCallbackFrame frame(engine);
            on_close(win_ud, session);
        }

        {
            std::unique_lock<std::mutex> lock(ctrl->mu);
            if (on_close != nullptr) --ctrl->window_in_flight;
            ctrl->state = LH_SESSION_STOPPED;
            ctrl->cv.wait(lock, [&ctrl]() {
                return ctrl->active_event_epochs.empty() && ctrl->window_in_flight == 0u;
            });
            ctrl->window_on_open = nullptr;
            ctrl->window_on_close = nullptr;
            ctrl->window_user_data = nullptr;
            ctrl->cv.notify_all();
        }

        engine->sessions.erase(session);
        if (was_window_open) {
            engine->broadcast_ipc_state(session, LH_SESSION_STOPPED, false);
        }
        return LH_OK;
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

lh_error_t lh_ipc_start(lh_engine_t* engine, const char* endpoint_file_utf8, uint16_t* out_port) {
    if (out_port != nullptr) *out_port = 0;
    if (engine == nullptr) return LH_ERR_INVALID_ARG;
    if (lighthop::is_in_engine_callback(engine)) return LH_ERR_WOULD_DEADLOCK;

    try {
        if (engine->shutting_down.load(std::memory_order_acquire)) return LH_ERR_INVALID_STATE;

        std::lock_guard<std::mutex> lock(engine->ipc_mu);
        if (engine->ipc_server != nullptr) return LH_ERR_INVALID_STATE;

        auto server = std::make_shared<lighthop::IpcServer>(engine);
        std::uint16_t bound_port = 0;
        const lh_error_t rc = server->start(endpoint_file_utf8, &bound_port);
        if (rc != LH_OK) return rc;

        engine->ipc_server = std::move(server);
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
        std::shared_ptr<lighthop::IpcServer> server;
        {
            std::lock_guard<std::mutex> lock(engine->ipc_mu);
            server = std::move(engine->ipc_server);
        }
        if (!server) return LH_OK;
        return server->stop();
    } catch (...) {
        return LH_ERR_INTERNAL;
    }
}

}
