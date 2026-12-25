#pragma once

#include "lighthop/handle_table.hpp"
#include "lighthop_core.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

namespace lighthop {

class ControlRuntime;
class IpcServer;

struct CallbackFrame {
    const lh_engine_t* engine;
    CallbackFrame* prev;
};

inline thread_local CallbackFrame* t_callback_frame_head = nullptr;

struct ScopedCallbackFrame {
    CallbackFrame frame;

    explicit ScopedCallbackFrame(const lh_engine_t* engine) noexcept
        : frame{engine, t_callback_frame_head} {
        t_callback_frame_head = &frame;
    }

    ~ScopedCallbackFrame() noexcept {
        t_callback_frame_head = frame.prev;
    }

    ScopedCallbackFrame(const ScopedCallbackFrame&) = delete;
    ScopedCallbackFrame& operator=(const ScopedCallbackFrame&) = delete;
};

inline bool is_in_engine_callback(const lh_engine_t* engine) noexcept {
    for (CallbackFrame* cur = t_callback_frame_head; cur != nullptr; cur = cur->prev) {
        if (cur->engine == engine) return true;
    }
    return false;
}

struct SessionControl {
    std::mutex mu;
    std::condition_variable cv;
    std::uint32_t state = LH_SESSION_STOPPED;
    bool closing = false;
    bool destroyed = false;
    bool window_open = false;

    lh_session_event_fn event_cb = nullptr;
    void* event_user_data = nullptr;
    std::uint64_t callback_epoch = 1;
    std::vector<std::uint64_t> active_event_epochs;

    void* window_user_data = nullptr;
    lh_window_open_fn window_on_open = nullptr;
    lh_window_close_fn window_on_close = nullptr;
    std::uint32_t window_in_flight = 0;
};

const char* session_state_name(std::uint32_t state) noexcept;

}

struct lh_engine {
    std::uint32_t abi_version = LH_ABI_VERSION;
    mutable std::mutex lifecycle_mu;
    std::condition_variable lifecycle_cv;
    bool shutting_down = false;
    std::uint32_t active_api_calls = 0;
    lighthop::HandleTable<std::shared_ptr<lighthop::SessionControl>> sessions;
    std::mutex ipc_lifecycle_mu;
    std::mutex ipc_mu;
    std::shared_ptr<lighthop::IpcServer> ipc_server;
    std::mutex control_mu;
    std::unique_ptr<lighthop::ControlRuntime> control_runtime;
    std::atomic<std::uint64_t> event_seq{0};
    std::atomic<std::uint64_t> ipc_window_opens{0};
    std::atomic<std::uint64_t> ipc_window_closes{0};

    bool is_shutting_down() const noexcept {
        std::lock_guard<std::mutex> lock(lifecycle_mu);
        return shutting_down;
    }

    lighthop::ControlRuntime& ensure_control_runtime();
    std::size_t active_session_count() const;
    bool query_session_info(lh_handle_t session, std::uint32_t& out_state, bool& out_window_open) const;
    void broadcast_ipc_state(lh_handle_t session, std::uint32_t state, bool window_open);
    void broadcast_ipc_custom(lh_handle_t session, std::uint32_t event_type, std::uint64_t event_value);
};
