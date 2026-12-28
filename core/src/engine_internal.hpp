#pragma once

#include "lighthop_core.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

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

}

struct lh_engine {
    std::uint32_t abi_version = LH_ABI_VERSION;
    std::string initial_state_dir;
    mutable std::mutex lifecycle_mu;
    std::condition_variable lifecycle_cv;
    // Written under lifecycle_mu and exchanged atomically in lh_engine_destroy so only one thread deletes.
    std::atomic<bool> shutting_down{false};
    std::uint32_t active_api_calls = 0;
    std::mutex ipc_lifecycle_mu;
    std::mutex ipc_mu;
    std::shared_ptr<lighthop::IpcServer> ipc_server;
    mutable std::mutex control_mu;
    std::unique_ptr<lighthop::ControlRuntime> control_runtime;

    bool is_shutting_down() const noexcept {
        return shutting_down.load(std::memory_order_acquire);
    }

    lighthop::ControlRuntime& ensure_control_runtime();
    std::size_t active_session_count() const;
};
