#include "lighthop_core.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

int failures = 0;
int checks = 0;

void check(bool condition, const char* expr, const char* file, int line) {
    ++checks;
    if (!condition) {
        ++failures;
        std::fprintf(stderr, "FAIL %s:%d: %s\n", file, line, expr);
    }
}

#define CHECK(expr) check((expr), #expr, __FILE__, __LINE__)

lh_engine_t* create_engine() {
    lh_engine_config_t cfg{};
    cfg.struct_size = static_cast<std::uint32_t>(sizeof(cfg));
    cfg.abi_version = LH_ABI_VERSION;
    lh_engine_t* engine = nullptr;
    const lh_error_t rc = lh_engine_create(&cfg, &engine);
    CHECK(rc == LH_OK);
    CHECK(engine != nullptr);
    return engine;
}

std::string path_to_utf8(const std::filesystem::path& path) {
    const std::u8string u8 = path.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

void test_window_hooks_and_rollback() {
    lh_engine_t* engine = create_engine();
    lh_handle_t session = LH_INVALID_HANDLE;
    CHECK(lh_session_create(engine, &session) == LH_OK);

    struct WindowState {
        bool fail_open = false;
        int opens = 0;
        int closes = 0;
    } win;

    lh_window_callbacks_t cbs{};
    cbs.struct_size = static_cast<std::uint32_t>(sizeof(cbs));
    cbs.abi_version = LH_ABI_VERSION;
    cbs.user_data = &win;
    cbs.on_open = [](void* ud, lh_handle_t) -> lh_error_t {
        auto* st = static_cast<WindowState*>(ud);
        if (st->fail_open) return LH_ERR_IO;
        st->opens += 1;
        return LH_OK;
    };
    cbs.on_close = [](void* ud, lh_handle_t) {
        auto* st = static_cast<WindowState*>(ud);
        st->closes += 1;
    };

    lh_window_callbacks_t bad_cbs = cbs;
    bad_cbs.struct_size = 4;
    CHECK(lh_session_set_window_callbacks(engine, session, &bad_cbs) == LH_ERR_INVALID_ARG);
    bad_cbs = cbs;
    bad_cbs.abi_version = LH_ABI_VERSION + 1u;
    CHECK(lh_session_set_window_callbacks(engine, session, &bad_cbs) == LH_ERR_ABI_MISMATCH);

    win.fail_open = true;
    CHECK(lh_session_set_window_callbacks(engine, session, &cbs) == LH_OK);
    CHECK(lh_session_start(engine, session) == LH_ERR_IO);
    std::uint32_t state = 99u;
    CHECK(lh_session_get_state(engine, session, &state) == LH_OK);
    CHECK(state == LH_SESSION_STOPPED);
    CHECK(win.opens == 0);
    CHECK(win.closes == 0);

    win.fail_open = false;
    CHECK(lh_session_start(engine, session) == LH_OK);
    CHECK(lh_session_get_state(engine, session, &state) == LH_OK);
    CHECK(state == LH_SESSION_RUNNING);
    CHECK(win.opens == 1);
    CHECK(lh_session_start(engine, session) == LH_ERR_INVALID_STATE);
    CHECK(lh_session_set_window_callbacks(engine, session, &cbs) == LH_ERR_INVALID_STATE);

    CHECK(lh_session_stop(engine, session) == LH_OK);
    CHECK(win.closes == 1);
    CHECK(lh_session_stop(engine, session) == LH_ERR_INVALID_STATE);

    CHECK(lh_session_start(engine, session) == LH_OK);
    CHECK(win.opens == 2);
    CHECK(lh_session_destroy(engine, session) == LH_OK);
    CHECK(win.closes == 2);

    CHECK(lh_session_emit_event(engine, session, 1001u, 7u) == LH_ERR_INVALID_HANDLE);
    CHECK(lh_session_get_state(engine, session, &state) == LH_ERR_INVALID_HANDLE);

    CHECK(lh_engine_destroy(engine) == LH_OK);
}

void test_in_flight_callback_drain_barrier() {
    lh_engine_t* engine = create_engine();

    {
        lh_handle_t session = LH_INVALID_HANDLE;
        CHECK(lh_session_create(engine, &session) == LH_OK);

        struct HeapUserData {
            std::mutex mu;
            std::condition_variable cv;
            bool entered = false;
            std::atomic<int> writes{0};
            std::atomic<bool> finished{false};
        };
        auto* heap_ud = new HeapUserData();

        CHECK(lh_session_set_event_callback(
            engine,
            session,
            [](void* ud, lh_handle_t, std::uint32_t, std::uint64_t) {
                auto* data = static_cast<HeapUserData*>(ud);
                {
                    std::lock_guard<std::mutex> lock(data->mu);
                    data->entered = true;
                }
                data->cv.notify_all();
                std::this_thread::sleep_for(std::chrono::milliseconds(60));
                data->writes.fetch_add(1, std::memory_order_relaxed);
                data->finished.store(true, std::memory_order_release);
            },
            heap_ud
        ) == LH_OK);

        std::thread emitter([engine, session]() {
            (void)lh_session_emit_event(engine, session, 2001u, 123u);
        });

        {
            std::unique_lock<std::mutex> lock(heap_ud->mu);
            heap_ud->cv.wait(lock, [heap_ud]() { return heap_ud->entered; });
        }

        CHECK(lh_session_destroy(engine, session) == LH_OK);
        CHECK(heap_ud->finished.load(std::memory_order_acquire));
        CHECK(heap_ud->writes.load(std::memory_order_relaxed) == 1);
        delete heap_ud;

        emitter.join();
    }

    {
        lh_handle_t session = LH_INVALID_HANDLE;
        CHECK(lh_session_create(engine, &session) == LH_OK);

        struct OldUserData {
            std::mutex mu;
            std::condition_variable cv;
            bool entered = false;
            std::atomic<bool> done{false};
        };
        auto* old_ud = new OldUserData();

        CHECK(lh_session_set_event_callback(
            engine,
            session,
            [](void* ud, lh_handle_t, std::uint32_t, std::uint64_t) {
                auto* data = static_cast<OldUserData*>(ud);
                {
                    std::lock_guard<std::mutex> lock(data->mu);
                    data->entered = true;
                }
                data->cv.notify_all();
                std::this_thread::sleep_for(std::chrono::milliseconds(40));
                data->done.store(true, std::memory_order_release);
            },
            old_ud
        ) == LH_OK);

        std::thread emitter([engine, session]() {
            (void)lh_session_emit_event(engine, session, 2002u, 456u);
        });

        {
            std::unique_lock<std::mutex> lock(old_ud->mu);
            old_ud->cv.wait(lock, [old_ud]() { return old_ud->entered; });
        }

        CHECK(lh_session_set_event_callback(engine, session, nullptr, nullptr) == LH_OK);
        CHECK(old_ud->done.load(std::memory_order_acquire));
        delete old_ud;

        emitter.join();
        CHECK(lh_session_destroy(engine, session) == LH_OK);
    }

    CHECK(lh_engine_destroy(engine) == LH_OK);
}

void test_reentrant_deadlock_prevention() {
    lh_engine_t* engine = create_engine();
    lh_handle_t self_session = LH_INVALID_HANDLE;
    lh_handle_t other_session = LH_INVALID_HANDLE;
    CHECK(lh_session_create(engine, &self_session) == LH_OK);
    CHECK(lh_session_create(engine, &other_session) == LH_OK);

    struct ReentryResults {
        lh_engine_t* engine = nullptr;
        lh_handle_t self_handle = LH_INVALID_HANDLE;
        lh_handle_t other_handle = LH_INVALID_HANDLE;
        lh_error_t destroy_self = LH_OK;
        lh_error_t destroy_other = LH_OK;
        lh_error_t clear_cb = LH_OK;
        lh_error_t stop_ipc = LH_OK;
        lh_error_t destroy_engine = LH_OK;
        lh_error_t get_state = LH_ERR_INTERNAL;
    } results;
    results.engine = engine;
    results.self_handle = self_session;
    results.other_handle = other_session;

    CHECK(lh_session_set_event_callback(
        engine,
        self_session,
        [](void* ud, lh_handle_t, std::uint32_t, std::uint64_t) {
            auto* r = static_cast<ReentryResults*>(ud);
            r->destroy_self = lh_session_destroy(r->engine, r->self_handle);
            r->destroy_other = lh_session_destroy(r->engine, r->other_handle);
            r->clear_cb = lh_session_set_event_callback(r->engine, r->self_handle, nullptr, nullptr);
            r->stop_ipc = lh_ipc_stop(r->engine);
            r->destroy_engine = lh_engine_destroy(r->engine);
            std::uint32_t st = 99u;
            r->get_state = lh_session_get_state(r->engine, r->self_handle, &st);
        },
        &results
    ) == LH_OK);

    CHECK(lh_session_emit_event(engine, self_session, 3001u, 1u) == LH_OK);
    CHECK(results.destroy_self == LH_ERR_WOULD_DEADLOCK);
    CHECK(results.destroy_other == LH_ERR_WOULD_DEADLOCK);
    CHECK(results.clear_cb == LH_ERR_WOULD_DEADLOCK);
    CHECK(results.stop_ipc == LH_ERR_WOULD_DEADLOCK);
    CHECK(results.destroy_engine == LH_ERR_WOULD_DEADLOCK);
    CHECK(results.get_state == LH_OK);

    CHECK(lh_engine_destroy(engine) == LH_OK);
}

void test_concurrent_double_destroy_and_growth() {
    lh_engine_t* engine = create_engine();

    for (int round = 0; round < 40; ++round) {
        lh_handle_t target = LH_INVALID_HANDLE;
        CHECK(lh_session_create(engine, &target) == LH_OK);

        auto counter = std::make_unique<std::atomic<int>>(0);
        CHECK(lh_session_set_event_callback(
            engine,
            target,
            [](void* ud, lh_handle_t, std::uint32_t, std::uint64_t) {
                static_cast<std::atomic<int>*>(ud)->fetch_add(1, std::memory_order_relaxed);
            },
            counter.get()
        ) == LH_OK);

        std::atomic<int> ok_destroys{0};
        std::atomic<int> invalid_destroys{0};
        std::vector<std::thread> workers;

        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([engine, target, &ok_destroys, &invalid_destroys]() {
                const lh_error_t rc = lh_session_destroy(engine, target);
                if (rc == LH_OK) ok_destroys.fetch_add(1, std::memory_order_relaxed);
                else if (rc == LH_ERR_INVALID_HANDLE) invalid_destroys.fetch_add(1, std::memory_order_relaxed);
            });
        }
        workers.emplace_back([engine, target]() {
            for (int i = 0; i < 20; ++i) {
                (void)lh_session_emit_event(engine, target, 4001u, static_cast<std::uint64_t>(i));
            }
        });
        workers.emplace_back([engine]() {
            std::vector<lh_handle_t> burst;
            burst.reserve(32);
            for (int i = 0; i < 32; ++i) {
                lh_handle_t h = LH_INVALID_HANDLE;
                if (lh_session_create(engine, &h) == LH_OK) burst.push_back(h);
            }
            for (lh_handle_t h : burst) {
                (void)lh_session_destroy(engine, h);
            }
        });

        for (auto& w : workers) w.join();
        CHECK(ok_destroys.load() == 1);
        CHECK(invalid_destroys.load() == 3);
        counter.reset();
    }

    CHECK(lh_engine_destroy(engine) == LH_OK);
}

void test_callback_exception_rollback_and_drain() {
    lh_engine_t* engine = create_engine();
    lh_handle_t session = LH_INVALID_HANDLE;
    CHECK(lh_session_create(engine, &session) == LH_OK);

    struct ThrowState {
        bool throw_open = true;
        bool throw_close = false;
        bool throw_event = false;
    } st;

    lh_window_callbacks_t win_cbs{};
    win_cbs.struct_size = static_cast<std::uint32_t>(sizeof(win_cbs));
    win_cbs.abi_version = LH_ABI_VERSION;
    win_cbs.user_data = &st;
    win_cbs.on_open = [](void* ud, lh_handle_t) -> lh_error_t {
        if (static_cast<ThrowState*>(ud)->throw_open) {
            throw std::runtime_error("open failed");
        }
        return LH_OK;
    };
    win_cbs.on_close = [](void* ud, lh_handle_t) {
        if (static_cast<ThrowState*>(ud)->throw_close) {
            throw std::runtime_error("close failed");
        }
    };

    CHECK(lh_session_set_window_callbacks(engine, session, &win_cbs) == LH_OK);
    CHECK(lh_session_start(engine, session) == LH_ERR_INTERNAL);

    std::uint32_t state = 99u;
    CHECK(lh_session_get_state(engine, session, &state) == LH_OK);
    CHECK(state == LH_SESSION_STOPPED);

    st.throw_open = false;
    st.throw_close = true;
    CHECK(lh_session_start(engine, session) == LH_OK);
    CHECK(lh_session_stop(engine, session) == LH_ERR_INTERNAL);
    CHECK(lh_session_get_state(engine, session, &state) == LH_OK);
    CHECK(state == LH_SESSION_STOPPED);

    st.throw_event = true;
    CHECK(lh_session_set_event_callback(
        engine,
        session,
        [](void* ud, lh_handle_t, std::uint32_t, std::uint64_t) {
            if (static_cast<ThrowState*>(ud)->throw_event) {
                throw std::runtime_error("event failed");
            }
        },
        &st
    ) == LH_OK);
    CHECK(lh_session_emit_event(engine, session, 5001u, 1u) == LH_ERR_INTERNAL);
    CHECK(lh_session_set_event_callback(engine, session, nullptr, nullptr) == LH_OK);

    CHECK(lh_session_start(engine, session) == LH_OK);
    CHECK(lh_session_destroy(engine, session) == LH_ERR_INTERNAL);
    CHECK(lh_session_get_state(engine, session, &state) == LH_ERR_INVALID_HANDLE);

    CHECK(lh_engine_destroy(engine) == LH_OK);
}

void test_engine_destroy_waits_for_concurrent_session_destroy() {
    for (int round = 0; round < 10; ++round) {
        lh_engine_t* engine = create_engine();
        lh_handle_t session = LH_INVALID_HANDLE;
        CHECK(lh_session_create(engine, &session) == LH_OK);
        CHECK(lh_session_start(engine, session) == LH_OK);

        struct SharedState {
            std::mutex mu;
            std::condition_variable cv;
            bool cb_entered = false;
            bool destroy_started = false;
            std::atomic<bool> cb_finished{false};
            std::atomic<lh_error_t> destroy_rc{LH_ERR_INTERNAL};
        };
        auto* state = new SharedState();

        CHECK(lh_session_set_event_callback(
            engine,
            session,
            [](void* ud, lh_handle_t, std::uint32_t, std::uint64_t) {
                auto* s = static_cast<SharedState*>(ud);
                {
                    std::lock_guard<std::mutex> lock(s->mu);
                    s->cb_entered = true;
                }
                s->cv.notify_all();
                std::this_thread::sleep_for(std::chrono::milliseconds(40));
                s->cb_finished.store(true, std::memory_order_release);
            },
            state
        ) == LH_OK);

        std::thread t1([engine, session]() {
            (void)lh_session_emit_event(engine, session, 6001u, 99u);
        });

        {
            std::unique_lock<std::mutex> lock(state->mu);
            state->cv.wait(lock, [state]() { return state->cb_entered; });
        }

        std::thread t2([engine, session, state]() {
            {
                std::lock_guard<std::mutex> lock(state->mu);
                state->destroy_started = true;
            }
            state->cv.notify_all();
            state->destroy_rc.store(lh_session_destroy(engine, session), std::memory_order_release);
        });

        {
            std::unique_lock<std::mutex> lock(state->mu);
            state->cv.wait(lock, [state]() { return state->destroy_started; });
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));

        CHECK(lh_engine_destroy(engine) == LH_OK);
        CHECK(state->cb_finished.load(std::memory_order_acquire));

        t1.join();
        t2.join();
        const lh_error_t rc = state->destroy_rc.load(std::memory_order_acquire);
        CHECK(rc == LH_OK || rc == LH_ERR_INVALID_HANDLE || rc == LH_ERR_INVALID_STATE);
        delete state;
    }
}

void test_concurrent_emit_and_ipc_start_stop_race() {
    const auto temp_dir = std::filesystem::temp_directory_path()
        / ("lighthop-race-test-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    std::filesystem::create_directories(temp_dir);
    const std::string endpoint_path = path_to_utf8(temp_dir / "endpoint.json");

    lh_engine_t* engine = create_engine();
    lh_handle_t session = LH_INVALID_HANDLE;
    CHECK(lh_session_create(engine, &session) == LH_OK);
    CHECK(lh_session_start(engine, session) == LH_OK);

    std::atomic<bool> stop_flag{false};
    std::vector<std::thread> emitters;
    for (int i = 0; i < 2; ++i) {
        emitters.emplace_back([engine, session, &stop_flag, i]() {
            std::uint64_t seq = 0;
            while (!stop_flag.load(std::memory_order_acquire)) {
                (void)lh_session_emit_event(engine, session, 7001u + static_cast<std::uint32_t>(i), ++seq);
            }
        });
    }

    for (int cycle = 0; cycle < 30; ++cycle) {
        std::uint16_t port = 0;
        const char* ep = (cycle % 2 == 0) ? endpoint_path.c_str() : nullptr;
        CHECK(lh_ipc_start(engine, ep, &port) == LH_OK);
        CHECK(port > 0u);
        if (ep != nullptr) {
            CHECK(std::filesystem::exists(temp_dir / "endpoint.json"));
        }
        std::this_thread::yield();
        CHECK(lh_ipc_stop(engine) == LH_OK);
        if (ep != nullptr) {
            CHECK(!std::filesystem::exists(temp_dir / "endpoint.json"));
        }
    }

    stop_flag.store(true, std::memory_order_release);
    for (auto& emitter : emitters) emitter.join();

    CHECK(lh_engine_destroy(engine) == LH_OK);

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
}

}

int main() {
    test_window_hooks_and_rollback();
    test_in_flight_callback_drain_barrier();
    test_reentrant_deadlock_prevention();
    test_concurrent_double_destroy_and_growth();
    test_callback_exception_rollback_and_drain();
    test_engine_destroy_waits_for_concurrent_session_destroy();
    test_concurrent_emit_and_ipc_start_stop_race();

    if (failures != 0) {
        std::fprintf(stderr, "session_lifecycle_test: %d failure(s) across %d checks\n", failures, checks);
        return 1;
    }
    std::printf("session_lifecycle_test: %d checks passed\n", checks);
    return 0;
}
