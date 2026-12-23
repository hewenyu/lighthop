#include "lighthop_core.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace {

std::atomic<bool> g_signal_stop{false};

void handle_signal(int) noexcept {
    g_signal_stop.store(true, std::memory_order_release);
}

}

int main(int argc, char** argv) {
    std::string endpoint_file;
    std::int64_t max_lifetime_ms = 30000;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--endpoint-file") == 0 && i + 1 < argc) {
            endpoint_file = argv[++i];
        } else if (std::strcmp(argv[i], "--max-lifetime-ms") == 0 && i + 1 < argc) {
            max_lifetime_ms = std::strtoll(argv[++i], nullptr, 10);
            if (max_lifetime_ms <= 0) max_lifetime_ms = 30000;
        } else {
            std::fprintf(stderr, "usage: lighthop_ipc_daemon --endpoint-file <path> [--max-lifetime-ms <ms>]\n");
            return 2;
        }
    }

    if (endpoint_file.empty()) {
        std::fprintf(stderr, "lighthop_ipc_daemon: --endpoint-file is required\n");
        return 2;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    lh_engine_config_t config{};
    config.struct_size = static_cast<std::uint32_t>(sizeof(config));
    config.abi_version = LH_ABI_VERSION;

    lh_engine_t* engine = nullptr;
    if (lh_engine_create(&config, &engine) != LH_OK || engine == nullptr) {
        std::fprintf(stderr, "lighthop_ipc_daemon: lh_engine_create failed\n");
        return 1;
    }

    std::uint16_t port = 0;
    const lh_error_t ipc_rc = lh_ipc_start(engine, endpoint_file.c_str(), &port);
    if (ipc_rc != LH_OK) {
        std::fprintf(stderr, "lighthop_ipc_daemon: lh_ipc_start failed (%d)\n", static_cast<int>(ipc_rc));
        (void)lh_engine_destroy(engine);
        return 1;
    }

    std::printf("READY %u\n", static_cast<unsigned>(port));
    std::fflush(stdout);

    struct WatcherState {
        std::mutex mu;
        std::condition_variable cv;
        bool stdin_closed = false;
    };
    auto watcher_state = std::make_shared<WatcherState>();

    std::thread stdin_watcher([watcher_state]() {
        while (std::fgetc(stdin) != EOF) {}
        {
            std::lock_guard<std::mutex> lock(watcher_state->mu);
            watcher_state->stdin_closed = true;
        }
        watcher_state->cv.notify_all();
    });

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(max_lifetime_ms);
    {
        std::unique_lock<std::mutex> lock(watcher_state->mu);
        while (!watcher_state->stdin_closed
            && !g_signal_stop.load(std::memory_order_acquire)
            && std::chrono::steady_clock::now() < deadline) {
            watcher_state->cv.wait_for(lock, std::chrono::milliseconds(50));
        }
    }

    (void)lh_ipc_stop(engine);
    (void)lh_engine_destroy(engine);

    bool should_join = false;
    {
        std::lock_guard<std::mutex> lock(watcher_state->mu);
        should_join = watcher_state->stdin_closed;
    }
    if (should_join) {
        stdin_watcher.join();
    } else {
        stdin_watcher.detach();
    }
    return 0;
}
