#include "lighthop/platform.hpp"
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

#ifdef __linux__
#include <cerrno>
#include <poll.h>
#include <unistd.h>
#endif

namespace {

std::atomic<bool> g_signal_stop{false};

void handle_signal(int) noexcept {
    g_signal_stop.store(true, std::memory_order_release);
}

}

int main(int argc, char** argv) {
    std::string endpoint_file;
    std::int64_t max_lifetime_ms = 30000;
    bool until_stdin_closes = false;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--endpoint-file") == 0 && i + 1 < argc) {
            endpoint_file = argv[++i];
        } else if (std::strcmp(argv[i], "--max-lifetime-ms") == 0 && i + 1 < argc) {
            max_lifetime_ms = std::strtoll(argv[++i], nullptr, 10);
            if (max_lifetime_ms <= 0) max_lifetime_ms = 30000;
        } else if (std::strcmp(argv[i], "--until-stdin-closes") == 0) {
            until_stdin_closes = true;
        } else {
            std::fprintf(stderr, "usage: lighthop_ipc_daemon --endpoint-file <path> [--max-lifetime-ms <ms> | --until-stdin-closes]\n");
            return 2;
        }
    }

    if (endpoint_file.empty()) {
        std::fprintf(stderr, "lighthop_ipc_daemon: --endpoint-file is required\n");
        return 2;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#endif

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

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(max_lifetime_ms);
#ifdef __linux__
    while (!g_signal_stop.load(std::memory_order_acquire)
        && (until_stdin_closes || std::chrono::steady_clock::now() < deadline)) {
        if (until_stdin_closes) {
            pollfd input{STDIN_FILENO, POLLIN, 0};
            const int rc = ::poll(&input, 1, 50);
            if (rc < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (rc > 0 && input.revents != 0) {
                if ((input.revents & POLLIN) == 0) break;
                char data[256];
                const ssize_t n = ::read(STDIN_FILENO, data, sizeof(data));
                if (n == 0) break;
                if (n < 0) {
                    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                    break;
                }
            }
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
#else
    struct WatcherState {
        std::mutex mu;
        std::condition_variable cv;
        bool stdin_closed = false;
    };
    auto watcher_state = std::make_shared<WatcherState>();
    std::thread stdin_watcher;
    if (until_stdin_closes) {
        stdin_watcher = std::thread([watcher_state]() {
            while (std::fgetc(stdin) != EOF) {}
            {
                std::lock_guard<std::mutex> lock(watcher_state->mu);
                watcher_state->stdin_closed = true;
            }
            watcher_state->cv.notify_all();
        });
    }

#if defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
    lighthop::platform::macos_init_daemon_app_loop();
#endif
    {
        std::unique_lock<std::mutex> lock(watcher_state->mu);
        while (!watcher_state->stdin_closed
            && !g_signal_stop.load(std::memory_order_acquire)
            && (until_stdin_closes || std::chrono::steady_clock::now() < deadline)) {
#if defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
            lock.unlock();
            lighthop::platform::macos_pump_daemon_app_loop(50);
            lock.lock();
#else
            watcher_state->cv.wait_for(lock, std::chrono::milliseconds(50));
#endif
        }
    }

    if (stdin_watcher.joinable()) {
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
    }
#endif
#if defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
    // Run teardown off the main thread so AppKit main-queue viewer cleanup cannot deadlock.
    std::atomic<bool> destroyed{false};
    std::thread destroyer([engine, &destroyed]() {
        (void)lh_ipc_stop(engine);
        (void)lh_engine_destroy(engine);
        destroyed.store(true, std::memory_order_release);
    });
    while (!destroyed.load(std::memory_order_acquire)) {
        lighthop::platform::macos_pump_daemon_app_loop(20);
    }
    destroyer.join();
#else
    (void)lh_ipc_stop(engine);
    (void)lh_engine_destroy(engine);
#endif
    return 0;
}
