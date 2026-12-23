#pragma once

#include "lighthop_core.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace lighthop {

class IpcServer {
public:
    explicit IpcServer(lh_engine_t* engine);
    ~IpcServer();

    IpcServer(const IpcServer&) = delete;
    IpcServer& operator=(const IpcServer&) = delete;

    lh_error_t start(const char* endpoint_file_utf8, std::uint16_t* out_port);
    lh_error_t stop();

    void broadcast_json(std::string payload);
    std::uint16_t port() const noexcept { return port_; }

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    lh_engine_t* engine_ = nullptr;
    std::uint16_t port_ = 0;
    std::string bearer_token_;
    std::string endpoint_file_path_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
    std::mutex outbound_mu_;
    std::vector<std::string> pending_broadcasts_;
    std::thread io_thread_;
};

}
