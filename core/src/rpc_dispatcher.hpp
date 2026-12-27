#pragma once

#include "ipc_json.hpp"
#include "lighthop_core.h"

#include <mutex>
#include <string>
#include <string_view>

namespace lighthop {

class RpcDispatcher {
public:
    static bool is_async_control_method(std::string_view method) noexcept;
    static void request_cancel_connect(lh_engine_t* engine) noexcept;

    static std::string serialize_id(const ipc_json::Value* id_val);
    static std::string make_result_json(const std::string& id_json, const std::string& result_json);
    static std::string make_error_json(const std::string& id_json, lh_error_t code, std::string_view message);
    static std::string error_message_for_code(lh_error_t code);

    std::string execute(const ipc_json::Value& doc, lh_engine_t* engine);

private:
    struct HostPermissionSnapshot {
        bool probed = false;
        bool host_supported = false;
        bool screen_capture_ok = false;
        bool accessibility_ok = false;
        bool can_share_desktop = false;
        bool screen_capture_restart_required = false;
    };

    HostPermissionSnapshot query_host_permissions(bool force_refresh);
    static std::string format_host_permissions_json(const HostPermissionSnapshot& snap);
    static std::string format_session_metrics_json(const struct SessionMetrics& m);

    std::mutex perms_mu_;
    HostPermissionSnapshot cached_perms_{};
};

}
