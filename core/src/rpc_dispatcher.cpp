#include "rpc_dispatcher.hpp"

#include "control_runtime.hpp"
#include "engine_internal.hpp"
#include "lighthop/platform.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace lighthop {

namespace {

std::string format_runtime_status_json(const RuntimeStatus& st, bool include_configured) {
    std::string out = "{";
    if (include_configured) {
        out += "\"configured\":" + std::string(st.configured ? "true" : "false");
    } else {
        out += "\"configured\":true";
    }
    out += ",\"loggedIn\":" + std::string(st.logged_in ? "true" : "false")
        + ",\"insecureHttp\":" + std::string(st.insecure_http ? "true" : "false")
        + ",\"serverUrl\":" + ipc_json::escape_string(st.server_url)
        + ",\"userId\":" + ipc_json::escape_string(st.user_id)
        + ",\"username\":" + ipc_json::escape_string(st.username)
        + ",\"deviceId\":" + ipc_json::escape_string(st.device_id)
        + ",\"deviceName\":" + ipc_json::escape_string(st.device_name)
        + ",\"canHost\":" + std::string(st.can_host ? "true" : "false")
        + ",\"relayPolicy\":" + ipc_json::escape_string(st.relay_policy) + "}";
    return out;
}

}

bool RpcDispatcher::is_async_control_method(std::string_view method) noexcept {
    if (method == "auth.status" || method == "relays.get_policy") {
        return false;
    }
    return method == "permissions.status"
        || method == "permissions.open_settings"
        || method == "server.configure"
        || method.starts_with("auth.")
        || method.starts_with("devices.")
        || method == "relays.set_policy"
        || method == "tofu.resolve"
        || method == "session.send_clipboard"
        || method == "session.probe_p2p"
        || method == "host.start"
        || method == "session.disconnect";
}

void RpcDispatcher::request_cancel_connect(lh_engine_t* engine) noexcept {
    if (engine == nullptr) return;
    ControlRuntime* rt = nullptr;
    {
        std::lock_guard<std::mutex> lock(engine->control_mu);
        rt = engine->control_runtime.get();
    }
    if (rt != nullptr) {
        rt->request_cancel_connect();
    }
}

std::string RpcDispatcher::serialize_id(const ipc_json::Value* id_val) {
    if (id_val == nullptr || id_val->is_null()) return "null";
    if (id_val->is_int()) return std::to_string(id_val->as_int());
    if (id_val->is_string()) return ipc_json::escape_string(id_val->as_string());
    return "null";
}

std::string RpcDispatcher::make_result_json(const std::string& id_json, const std::string& result_json) {
    return "{\"v\":1,\"id\":" + id_json + ",\"result\":" + result_json + "}";
}

std::string RpcDispatcher::make_error_json(const std::string& id_json, lh_error_t code, std::string_view message) {
    return "{\"v\":1,\"id\":" + id_json + ",\"error\":{\"code\":" + std::to_string(code)
        + ",\"message\":" + ipc_json::escape_string(message) + "}}";
}

std::string RpcDispatcher::error_message_for_code(lh_error_t code) {
    switch (code) {
        case LH_OK: return "ok";
        case LH_ERR_INVALID_ARG: return "invalid argument";
        case LH_ERR_ABI_MISMATCH: return "abi mismatch";
        case LH_ERR_OUT_OF_MEMORY: return "out of memory";
        case LH_ERR_INTERNAL: return "internal error";
        case LH_ERR_INVALID_HANDLE: return "invalid handle";
        case LH_ERR_WOULD_DEADLOCK: return "would deadlock";
        case LH_ERR_INVALID_STATE: return "invalid state";
        case LH_ERR_AUTH_FAILED: return "authentication failed";
        case LH_ERR_IO: return "io error";
        case LH_ERR_CRYPTO: return "crypto error";
        case LH_ERR_CODEC: return "codec error";
        case LH_ERR_PEER_KEY_MISMATCH: return "peer key mismatch";
        case LH_ERR_REPLAY_DETECTED: return "replay detected";
        case LH_ERR_HANDSHAKE_FAILED: return "handshake failed";
        case LH_ERR_HOST_BUSY: return "host busy";
        case LH_ERR_PERMISSION_DENIED: return "permission denied";
        case LH_ERR_UNSUPPORTED_ROLE: return "unsupported role";
        case LH_ERR_TIMEOUT: return "timeout";
        case LH_ERR_CLIPBOARD_REJECTED: return "clipboard rejected";
        default: return "unknown error";
    }
}

RpcDispatcher::HostPermissionSnapshot RpcDispatcher::query_host_permissions(bool force_refresh) {
    if (!force_refresh) {
        std::lock_guard<std::mutex> lock(perms_mu_);
        if (cached_perms_.probed) return cached_perms_;
    }
    HostPermissionSnapshot snap{};
    snap.probed = true;
#if LH_HAS_DESKTOP_HOST
    snap.screen_capture_ok = platform::create_platform_screen_capturer()->check_permissions().screen_capture_ok;
    snap.accessibility_ok = platform::create_platform_input_injector()->check_permissions().accessibility_ok;
    snap.can_share_desktop = snap.screen_capture_ok && snap.accessibility_ok;
#if defined(__APPLE__) && (!defined(TARGET_OS_IPHONE) || !TARGET_OS_IPHONE)
    snap.host_supported = true;
    snap.screen_capture_restart_required = !snap.screen_capture_ok;
#else
    snap.host_supported = snap.can_share_desktop;
#endif
#endif
    {
        std::lock_guard<std::mutex> lock(perms_mu_);
        cached_perms_ = snap;
    }
    return snap;
}

std::string RpcDispatcher::format_host_permissions_json(const HostPermissionSnapshot& snap) {
    return "\"hostSupported\":" + std::string(snap.host_supported ? "true" : "false")
        + ",\"canShareDesktop\":" + std::string(snap.can_share_desktop ? "true" : "false")
        + ",\"screenCaptureOk\":" + std::string(snap.screen_capture_ok ? "true" : "false")
        + ",\"accessibilityOk\":" + std::string(snap.accessibility_ok ? "true" : "false")
        + ",\"screenCaptureRestartRequired\":" + std::string(snap.screen_capture_restart_required ? "true" : "false");
}

std::string RpcDispatcher::format_session_metrics_json(const SessionMetrics& m) {
    return "{\"active\":" + std::string(m.active ? "true" : "false")
        + ",\"role\":" + ipc_json::escape_string(m.role)
        + ",\"peerDeviceId\":" + ipc_json::escape_string(m.peer_device_id)
        + ",\"path\":" + ipc_json::escape_string(m.path)
        + ",\"rttMs\":" + std::to_string(m.rtt_ms)
        + ",\"fps\":" + std::to_string(m.fps)
        + ",\"bitrateKbps\":" + std::to_string(m.bitrate_kbps)
        + ",\"profile\":" + ipc_json::escape_string(m.profile)
        + ",\"relativeMouse\":" + std::string(m.relative_mouse ? "true" : "false") + "}";
}

std::string RpcDispatcher::execute(const ipc_json::Value& doc, lh_engine_t* engine) {
    const auto& method = doc.find("method")->as_string();
    const auto* params = doc.find("params");
    const auto id_json = serialize_id(doc.find("id"));

    if (method == "engine.status") {
        const std::size_t active = engine->active_session_count();
        const auto perms = query_host_permissions(false);
        std::string result = "{\"abiVersion\":" + std::to_string(lh_abi_version())
            + ",\"coreVersion\":" + ipc_json::escape_string(lh_core_version())
            + "," + format_host_permissions_json(perms)
            + ",\"activeSessions\":" + std::to_string(active) + "}";
        return make_result_json(id_json, result);
    }
    if (method == "permissions.status") {
        const auto perms = query_host_permissions(true);
        return make_result_json(id_json, "{" + format_host_permissions_json(perms) + "}");
    }
    if (method == "permissions.open_settings") {
        const auto* target = params ? params->find("target") : nullptr;
        if (!target || !target->is_string()) {
            return make_error_json(id_json, LH_ERR_INVALID_ARG, "target is required");
        }
#if LH_HAS_DESKTOP_HOST
        const lh_error_t rc = platform::open_host_permission_settings(target->as_string());
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, "{\"opened\":true}");
#else
        return make_error_json(id_json, LH_ERR_UNSUPPORTED_ROLE, error_message_for_code(LH_ERR_UNSUPPORTED_ROLE));
#endif
    }
    if (method == "server.configure") {
        const auto* url_v = params ? params->find("url") : nullptr;
        if (!url_v || !url_v->is_string()) {
            return make_error_json(id_json, LH_ERR_INVALID_ARG, "missing url");
        }
        ControlRuntimeConfig cfg{};
        cfg.server_url = url_v->as_string();
        if (const auto* v = params->find("allowInsecureHttp"); v && v->is_bool()) cfg.allow_insecure_http = v->as_bool();
        if (const auto* v = params->find("caCertPem"); v && v->is_string()) cfg.ca_cert_pem = v->as_string();
        if (const auto* v = params->find("stateDir"); v && v->is_string()) cfg.state_dir = v->as_string();
        if (const auto* v = params->find("deviceName"); v && v->is_string()) cfg.device_name = v->as_string();
        if (const auto* v = params->find("desktop"); v && v->is_bool()) cfg.desktop = v->as_bool();
        if (cfg.desktop) cfg.can_host = false;
        if (const auto* v = params->find("canHost"); v && v->is_bool()) cfg.can_host = v->as_bool();
        RuntimeStatus st{};
        const lh_error_t rc = engine->ensure_control_runtime().configure_server(cfg, st);
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, format_runtime_status_json(st, false));
    }
    if (method == "auth.register" || method == "auth.login") {
        const auto* user_v = params ? params->find("username") : nullptr;
        const auto* pass_v = params ? params->find("password") : nullptr;
        if (!user_v || !user_v->is_string() || !pass_v || !pass_v->is_string()) {
            return make_error_json(id_json, LH_ERR_INVALID_ARG, "username and password required");
        }
        RuntimeStatus st{};
        auto& rt = engine->ensure_control_runtime();
        const lh_error_t rc = (method == "auth.register")
            ? rt.auth_register(user_v->as_string(), pass_v->as_string(), st)
            : rt.auth_login(user_v->as_string(), pass_v->as_string(), st);
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, format_runtime_status_json(st, false));
    }
    if (method == "auth.status") {
        RuntimeStatus st{};
        (void)engine->ensure_control_runtime().auth_status(st);
        return make_result_json(id_json, format_runtime_status_json(st, true));
    }
    if (method == "auth.logout") {
        (void)engine->ensure_control_runtime().auth_logout();
        return make_result_json(id_json, "{\"loggedIn\":false}");
    }
    if (method == "devices.rename") {
        const auto* name = params ? params->find("name") : nullptr;
        if (!name || !name->is_string()) {
            return make_error_json(id_json, LH_ERR_INVALID_ARG, "name is required");
        }
        const auto rc = engine->ensure_control_runtime().rename_device(name->as_string());
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, "{\"name\":" + ipc_json::escape_string(name->as_string()) + "}");
    }
#if LH_HAS_DESKTOP_HOST
    if (method == "devices.set_host_enabled") {
        const auto* enabled = params ? params->find("enabled") : nullptr;
        if (!enabled || !enabled->is_bool()) {
            return make_error_json(id_json, LH_ERR_INVALID_ARG, "enabled is required");
        }
        const auto rc = engine->ensure_control_runtime().set_host_enabled(enabled->as_bool());
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, enabled->as_bool() ? "{\"enabled\":true}" : "{\"enabled\":false}");
    }
#endif
    if (method == "devices.list") {
        std::string local_id;
        std::vector<control::DeviceInfo> list;
        const lh_error_t rc = engine->ensure_control_runtime().list_devices(local_id, list);
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        std::string arr = "[";
        for (std::size_t i = 0; i < list.size(); ++i) {
            const auto& d = list[i];
            if (i > 0u) arr.push_back(',');
            arr += "{\"id\":" + ipc_json::escape_string(d.id)
                + ",\"name\":" + ipc_json::escape_string(d.name)
                + ",\"platform\":" + ipc_json::escape_string(d.platform)
                + ",\"canHost\":" + std::string(d.can_host ? "true" : "false")
                + ",\"identityPubkeyHex\":" + ipc_json::escape_string(d.identity_pubkey_hex)
                + ",\"online\":" + std::string(d.online ? "true" : "false")
                + ",\"busy\":" + std::string(d.busy ? "true" : "false")
                + ",\"isSelf\":" + std::string(d.id == local_id ? "true" : "false")
                + ",\"lastSeenAtMs\":" + std::to_string(d.last_seen_at_ms) + "}";
        }
        arr.push_back(']');
        return make_result_json(id_json,
            "{\"localDeviceId\":" + ipc_json::escape_string(local_id) + ",\"devices\":" + arr + "}");
    }
    if (method == "relays.get_policy") {
        const std::string pol = engine->ensure_control_runtime().get_relay_policy();
        return make_result_json(id_json, "{\"policy\":" + ipc_json::escape_string(pol) + "}");
    }
    if (method == "relays.set_policy") {
        const auto* pol_v = params ? params->find("policy") : nullptr;
        if (!pol_v || !pol_v->is_string()) {
            return make_error_json(id_json, LH_ERR_INVALID_ARG, "missing policy");
        }
        const lh_error_t rc = engine->ensure_control_runtime().set_relay_policy(pol_v->as_string());
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, "{\"policy\":" + ipc_json::escape_string(pol_v->as_string()) + "}");
    }
    if (method == "devices.connect") {
        const auto* tid_v = params ? params->find("targetDeviceId") : nullptr;
        if (!tid_v || !tid_v->is_string()) {
            return make_error_json(id_json, LH_ERR_INVALID_ARG, "missing targetDeviceId");
        }
        const auto* prof_v = params->find("profile");
        const std::string prof = (prof_v && prof_v->is_string()) ? prof_v->as_string() : "office";
        std::uint16_t override_port = 0u;
        if (const auto* ov = params->find("p2pOverridePort"); ov && ov->is_int() && ov->as_int() > 0 && ov->as_int() <= 65535) {
            override_port = static_cast<std::uint16_t>(ov->as_int());
        }
        bool disable_p2p = false;
        if (const auto* dp = params->find("disableP2p"); dp && dp->is_bool()) {
            disable_p2p = dp->as_bool();
        }
        SessionMetrics m{};
        std::string err_code;
        const lh_error_t rc = engine->ensure_control_runtime().connect_device(
            tid_v->as_string(), prof, m, err_code, override_port, disable_p2p);
        if (rc != LH_OK) {
            return make_error_json(id_json, rc, err_code.empty() ? error_message_for_code(rc) : err_code);
        }
        return make_result_json(id_json, format_session_metrics_json(m));
    }
    if (method == "tofu.resolve") {
        const auto* tid_v = params ? params->find("targetDeviceId") : nullptr;
        const auto* acc_v = params ? params->find("accept") : nullptr;
        if (!tid_v || !tid_v->is_string() || !acc_v || !acc_v->is_bool()) {
            return make_error_json(id_json, LH_ERR_INVALID_ARG, "targetDeviceId and accept required");
        }
        const auto* pk_v = params->find("newPubkeyHex");
        const std::string pk = (pk_v && pk_v->is_string()) ? pk_v->as_string() : "";
        const lh_error_t rc = engine->ensure_control_runtime().resolve_tofu(tid_v->as_string(), acc_v->as_bool(), pk);
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json,
            "{\"resolved\":true,\"accepted\":" + std::string(acc_v->as_bool() ? "true" : "false") + "}");
    }
    if (method == "session.set_controls") {
        std::optional<std::string_view> prof;
        std::string prof_storage;
        std::optional<bool> rel;
        if (params) {
            if (const auto* v = params->find("profile"); v && v->is_string()) {
                prof_storage = v->as_string();
                prof = prof_storage;
            }
            if (const auto* v = params->find("relativeMouse"); v && v->is_bool()) rel = v->as_bool();
        }
        SessionMetrics m{};
        const lh_error_t rc = engine->ensure_control_runtime().set_session_controls(prof, rel, m);
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, format_session_metrics_json(m));
    }
    if (method == "session.request_keyframe") {
        const lh_error_t rc = engine->ensure_control_runtime().request_keyframe();
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, "{\"requested\":true}");
    }
    if (method == "session.send_clipboard") {
        const auto* text_v = params ? params->find("text") : nullptr;
        if (!text_v || !text_v->is_string()) {
            return make_error_json(id_json, LH_ERR_INVALID_ARG, "missing text");
        }
        bool sent = false;
        const lh_error_t rc = engine->ensure_control_runtime().send_clipboard_text(text_v->as_string(), sent);
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, sent ? "{\"sent\":true}" : "{\"sent\":false}");
    }
    if (method == "session.probe_p2p") {
        const auto* ip_v = params ? params->find("ip") : nullptr;
        const auto* port_v = params ? params->find("port") : nullptr;
        const std::string ip = (ip_v && ip_v->is_string()) ? ip_v->as_string() : "";
        const std::uint16_t port = (port_v && port_v->is_int() && port_v->as_int() > 0 && port_v->as_int() <= 65535)
            ? static_cast<std::uint16_t>(port_v->as_int()) : 0u;
        const lh_error_t rc = engine->ensure_control_runtime().probe_p2p(ip, port);
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, "{\"probed\":true}");
    }
    if (method == "host.start") {
        const lh_error_t rc = engine->ensure_control_runtime().start_hosting();
        if (rc != LH_OK) {
            return make_error_json(id_json, rc, rc == LH_ERR_UNSUPPORTED_ROLE ? "ERR_UNSUPPORTED_ROLE" : error_message_for_code(rc));
        }
        return make_result_json(id_json, "{\"hosting\":true}");
    }
    if (method == "input.reset") {
        (void)engine->ensure_control_runtime().reset_input_state();
        return make_result_json(id_json, "{\"reset\":true}");
    }
    if (method == "input.key" || method == "input.key_tap") {
        const bool tap = method == "input.key_tap";
        const auto* hid_v = params ? params->find("hidUsage") : nullptr;
        const auto* pressed_v = params ? params->find("pressed") : nullptr;
        if (!hid_v || !hid_v->is_int() || hid_v->as_int() < 1 || hid_v->as_int() > 65535
            || (tap ? pressed_v != nullptr : !pressed_v || !pressed_v->is_bool())) {
            return make_error_json(id_json, LH_ERR_INVALID_ARG, "invalid hidUsage or pressed");
        }
        std::uint8_t mod_mask = 0u;
        if (const auto* m_v = params->find("modifierMask")) {
            if (!m_v->is_int() || m_v->as_int() < 0 || m_v->as_int() > 255) {
                return make_error_json(id_json, LH_ERR_INVALID_ARG, "modifierMask must be 0..255");
            }
            mod_mask = static_cast<std::uint8_t>(m_v->as_int());
        }
        const auto hid = static_cast<std::uint16_t>(hid_v->as_int());
        auto& runtime = engine->ensure_control_runtime();
        const lh_error_t rc = tap ? runtime.send_key_tap(hid, mod_mask)
                                  : runtime.send_key_event(hid, pressed_v->as_bool(), mod_mask);
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, "{\"sent\":true}");
    }
    if (method == "input.ctrl_alt_del") {
        const lh_error_t rc = engine->ensure_control_runtime().send_ctrl_alt_del();
        if (rc != LH_OK) return make_error_json(id_json, rc, error_message_for_code(rc));
        return make_result_json(id_json, "{\"sent\":true}");
    }
    if (method == "session.disconnect") {
        (void)engine->ensure_control_runtime().disconnect_session();
        return make_result_json(id_json, "{\"disconnected\":true}");
    }
    return make_error_json(id_json, LH_ERR_INVALID_ARG, "unknown method");
}

}
