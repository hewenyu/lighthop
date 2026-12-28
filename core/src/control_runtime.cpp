#include "control_runtime.hpp"

#include "ipc_json.hpp"
#include "lighthop/crypto.hpp"
#include "lighthop/input_ledger.hpp"
#include "lighthop/platform.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <set>
#ifdef LH_X11
#include <unistd.h>
#endif

namespace lighthop {

namespace {

constexpr std::string_view kDeviceIdKey = "device.local_id";
constexpr std::string_view kRelayPolicyKey = "control.relay_policy";
constexpr std::string_view kDeviceSlot = "device.identity";
constexpr std::uint64_t kPeerTimeoutUs = 30'000'000;
constexpr std::uint64_t kInputHoldIntervalUs = 100'000;

std::uint64_t steady_now_us() noexcept {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

std::string extract_str(const ipc_json::Value* obj, std::string_view key) {
    if (obj == nullptr) return {};
    const auto* v = obj->find(key);
    return (v != nullptr && v->is_string()) ? v->as_string() : std::string{};
}

std::uint16_t extract_u16(const ipc_json::Value* obj, std::string_view key) {
    if (obj == nullptr) return 0u;
    const auto* v = obj->find(key);
    if (v == nullptr || !v->is_int()) return 0u;
    const auto n = v->as_int();
    if (n <= 0 || n > 65535) return 0u;
    return static_cast<std::uint16_t>(n);
}

bool parse_host_port(const std::string& addr, std::string& out_host, std::uint16_t& out_port) {
    const auto colon = addr.rfind(':');
    if (colon == std::string::npos || colon == 0u || colon + 1u >= addr.size()) return false;
    out_host = addr.substr(0u, colon);
    if (out_host.size() >= 2u && out_host.front() == '[' && out_host.back() == ']') {
        out_host = out_host.substr(1u, out_host.size() - 2u);
    }
    const int p = std::atoi(addr.substr(colon + 1u).c_str());
    if (p <= 0 || p > 65535) return false;
    out_port = static_cast<std::uint16_t>(p);
    return true;
}

std::string read_env(const char* name) {
#ifdef _MSC_VER
    char* val = nullptr;
    std::size_t len = 0;
    if (_dupenv_s(&val, &len, name) == 0 && val != nullptr) {
        std::string out(val);
        std::free(val);
        return out;
    }
    return {};
#else
    if (const char* v = std::getenv(name); v != nullptr && v[0] != '\0') {
        return std::string(v);
    }
    return {};
#endif
}

std::string default_device_name() {
    if (std::string h = read_env("HOSTNAME"); !h.empty()) return h;
    if (std::string c = read_env("COMPUTERNAME"); !c.empty()) return c;
#ifdef LH_X11
    char name[256]{};
    if (gethostname(name, sizeof(name) - 1) == 0 && name[0]) return name;
#endif
    return "Lighthop Device";
}

bool is_valid_relay_policy(std::string_view policy) noexcept {
    return policy == "p2p_only" || policy == "public_fallback" || policy == "private_relay";
}

void send_session_bye(
    control::ControlClient& client,
    std::string_view session_id,
    std::string_view peer_id,
    std::string_view reason = {}
) {
    std::string bye = "{\"type\":\"signal.bye\",\"session_id\":" + ipc_json::escape_string(session_id)
        + ",\"target_device_id\":" + ipc_json::escape_string(peer_id);
    if (!reason.empty()) {
        bye += ",\"reason\":" + ipc_json::escape_string(reason);
    }
    bye.push_back('}');
    (void)client.send_signal_json(bye);
}

bool is_loopback_ip(std::string_view ip) noexcept {
    return ip == "127.0.0.1" || ip == "::1" || ip.rfind("127.", 0) == 0;
}

bool is_link_local_ip(std::string_view ip) noexcept {
    return ip.rfind("169.254.", 0) == 0;
}

std::vector<stun::Endpoint> gather_p2p_candidates(
    transport::TransportSession& session,
    bool relay_udp_configured,
    bool disable_p2p,
    std::uint16_t override_port
) {
    std::vector<stun::Endpoint> out;
    if (disable_p2p) return out;
    const std::uint16_t effective_port = (override_port > 0u) ? override_port : session.local_udp_port();
    if (effective_port == 0u) return out;
    if (override_port > 0u) {
        out.push_back({"127.0.0.1", override_port, false});
        return out;
    }

    std::set<std::pair<std::string, std::uint16_t>> seen;
    auto push_unique = [&](const std::string& ip, std::uint16_t port) {
        if (ip.empty() || port == 0u) return;
        if (seen.emplace(ip, port).second) {
            out.push_back({ip, port, false});
        }
    };

    const auto locals = stun::enumerate_local_candidates(effective_port);
    for (const auto& ep : locals) {
        if (!ep.ip.empty() && ep.port > 0u && !is_loopback_ip(ep.ip) && !is_link_local_ip(ep.ip)) {
            push_unique(ep.ip, ep.port);
        }
    }
    if (relay_udp_configured) {
        stun::Endpoint mapped{};
        if (session.discover_stun_endpoint(mapped, 250) == LH_OK && !mapped.ip.empty() && mapped.port > 0u) {
            if (!is_loopback_ip(mapped.ip) && !is_link_local_ip(mapped.ip)) {
                push_unique(mapped.ip, mapped.port);
            }
        }
    }
    if (out.empty()) push_unique("127.0.0.1", effective_port);
    return out;
}

std::string candidates_to_json_array(const std::vector<stun::Endpoint>& cands) {
    std::string arr = "[";
    for (std::size_t i = 0; i < cands.size(); ++i) {
        if (i > 0u) arr.push_back(',');
        arr += "{\"ip\":" + ipc_json::escape_string(cands[i].ip)
            + ",\"port\":" + std::to_string(cands[i].port) + "}";
    }
    arr.push_back(']');
    return arr;
}

std::vector<stun::Endpoint> peer_candidates(const ipc_json::Value& doc) {
    std::vector<stun::Endpoint> peers;
    auto out_ip = extract_str(&doc, "udp_ip");
    if (out_ip.empty()) out_ip = extract_str(&doc, "ip");
    auto out_port = extract_u16(&doc, "udp_port");
    if (out_port == 0u) out_port = extract_u16(&doc, "port");
    if (!out_ip.empty() && out_port > 0u) peers.push_back({out_ip, out_port, false});

    const auto* arr = doc.find("candidates");
    if (arr != nullptr && arr->is_array()) {
        for (const auto& item : arr->as_array().items) {
            if (!item.is_object()) continue;
            const std::string ip = extract_str(&item, "ip");
            const std::uint16_t port = extract_u16(&item, "port");
            if (!ip.empty() && port > 0u) peers.push_back({ip, port, false});
        }
    }
    return peers;
}

std::vector<std::uint8_t> wrap_mux_payload(std::uint8_t inner_type, std::span<const std::uint8_t> body) {
    std::vector<std::uint8_t> buf;
    buf.reserve(1u + body.size());
    buf.push_back(inner_type);
    buf.insert(buf.end(), body.begin(), body.end());
    return buf;
}

}

std::string ControlRuntime::resolve_default_state_dir() {
    if (std::string env = read_env("LIGHTHOP_STATE_DIR"); !env.empty()) {
        return env;
    }
#ifdef _WIN32
    if (std::string appdata = read_env("LOCALAPPDATA"); !appdata.empty()) {
        return (std::filesystem::path(appdata) / "Lighthop").string();
    }
#elif defined(__APPLE__)
    if (std::string home = read_env("HOME"); !home.empty()) {
        return (std::filesystem::path(home) / "Library" / "Application Support" / "Lighthop").string();
    }
#else
    if (std::string xdg = read_env("XDG_STATE_HOME"); !xdg.empty()) {
        return (std::filesystem::path(xdg) / "lighthop").string();
    }
    if (std::string home = read_env("HOME"); !home.empty()) {
        return (std::filesystem::path(home) / ".local" / "state" / "lighthop").string();
    }
#endif
    return (std::filesystem::temp_directory_path() / ("lighthop-state-" + crypto::random_hex(4))).string();
}

std::string ControlRuntime::platform_name() {
#ifdef _WIN32
    return "windows";
#elif defined(__APPLE__)
#if defined(LH_CONTROLLER_ONLY) && LH_CONTROLLER_ONLY
    return "ios";
#else
    return "macos";
#endif
#elif defined(__ANDROID__)
    return "android";
#else
    return "linux";
#endif
}

ControlRuntime::ControlRuntime(std::function<void(std::string)> broadcast_fn, std::string initial_state_dir)
    : broadcast_fn_(std::move(broadcast_fn)),
      state_dir_(initial_state_dir.empty() ? resolve_default_state_dir() : std::move(initial_state_dir)),
      device_name_(default_device_name()) {
#if defined(LH_CONTROLLER_ONLY) && LH_CONTROLLER_ONLY
    can_host_ = false;
#endif
}

ControlRuntime::~ControlRuntime() {
    shutting_down_.store(true, std::memory_order_release);
    cancel_connect_.store(true, std::memory_order_release);
    cancel_offer_.store(true, std::memory_order_release);
    sig_cv_.notify_all();
    offers_cv_.notify_all();
    stop_active_session(true);
    std::shared_ptr<control::ControlClient> c;
    {
        std::lock_guard<std::mutex> lock(mu_);
        c = std::move(client_);
    }
    if (c) c->stop_presence_ws();
    join_host_offer_thread();
    stop_active_session(false);
    if (ticket_worker_.valid()) ticket_worker_.wait();
}

void ControlRuntime::join_host_offer_thread() {
    std::thread th;
    {
        std::unique_lock<std::mutex> lock(offers_mu_);
        offers_cv_.wait(lock, [this]() { return !offer_in_progress_.load(std::memory_order_acquire); });
        th = std::move(host_offer_thread_);
    }
    if (th.joinable()) th.join();
}

std::string ControlRuntime::next_seq() {
    return std::to_string(seq_.fetch_add(1u, std::memory_order_relaxed) + 1u);
}

void ControlRuntime::broadcast_event(std::string_view event_name, const std::string& fields_json) {
    if (!broadcast_fn_) return;
    std::string msg = "{\"v\":1,\"event\":" + ipc_json::escape_string(event_name)
        + ",\"seq\":" + ipc_json::escape_string(next_seq());
    if (!fields_json.empty()) {
        msg.push_back(',');
        msg.append(fields_json);
    }
    msg.push_back('}');
    broadcast_fn_(std::move(msg));
}

void ControlRuntime::broadcast_metrics_snapshot(const SessionMetrics& m) {
    const std::string fields = "\"active\":" + std::string(m.active ? "true" : "false")
        + ",\"role\":" + ipc_json::escape_string(m.role)
        + ",\"peerDeviceId\":" + ipc_json::escape_string(m.peer_device_id)
        + ",\"path\":" + ipc_json::escape_string(m.path)
        + ",\"rttMs\":" + std::to_string(m.rtt_ms)
        + ",\"fps\":" + std::to_string(m.fps)
        + ",\"bitrateKbps\":" + std::to_string(m.bitrate_kbps)
        + ",\"profile\":" + ipc_json::escape_string(m.profile)
        + ",\"relativeMouse\":" + std::string(m.relative_mouse ? "true" : "false");
    broadcast_event("session.metrics", fields);
}

void ControlRuntime::ensure_keystore_and_identity_locked() {
    if (!keystore_) {
        std::error_code ec;
        std::filesystem::create_directories(state_dir_, ec);
#if defined(__APPLE__)
        const bool use_keychain = (read_env("LIGHTHOP_DISABLE_OS_KEYCHAIN") != "1");
#else
        const bool use_keychain = false;
#endif
        keystore_ = std::make_shared<crypto::SealedFileKeyStore>(state_dir_, use_keychain);
    }
    if (!identity_loaded_) {
        const lh_error_t id_rc = keystore_->load_or_create_device_identity(kDeviceSlot, identity_);
        if (id_rc == LH_OK) {
            identity_loaded_ = true;
            identity_error_ = LH_OK;
        } else {
            identity_error_ = id_rc;
        }
        std::vector<std::uint8_t> raw_id;
        bool found = false;
        if (keystore_->load_secret_blob(kDeviceIdKey, raw_id, found) == LH_OK && found && !raw_id.empty()) {
            device_id_.assign(raw_id.begin(), raw_id.end());
        } else {
            device_id_ = "dev-" + crypto::random_hex(6);
            (void)keystore_->save_secret_blob(
                kDeviceIdKey,
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(device_id_.data()), device_id_.size()));
        }
        std::vector<std::uint8_t> raw_pol;
        found = false;
        if (keystore_->load_secret_blob(kRelayPolicyKey, raw_pol, found) == LH_OK && found && !raw_pol.empty()) {
            const std::string p(raw_pol.begin(), raw_pol.end());
            if (is_valid_relay_policy(p)) relay_policy_ = p;
        }
    }
    if (!client_) {
        client_ = std::make_shared<control::ControlClient>(keystore_);
        setup_signal_handlers();
    }
}

void ControlRuntime::setup_signal_handlers() {
    client_->set_on_signal([this](const control::SignalEvent& ev) {
        handle_signal_event(ev);
    });
    client_->set_on_revoked([this](const std::string& reason) {
        cancel_offer_.store(true, std::memory_order_release);
        offers_cv_.notify_all();
        stop_active_session(false);
        broadcast_event("auth.revoked", "\"reason\":" + ipc_json::escape_string(reason));
    });
    client_->set_on_reconnected([this]() {
        std::string dev_id;
        {
            std::lock_guard<std::mutex> lock(mu_);
            dev_id = device_id_;
        }
        if (!dev_id.empty()) {
            broadcast_event("presence.updated",
                "\"deviceId\":" + ipc_json::escape_string(dev_id) + ",\"online\":true,\"busy\":false");
        }
    });
}

lh_error_t ControlRuntime::configure_server(const ControlRuntimeConfig& cfg, RuntimeStatus& out_status) {
    std::unique_lock auth_lock(auth_mu_);
    out_status = {};
    net::TlsOptions tls{};
    tls.allow_insecure_http = cfg.allow_insecure_http;
    tls.ca_cert_pem = cfg.ca_cert_pem;
    net::ParsedUrl parsed{};
    if (!net::parse_url(cfg.server_url, parsed)) return LH_ERR_INVALID_ARG;
    if (parsed.scheme != "https" && !(parsed.scheme == "http" && cfg.allow_insecure_http)) {
        return LH_ERR_AUTH_FAILED;
    }

    std::shared_ptr<control::ControlClient> old_client;
    std::future<void> old_ticket_worker;
    bool state_dir_changed = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (client_ && client_->is_logged_in()) return LH_ERR_INVALID_STATE;
        if (!cfg.state_dir.empty() && cfg.state_dir != state_dir_) {
            old_client = std::move(client_);
            state_dir_changed = true;
        }
    }
    if (state_dir_changed) {
        cancel_offer_.store(true, std::memory_order_release);
        offers_cv_.notify_all();
        {
            std::lock_guard<std::mutex> slock(session_mu_);
            session_gen_.fetch_add(1u);
            old_ticket_worker = std::move(ticket_worker_);
        }
        // Release auth_mu_ before waiting so an in-flight ticket renewal can finish without deadlocking.
        auth_lock.unlock();
        if (old_client) old_client->stop_presence_ws();
        join_host_offer_thread();
        if (old_ticket_worker.valid()) old_ticket_worker.wait();
        auth_lock.lock();
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (client_ && client_->is_logged_in()) return LH_ERR_INVALID_STATE;
    if (state_dir_changed) {
        client_.reset();
        keystore_.reset();
        identity_loaded_ = false;
        identity_error_ = LH_OK;
        device_id_.clear();
        state_dir_ = cfg.state_dir;
    }
    desktop_ = cfg.desktop;
    if (!cfg.device_name.empty()) device_name_ = cfg.device_name;
#if defined(LH_CONTROLLER_ONLY) && LH_CONTROLLER_ONLY
    can_host_ = false;
#else
    can_host_ = cfg.can_host.value_or(cfg.desktop);
#endif
    ensure_keystore_and_identity_locked();
    if (!identity_loaded_) return identity_error_ != LH_OK ? identity_error_ : LH_ERR_CRYPTO;
    const lh_error_t rc = client_->configure_server(cfg.server_url, tls);
    if (rc != LH_OK) return rc;
    server_url_ = client_->server_url();
    tls_ = tls;

    read_status_locked(out_status);
    return LH_OK;
}

lh_error_t ControlRuntime::auth_register(std::string_view username, std::string_view password, RuntimeStatus& out_status) {
    std::lock_guard auth_lock(auth_mu_);
    std::string url;
    net::TlsOptions tls;
    {
        std::lock_guard<std::mutex> lock(mu_);
        ensure_keystore_and_identity_locked();
        if (server_url_.empty()) return LH_ERR_INVALID_STATE;
        url = server_url_ + "/api/v1/auth/register";
        tls = tls_;
    }
    auto http = net::create_default_http_client();
    std::string body = "{\"username\":" + ipc_json::escape_string(username)
        + ",\"password\":" + ipc_json::escape_string(password) + "}";
    net::HttpResponse resp{};
    const lh_error_t rc = http->request("POST", url, {{"Content-Type", "application/json"}}, body, tls, resp);
    crypto::secure_zero(body);
    if (rc != LH_OK) return rc;
    if (resp.status == 409) return LH_ERR_INVALID_STATE;
    if (resp.status != 200 && resp.status != 201) return LH_ERR_AUTH_FAILED;
    return login(username, password, out_status);
}

lh_error_t ControlRuntime::auth_login(std::string_view username, std::string_view password, RuntimeStatus& out_status) {
    std::lock_guard auth_lock(auth_mu_);
    return login(username, password, out_status);
}

lh_error_t ControlRuntime::login(std::string_view username, std::string_view password, RuntimeStatus& out_status) {
    out_status = {};
    std::shared_ptr<control::ControlClient> c;
    DeviceSnapshot snap{};
    {
        std::lock_guard<std::mutex> lock(mu_);
        ensure_keystore_and_identity_locked();
        if (server_url_.empty() || !client_ || !identity_loaded_) return LH_ERR_INVALID_STATE;
        c = client_;
        snap = {device_id_, device_name_, can_host_, identity_};
    }
    lh_error_t rc = c->login(username, password);
    if (rc != LH_OK) return rc;
    rc = c->register_device(snap.device_id, snap.device_name, platform_name(), snap.can_host, snap.identity);
    if (rc == LH_OK) rc = c->start_presence_ws(snap.device_id, snap.identity);
    if (rc != LH_OK) {
        (void)c->logout();
        return rc;
    }
    std::lock_guard lock(mu_);
    read_status_locked(out_status);
    return LH_OK;
}

lh_error_t ControlRuntime::auth_status(RuntimeStatus& out_status) {
    std::lock_guard auth_lock(auth_mu_);
    std::shared_ptr<control::ControlClient> restore;
    DeviceSnapshot snap{};
    {
        std::lock_guard lock(mu_);
        ensure_keystore_and_identity_locked();
        if (client_ && identity_loaded_ && !client_->is_logged_in() && !server_url_.empty()) {
            restore = client_;
            snap = {device_id_, device_name_, can_host_, identity_};
        }
    }
    if (restore && restore->restore_session() == LH_OK) {
        if (restore->register_device(snap.device_id, snap.device_name, platform_name(), snap.can_host, snap.identity) != LH_OK ||
            restore->start_presence_ws(snap.device_id, snap.identity) != LH_OK) {
            (void)restore->logout();
        }
    }
    std::lock_guard lock(mu_);
    read_status_locked(out_status);
    return LH_OK;
}

void ControlRuntime::read_status_locked(RuntimeStatus& out_status) {
    out_status = {};
    net::ParsedUrl parsed{};
    const bool has_url = !server_url_.empty() && net::parse_url(server_url_, parsed);
    out_status.configured = has_url;
    out_status.insecure_http = has_url && (parsed.scheme == "http");
    out_status.server_url = server_url_;
    out_status.logged_in = client_ && client_->is_logged_in();
    out_status.user_id = client_ ? client_->current_user_id() : std::string{};
    out_status.username = client_ ? client_->current_username() : std::string{};
    out_status.device_id = device_id_;
    out_status.device_name = device_name_;
    out_status.can_host = can_host_;
    out_status.relay_policy = relay_policy_;
}

lh_error_t ControlRuntime::auth_logout() {
    std::lock_guard auth_lock(auth_mu_);
    request_cancel_connect();
    stop_active_session(true);
    std::shared_ptr<control::ControlClient> c;
    {
        std::lock_guard lock(mu_);
        c = client_;
    }
    if (c) (void)c->logout();
    join_host_offer_thread();
    stop_active_session(false);
    return LH_OK;
}

lh_error_t ControlRuntime::rename_device(std::string name) {
    if (name.empty() || name.size() > 80 || name.find_first_not_of(" \r\n\t") == std::string::npos) {
        return LH_ERR_INVALID_ARG;
    }
    std::lock_guard auth_lock(auth_mu_);
    std::shared_ptr<control::ControlClient> c;
    DeviceSnapshot snap{};
    {
        std::lock_guard lock(mu_);
        if (!client_ || !client_->is_logged_in()) return LH_ERR_AUTH_FAILED;
        c = client_;
        snap = {device_id_, device_name_, can_host_, identity_};
    }
    const auto rc = c->register_device(snap.device_id, name, platform_name(), snap.can_host, snap.identity);
    if (rc == LH_OK) {
        std::lock_guard lock(mu_);
        device_name_ = std::move(name);
    }
    return rc;
}

#if LH_HAS_DESKTOP_HOST
lh_error_t ControlRuntime::set_host_enabled(bool enabled) {
    std::lock_guard auth_lock(auth_mu_);
    if (current_metrics().role == "controller") return LH_ERR_HOST_BUSY;
    std::shared_ptr<control::ControlClient> c;
    DeviceSnapshot snap{};
    bool already_enabled = false;
    {
        std::lock_guard lock(mu_);
        if (!client_ || !client_->is_logged_in()) return LH_ERR_AUTH_FAILED;
        if (!desktop_) return LH_ERR_UNSUPPORTED_ROLE;
        if (enabled && (!platform::create_platform_screen_capturer()->check_permissions().screen_capture_ok ||
                        !platform::create_platform_input_injector()->check_permissions().accessibility_ok)) {
            return LH_ERR_PERMISSION_DENIED;
        }
        c = client_;
        already_enabled = (enabled && can_host_);
        if (!enabled) can_host_ = false;
        snap = {device_id_, device_name_, enabled, identity_};
    }
    if (already_enabled) {
        // Idempotent enable must not tear down an active host session or presence WS.
        if (c->ws_connected()) return LH_OK;
        return c->start_presence_ws(snap.device_id, snap.identity);
    }
    if (!enabled) {
        cancel_offer_.store(true, std::memory_order_release);
        offers_cv_.notify_all();
        stop_active_session(true);
        join_host_offer_thread();
    }
    auto rc = c->register_device(snap.device_id, snap.device_name, platform_name(), enabled, snap.identity);
    if (rc != LH_OK) return rc;
    if (!c->ws_connected()) {
        rc = c->start_presence_ws(snap.device_id, snap.identity);
        if (rc != LH_OK) return rc;
    }
    std::lock_guard lock(mu_);
    can_host_ = enabled;
    return LH_OK;
}
#endif

lh_error_t ControlRuntime::refresh_devices_with_snapshot(
    control::ControlClient& client,
    const DeviceSnapshot& snap,
    std::vector<control::DeviceInfo>& devices
) {
    const auto rc = client.list_devices(devices);
    if (rc != LH_OK) return rc;
    const auto self = std::find_if(devices.begin(), devices.end(), [&snap](const auto& device) {
        return device.id == snap.device_id;
    });
    if (!snap.can_host && self != devices.end() && self->can_host) {
        const auto updated = client.register_device(snap.device_id, snap.device_name, platform_name(), false, snap.identity);
        if (updated != LH_OK) return updated;
    } else if (self != devices.end() && self->online && client.ws_connected()) {
        return LH_OK;
    }
    const auto connected = client.start_presence_ws(snap.device_id, snap.identity);
    if (connected != LH_OK) return connected;
    return client.list_devices(devices);
}

lh_error_t ControlRuntime::list_devices(std::string& out_local_device_id, std::vector<control::DeviceInfo>& out_devices) {
    std::lock_guard auth_lock(auth_mu_);
    std::shared_ptr<control::ControlClient> c;
    DeviceSnapshot snap{};
    {
        std::lock_guard<std::mutex> lock(mu_);
        ensure_keystore_and_identity_locked();
        if (!client_ || !client_->is_logged_in()) return LH_ERR_AUTH_FAILED;
        c = client_;
        snap = {device_id_, device_name_, can_host_, identity_};
        out_local_device_id = snap.device_id;
    }
    return refresh_devices_with_snapshot(*c, snap, out_devices);
}

std::string ControlRuntime::get_relay_policy() const {
    std::lock_guard<std::mutex> lock(mu_);
    return relay_policy_;
}

lh_error_t ControlRuntime::set_relay_policy(std::string_view policy) {
    if (!is_valid_relay_policy(policy)) return LH_ERR_INVALID_ARG;
    std::lock_guard<std::mutex> lock(mu_);
    ensure_keystore_and_identity_locked();
    relay_policy_.assign(policy);
    return keystore_->save_secret_blob(
        kRelayPolicyKey,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(relay_policy_.data()), relay_policy_.size()));
}

void ControlRuntime::handle_signal_event(const control::SignalEvent& ev) {
    if (ev.type == "presence.update" || ev.type == "presence.updated") {
        broadcast_event("presence.updated",
            "\"deviceId\":" + ipc_json::escape_string(ev.device_id)
            + ",\"online\":" + (ev.online ? "true" : "false")
            + ",\"busy\":" + (ev.busy ? "true" : "false"));
        return;
    }
    if (ev.type == "signal.connect") {
        if (shutting_down_.load(std::memory_order_acquire)) return;
        std::shared_ptr<control::ControlClient> c;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (!client_ || !client_->is_logged_in() || !can_host_) return;
            c = client_;
        }
        {
            std::lock_guard<std::mutex> slock(sig_mu_);
            if (!pending_connecting_sid_.empty()) {
                const std::string rej = "{\"type\":\"signal.reject\",\"session_id\":" + ipc_json::escape_string(ev.session_id)
                    + ",\"target_device_id\":" + ipc_json::escape_string(ev.from_device_id)
                    + ",\"code\":\"ERR_HOST_BUSY\",\"message\":\"controller connecting\"}";
                (void)c->send_signal_json(rej);
                return;
            }
        }
        std::thread previous;
        {
            std::unique_lock<std::mutex> lock(offers_mu_);
            if (offer_in_progress_.load(std::memory_order_acquire)
                && cancel_offer_.load(std::memory_order_acquire)) {
                offers_cv_.wait_for(lock, std::chrono::milliseconds(1500), [this]() {
                    return !offer_in_progress_.load(std::memory_order_acquire)
                        || shutting_down_.load(std::memory_order_acquire);
                });
            }
            if (shutting_down_.load(std::memory_order_acquire)) {
                return;
            }
            if (offer_in_progress_.exchange(true, std::memory_order_acq_rel)) {
                lock.unlock();
                const std::string rej = "{\"type\":\"signal.reject\",\"session_id\":" + ipc_json::escape_string(ev.session_id)
                    + ",\"target_device_id\":" + ipc_json::escape_string(ev.from_device_id)
                    + ",\"code\":\"ERR_HOST_BUSY\",\"message\":\"host busy\"}";
                (void)c->send_signal_json(rej);
                return;
            }
            cancel_offer_.store(false, std::memory_order_release);
            pending_offer_sid_ = ev.session_id;
            pending_offer_peer_ = ev.from_device_id;
            previous = std::move(host_offer_thread_);
            host_offer_thread_ = std::thread([this, ev]() {
                std::shared_ptr<control::ControlClient> bye_client;
                std::string bye_reason;
                handle_incoming_offer(ev, bye_client, bye_reason);
                {
                    std::lock_guard<std::mutex> olock(offers_mu_);
                    if (pending_offer_sid_ == ev.session_id) {
                        pending_offer_sid_.clear();
                        pending_offer_peer_.clear();
                    }
                    offer_in_progress_.store(false, std::memory_order_release);
                }
                offers_cv_.notify_all();
                if (bye_client && !shutting_down_.load(std::memory_order_acquire)) {
                    notify_session_bye(*bye_client, ev.session_id, ev.from_device_id, bye_reason);
                }
            });
        }
        if (previous.joinable()) previous.join();
        return;
    }
    if (ev.type == "signal.accept" || ev.type == "signal.reject" || ev.type == "signal.error") {
        std::lock_guard<std::mutex> lock(sig_mu_);
        if (pending_connecting_sid_.empty() || ev.session_id.empty() || ev.session_id != pending_connecting_sid_) {
            return;
        }
        if (!pending_connecting_peer_.empty() && !ev.from_device_id.empty()
            && ev.from_device_id != pending_connecting_peer_) {
            return;
        }
        if (ev.type == "signal.accept") {
            pending_answer_.ready = true;
            pending_answer_.session_id = ev.session_id;
            pending_answer_.peer_device_id = ev.from_device_id;
            pending_answer_.peer_pubkey_hex = ev.from_pubkey_hex;
            pending_answer_.payload = ev.payload;
            pending_answer_.error_code.clear();
        } else {
            pending_answer_.ready = true;
            pending_answer_.session_id = ev.session_id;
            pending_answer_.error_code = ev.code.empty() ? "ERR_REJECTED" : ev.code;
            pending_answer_.error_message = ev.message;
        }
        sig_cv_.notify_all();
        return;
    }
    if (ev.type == "signal.candidate") {
        const auto doc = ipc_json::parse(ev.payload);
        if (!doc.has_value() || !doc->is_object()) return;
        auto peers = peer_candidates(*doc);
        if (peers.empty()) return;
        std::shared_ptr<transport::TransportSession> t;
        {
            std::lock_guard<std::mutex> lock(session_mu_);
            if (!active_session_id_hex_.empty() && ev.session_id == active_session_id_hex_
                && (ev.from_device_id.empty() || metrics_.peer_device_id.empty()
                    || ev.from_device_id == metrics_.peer_device_id)) {
                t = active_transport_;
            }
        }
        if (t && t->active_path() != transport::PathKind::P2P) {
            t->add_p2p_candidates(std::move(peers));
            (void)t->send_path_challenge(transport::PathKind::P2P);
        }
        return;
    }
    if (ev.type == "signal.bye") {
        const bool peer_reconnected = (ev.reason == "peer_reconnected");
        if (!ev.session_id.empty() && !peer_reconnected) {
            std::lock_guard<std::mutex> lock(offers_mu_);
            if (pending_offer_sid_ == ev.session_id
                && (ev.from_device_id.empty() || pending_offer_peer_.empty()
                    || ev.from_device_id == pending_offer_peer_)) {
                cancel_offer_.store(true, std::memory_order_release);
            }
        }
        if (!ev.session_id.empty() && !peer_reconnected) {
            std::lock_guard<std::mutex> lock(sig_mu_);
            if (!pending_connecting_sid_.empty() && ev.session_id == pending_connecting_sid_
                && (ev.from_device_id.empty() || pending_connecting_peer_.empty()
                    || ev.from_device_id == pending_connecting_peer_)) {
                pending_connecting_bye_ = true;
                pending_connecting_bye_reason_ = ev.reason;
                pending_answer_.ready = true;
                pending_answer_.session_id = ev.session_id;
                if (ev.reason == "handshake_timeout") {
                    pending_answer_.error_code = "ERR_TIMEOUT";
                    pending_answer_.error_message = "handshake timed out";
                } else if (ev.reason.empty() || ev.reason == "peer_disconnected") {
                    pending_answer_.error_code = "ERR_PEER_DISCONNECTED";
                    pending_answer_.error_message = "peer ended session";
                } else {
                    pending_answer_.error_code = ev.reason;
                    pending_answer_.error_message = "peer ended session";
                }
                cancel_connect_.store(true, std::memory_order_release);
                sig_cv_.notify_all();
            }
        }
        bool should_stop = false;
        {
            std::lock_guard<std::mutex> lock(session_mu_);
            const bool active_match = !active_session_id_hex_.empty() && ev.session_id == active_session_id_hex_
                && (ev.from_device_id.empty() || metrics_.peer_device_id.empty()
                    || ev.from_device_id == metrics_.peer_device_id);
            if (active_match) {
                // Keep an established E2EE data-plane session alive when the control WS merely reconnected.
                if (peer_reconnected && active_transport_) {
                    return;
                }
                should_stop = true;
            } else if (!ev.session_id.empty() && !peer_reconnected) {
                if (early_bye_sids_.size() >= 64u) early_bye_sids_.erase(early_bye_sids_.begin());
                early_bye_sids_.push_back(ev.session_id);
            }
        }
        if (should_stop) {
            stop_active_session(false, ev.session_id, false);
        }
    }
}

void ControlRuntime::configure_private_ticket(
    transport::TransportConfig& cfg,
    const std::shared_ptr<control::ControlClient>& client,
    const std::string& relay_id,
    const e2ee::SessionContext& context,
    std::uint64_t generation
) {
    if (!cfg.relay.private_mode || relay_id.empty()) return;
    const bool host = cfg.role == e2ee::Role::Host;
    const auto issue = [client, relay_id, host, sid = crypto::bytes_to_hex(context.session_id),
                        caller = host ? context.host_device_id : context.controller_device_id,
                        peer = host ? context.controller_device_id : context.host_device_id]() -> transport::RelayTicket {
        control::RelayTicket ticket{};
        if (client->issue_relay_ticket(relay_id, sid, caller, peer, host ? "host" : "controller", ticket) != LH_OK
            || ticket.relay_id != relay_id) return {};
        return {std::move(ticket.ticket), ticket.exp_ms};
    };
    cfg.relay.ticket = issue();
    cfg.relay.renew_ticket = [this, generation, issue]() -> std::future<transport::RelayTicket> {
        std::lock_guard lock(session_mu_);
        if (session_gen_.load() != generation) return {};
        if (ticket_worker_.valid() && ticket_worker_.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return {};
        std::packaged_task<transport::RelayTicket()> task([this, generation, issue]() {
            std::lock_guard auth_lock(auth_mu_);
            return session_gen_.load() == generation ? issue() : transport::RelayTicket{};
        });
        auto result = task.get_future();
        ticket_worker_ = std::async(std::launch::async, std::move(task));
        return result;
    };
}

void ControlRuntime::notify_session_bye(
    control::ControlClient& client,
    std::string_view session_id,
    std::string_view peer_id,
    std::string_view reason
) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        last_bye_peer_.assign(peer_id);
        last_bye_at_ = std::chrono::steady_clock::now();
    }
    send_session_bye(client, session_id, peer_id, reason);
}

void ControlRuntime::handle_incoming_offer(
    const control::SignalEvent& ev,
    std::shared_ptr<control::ControlClient>& bye_client,
    std::string& bye_reason
) {
    bye_client.reset();
    bye_reason.clear();
#if defined(LH_CONTROLLER_ONLY) && LH_CONTROLLER_ONLY
    (void)ev;
    return;
#else
    if (shutting_down_.load(std::memory_order_acquire)) return;
    std::string uid, server_url, local_dev_id;
    net::TlsOptions tls_copy{};
    const auto generation = session_gen_.load();
    bool desktop = false;
    crypto::Ed25519KeyPair id_copy;
    std::shared_ptr<control::ControlClient> c;
    std::shared_ptr<crypto::IKeyStore> ks;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!client_ || !client_->is_logged_in() || !can_host_) return;
        uid = client_->current_user_id();
        server_url = server_url_;
        local_dev_id = device_id_;
        desktop = desktop_;
        id_copy = identity_;
        tls_copy = tls_;
        c = client_;
        ks = keystore_;
    }

    {
        std::lock_guard<std::mutex> lock(session_mu_);
        if (active_transport_) {
            const std::string rej = "{\"type\":\"signal.reject\",\"session_id\":" + ipc_json::escape_string(ev.session_id)
                + ",\"target_device_id\":" + ipc_json::escape_string(ev.from_device_id)
                + ",\"code\":\"ERR_HOST_BUSY\",\"message\":\"host busy\"}";
            (void)c->send_signal_json(rej);
            return;
        }
    }

    const auto offer_doc = ipc_json::parse(ev.payload);
    if (!offer_doc.has_value() || !offer_doc->is_object()) return;
    const auto ctrl_cands = peer_candidates(*offer_doc);
    const std::string profile = extract_str(&(*offer_doc), "profile");
    const std::string relay_id = extract_str(&(*offer_doc), "relay_id");

    std::vector<std::uint8_t> sid_vec;
    std::vector<std::uint8_t> ctrl_pk_vec;
    if (!crypto::hex_to_bytes(ev.session_id, sid_vec) || sid_vec.size() != 16u) return;
    if (!crypto::hex_to_bytes(ev.from_pubkey_hex, ctrl_pk_vec) || ctrl_pk_vec.size() != crypto::kEd25519PublicKeyBytes) return;

    std::array<std::uint8_t, 16> sid{};
    std::array<std::uint8_t, crypto::kEd25519PublicKeyBytes> ctrl_pk{};
    std::copy(sid_vec.begin(), sid_vec.end(), sid.begin());
    std::copy(ctrl_pk_vec.begin(), ctrl_pk_vec.end(), ctrl_pk.begin());

    if (!ks) return;
    crypto::TofuResult tofu{};
    const lh_error_t tofu_rc = ks->check_or_pin_peer(server_url, ev.from_device_id, ctrl_pk, tofu);
    if (tofu_rc == LH_ERR_PEER_KEY_MISMATCH || tofu.status == crypto::TofuStatus::Mismatch) {
        const std::string expected_hex = crypto::bytes_to_hex(tofu.existing_pk);
        const std::string received_hex = crypto::bytes_to_hex(tofu.received_pk);
        {
            std::lock_guard<std::mutex> lock(mu_);
            pending_tofu_device_id_ = ev.from_device_id;
            pending_tofu_received_hex_ = received_hex;
        }
        const std::string rej = "{\"type\":\"signal.reject\",\"session_id\":" + ipc_json::escape_string(ev.session_id)
            + ",\"target_device_id\":" + ipc_json::escape_string(ev.from_device_id)
            + ",\"code\":\"ERR_PEER_KEY_MISMATCH\",\"message\":\"controller key mismatch\"}";
        (void)c->send_signal_json(rej);
        broadcast_event("session.tofu_mismatch",
            "\"targetDeviceId\":" + ipc_json::escape_string(ev.from_device_id)
            + ",\"expectedPubkeyHex\":" + ipc_json::escape_string(expected_hex)
            + ",\"receivedPubkeyHex\":" + ipc_json::escape_string(received_hex));
        return;
    }
    if (tofu_rc != LH_OK) return;

    e2ee::SessionContext sctx{sid, uid, ev.from_device_id, local_dev_id, server_url};
    e2ee::HostSessionAuthorizer authorizer;
    authorizer.preauthorize(sctx, ctrl_pk);

    transport::TransportConfig tcfg{};
    tcfg.role = e2ee::Role::Host;
    tcfg.ping_interval = std::chrono::milliseconds(100);
    tcfg.path_timeout = std::chrono::milliseconds(400);
    // Resolve relay endpoints strictly from the control server allowlist; ignore URLs in peer signal payloads.
    if (!relay_id.empty()) {
        std::vector<control::RelayEntry> relays;
        std::string pub_hex;
        if (c->list_relays(relays, pub_hex) == LH_OK) {
            for (const auto& r : relays) {
                if (!r.enabled || r.id != relay_id) continue;
                std::string rhost;
                std::uint16_t rport = 0;
                (void)parse_host_port(r.udp_addr, rhost, rport);
                const bool is_priv = (r.mode == "private");
                net::TlsOptions wtls{};
                wtls.ca_cert_pem = tls_copy.ca_cert_pem;
                wtls.allow_insecure_http = tls_copy.allow_insecure_http;
                wtls.timeout_ms = tls_copy.timeout_ms;
                tcfg.relay = {true, is_priv, rhost, rport, r.wss_url, wtls, {}, {}};
                configure_private_ticket(tcfg, c, r.id, sctx, generation);
                break;
            }
        }
    }

    auto host_t = std::make_shared<transport::TransportSession>(
        tcfg, std::make_unique<e2ee::E2eeSession>(e2ee::Role::Host, sctx, id_copy));
    if (host_t->open_udp() != LH_OK) return;
    const bool relay_udp_cfg = tcfg.relay.enabled && !tcfg.relay.udp_host.empty() && tcfg.relay.udp_port > 0u;
    bool udp_relay_ok = false;
    if (relay_udp_cfg) {
        udp_relay_ok = (host_t->prewarm_udp_relay() == LH_OK);
    }
    if (tcfg.relay.enabled && !udp_relay_ok && !tcfg.relay.wss_url.empty()) {
        (void)host_t->prewarm_wss_relay();
    }
    if (!ctrl_cands.empty()) {
        host_t->add_p2p_candidates(ctrl_cands);
    }

    const auto cands = gather_p2p_candidates(*host_t, relay_udp_cfg, false, 0u);
    const std::string primary_ip = cands.empty() ? "127.0.0.1" : cands.front().ip;
    const std::uint16_t primary_port = cands.empty() ? host_t->local_udp_port() : cands.front().port;
    const std::string ans_payload = "{\"udp_ip\":" + ipc_json::escape_string(primary_ip)
        + ",\"udp_port\":" + std::to_string(primary_port)
        + ",\"key_tap\":true"
        + ",\"candidates\":" + candidates_to_json_array(cands) + "}";
    const std::string accept_msg = "{\"type\":\"signal.accept\",\"session_id\":" + ipc_json::escape_string(ev.session_id)
        + ",\"target_device_id\":" + ipc_json::escape_string(ev.from_device_id)
        + ",\"payload\":" + ipc_json::escape_string(ans_payload) + "}";
    if (c->send_signal_json(accept_msg) != LH_OK) return;

    if (cancel_offer_.load(std::memory_order_acquire) || shutting_down_.load(std::memory_order_acquire)) {
        host_t->close();
        return;
    }
    const lh_error_t hrc = host_t->perform_handshake_host(authorizer, 3500, &cancel_offer_);
    if (hrc != LH_OK ||
        !start_session_pump(host_t, "host", ev.from_device_id, generation, ev.session_id, profile, desktop)) {
        const bool was_cancelled = cancel_offer_.exchange(true, std::memory_order_acq_rel);
        host_t->close();
        if (!was_cancelled && !shutting_down_.load(std::memory_order_acquire)) {
            bye_client = c;
            if (hrc == LH_ERR_TIMEOUT) bye_reason = "handshake_timeout";
        }
    }
#endif
}

void ControlRuntime::reset_mux_state() {
    std::lock_guard<std::mutex> lock(mux_mu_);
    mux_ = mux::PriorityMux{};
    pending_click_abs_ = {};
    ctrl_held_keys_.clear();
    ctrl_held_buttons_ = 0;
}

void ControlRuntime::flush_mux_tx(transport::TransportSession& session, std::size_t max_pkts) {
    const std::uint64_t now_ms = steady_now_us() / 1000u;
    for (std::size_t i = 0; i < max_pkts; ++i) {
        std::optional<mux::OutgoingPacket> pkt;
        {
            std::lock_guard<std::mutex> lock(mux_mu_);
            pkt = mux_.poll_tx(now_ms);
        }
        if (!pkt.has_value()) break;
        (void)session.send_app_data(e2ee::kInnerMuxFrame, pkt->bytes);
    }
}

lh_error_t ControlRuntime::send_mux_control(
    const std::shared_ptr<transport::TransportSession>& session,
    std::uint8_t inner_type,
    std::span<const std::uint8_t> body,
    bool is_controller_input
) {
    if (!session) return LH_ERR_INVALID_STATE;
    const std::uint64_t now_ms = steady_now_us() / 1000u;
    bool queued = true;
    {
        std::lock_guard<std::mutex> lock(mux_mu_);
        if (inner_type == e2ee::kInnerPointer) {
            input::PointerEvent ev{};
            if (!input::decode_pointer(body.data(), body.size(), ev) || !ev.valid()) {
                return LH_ERR_INVALID_ARG;
            }
            if (ev.action == LH_POINTER_ABSOLUTE) {
                pending_click_abs_ = {true, static_cast<std::uint16_t>(ev.x), static_cast<std::uint16_t>(ev.y)};
                mux_.queue_motion({0, 0, 0, 0, static_cast<std::uint16_t>(ev.x), static_cast<std::uint16_t>(ev.y), true});
            } else if (ev.action == LH_POINTER_RELATIVE) {
                pending_click_abs_.has = false;
                mux_.queue_motion({ev.x, ev.y, 0, 0, 0, 0, false});
            } else if (ev.action == LH_POINTER_SCROLL) {
                mux_.queue_motion({0, 0, ev.x, ev.y, 0, 0, false});
            } else {
                if (is_controller_input) {
                    if (ev.action == LH_POINTER_BUTTON_DOWN) ctrl_held_buttons_ |= static_cast<std::uint8_t>(ev.x);
                    else if (ev.action == LH_POINTER_BUTTON_UP) ctrl_held_buttons_ &= static_cast<std::uint8_t>(~ev.x);
                }
                if (pending_click_abs_.has && (ev.action == LH_POINTER_BUTTON_DOWN || ev.action == LH_POINTER_BUTTON_UP)) {
                    const auto abs_ev = input::encode_pointer({LH_POINTER_ABSOLUTE, pending_click_abs_.x, pending_click_abs_.y});
                    const auto abs_wrapped = wrap_mux_payload(e2ee::kInnerPointer, abs_ev);
                    (void)mux_.send_reliable(mux::Lane::ControlInput, abs_wrapped, now_ms);
                    pending_click_abs_.has = false;
                }
                const auto wrapped = wrap_mux_payload(inner_type, body);
                queued = mux_.send_reliable(mux::Lane::ControlInput, wrapped, now_ms);
            }
        } else {
            if (is_controller_input) {
                if (inner_type == e2ee::kInnerInputReset) {
                    ctrl_held_keys_.clear();
                    ctrl_held_buttons_ = 0;
                } else if (inner_type == e2ee::kInnerKeyEvent) {
                    input::KeyEvent kev{};
                    if (input::decode_key_event(body.data(), body.size(), kev)) {
                        if (kev.pressed) ctrl_held_keys_.insert(kev.hid_usage);
                        else ctrl_held_keys_.erase(kev.hid_usage);
                    }
                }
            }
            const auto wrapped = wrap_mux_payload(inner_type, body);
            queued = mux_.send_reliable(mux::Lane::ControlInput, wrapped, now_ms);
        }
    }
    flush_mux_tx(*session, 16u);
    return queued ? LH_OK : LH_ERR_IO;
}

bool ControlRuntime::start_session_pump(
    std::shared_ptr<transport::TransportSession> session,
    std::string role,
    std::string peer_device_id,
    std::uint64_t generation,
    std::string session_id,
    std::string profile,
    bool desktop,
    bool peer_key_tap
) {
    const bool host = role == "host";
    std::thread retired;
    std::unique_lock lock(session_mu_);
    auto bye = std::find(early_bye_sids_.begin(), early_bye_sids_.end(), session_id);
    if (bye != early_bye_sids_.end()) {
        early_bye_sids_.erase(bye);
        broadcast_metrics_snapshot(metrics_);
        return false;
    }
    if (active_transport_ || session_gen_.load() != generation) return false;
    reset_mux_state();
    local_input_reset_requested_.store(false, std::memory_order_release);
    remote_input_reset_requested_.store(false, std::memory_order_release);
    retired = std::move(pump_thread_);
    active_transport_ = session;
    peer_key_tap_ = peer_key_tap;
    active_session_id_hex_ = session_id;
    metrics_.active = true;
    metrics_.role = std::move(role);
    metrics_.peer_device_id = std::move(peer_device_id);
    metrics_.profile = profile == "gaming" ? "gaming" : "office";
    metrics_.path = transport::path_kind_name(session->active_path());
    broadcast_metrics_snapshot(metrics_);

    auto control_send = [this, session, host](std::uint8_t inner_type, std::span<const std::uint8_t> payload) {
        return send_mux_control(session, inner_type, payload, !host);
    };
    auto stream = std::make_shared<DesktopStream>(*session, video_sink_, host, desktop, control_send);
    active_stream_ = stream;

    pump_thread_ = std::thread([this, session, stream, generation, host, desktop, session_id]() {
#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
        struct HostInputSink final : input::IInputSink {
            std::unique_ptr<platform::IInputInjector> injector;
            void on_key(std::uint16_t hid, bool down) override {
                if (injector) (void)injector->inject_key(hid, down);
            }
            void on_mouse_button(std::uint8_t bit, bool down) override {
                if (injector) (void)injector->inject_mouse_button(bit, down);
            }
            void pointer(input::PointerEvent ev, input::AntiStuckKeyLedger& ledger, std::uint64_t now) {
                if (!injector) return;
                if (ev.action == LH_POINTER_SCROLL) {
                    (void)injector->inject_scroll(ev.x, ev.y);
                    return;
                }
                if (ev.action == LH_POINTER_RELATIVE) {
                    (void)injector->inject_mouse_motion(ev.x, ev.y, false, 0, 0);
                    return;
                }
                if (ev.action == LH_POINTER_ABSOLUTE || ev.action == LH_POINTER_TAP) {
                    const auto rc = injector->inject_mouse_motion(0, 0, true,
                        static_cast<std::uint16_t>(ev.x), static_cast<std::uint16_t>(ev.y));
                    if (rc != LH_OK || ev.action == LH_POINTER_ABSOLUTE) return;
                    ev.x = input::kMouseLeft;
                }
                const auto bit = static_cast<std::uint8_t>(ev.x);
                if (ev.action != LH_POINTER_BUTTON_UP) ledger.apply_mouse_button({bit, true, 1}, now, *this);
                if (ev.action != LH_POINTER_BUTTON_DOWN) ledger.apply_mouse_button({bit, false, 1}, now, *this);
            }
        } sink;
#if LH_HAS_DESKTOP_HOST
        const bool inject_input = host && desktop;
#else
        const bool inject_input = host;
#endif
        if (inject_input) sink.injector = platform::create_platform_input_injector();
        input::AntiStuckKeyLedger ledger;
#endif
#if LH_HAS_DESKTOP_HOST || LH_HAS_DESKTOP_VIEWER
        std::unique_ptr<platform::IClipboardProvider> clip_provider;
        std::uint64_t last_clip_poll = steady_now_us();
        std::uint64_t last_clip_seq = 0;
        if (desktop) {
            clip_provider = platform::create_platform_clipboard_provider();
            if (clip_provider) {
                std::string seed_text;
                bool seed_sensitive = false;
                if (clip_provider->read_text(seed_text, last_clip_seq, seed_sensitive) != LH_OK) {
                    last_clip_seq = 0;
                }
            }
        }
#endif
        auto last_emit = steady_now_us();
        auto last_received = last_emit;
        auto last_ctrl_hold = last_emit;
        auto received_frames = session->stats().rx_frames;
        bool peer_ended = false;
        bool ended = false;

        auto dispatch_inner = [&](std::uint8_t inner_type, std::span<const std::uint8_t> payload, std::uint64_t timestamp) {
            if (session_gen_.load() != generation || peer_ended) return;
            if (inner_type == e2ee::kInnerSessionEnd && payload.empty()) {
                peer_ended = true;
                return;
            }
            e2ee::DecryptedFrame wrapped{};
            wrapped.inner_type = inner_type;
            wrapped.payload.assign(payload.begin(), payload.end());
            if (stream->receive(wrapped, timestamp)) return;
            if (inner_type == e2ee::kInnerInputReset) {
#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
                if (host) ledger.on_input_reset(sink);
#endif
                broadcast_event("session.input_reset", "\"reason\":\"peer_reset\"");
                return;
            }
#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
            const bool tap = inner_type == e2ee::kInnerKeyTap;
            if (host && inner_type == e2ee::kInnerInputHold) {
                ledger.confirm_held(wrapped.payload, timestamp, sink);
                return;
            }
            if (host && (tap || inner_type == e2ee::kInnerKeyEvent)) {
                input::KeyEvent key{};
                if (!input::decode_key_event(payload.data(), payload.size(), key)) return;
                if (tap && !key.pressed) return;
                if (ledger.apply_key(key, timestamp, sink) && tap) {
                    ledger.apply_key({key.hid_usage, false, 0, key.desktop_generation}, timestamp, sink);
                }
                return;
            }
            if (host && desktop && inner_type == e2ee::kInnerPointer) {
                input::PointerEvent event{};
                if (input::decode_pointer(payload.data(), payload.size(), event)) {
                    sink.pointer(event, ledger, timestamp);
                }
                return;
            }
#endif
            if (inner_type != e2ee::kInnerAppData) return;
            std::string text;
            clipboard::SyncStatus st;
            {
                std::lock_guard lock(session_mu_);
                if (session_gen_.load() != generation) return;
                st = clipboard_.ingest_inbound_chunk(payload, text, timestamp);
            }
            if (st == clipboard::SyncStatus::Accepted) {
#if LH_HAS_DESKTOP_HOST || LH_HAS_DESKTOP_VIEWER
                if (clip_provider) {
                    std::uint64_t applied_seq = 0;
                    if (clip_provider->write_text(text, applied_seq) == LH_OK) {
                        std::lock_guard lock(session_mu_);
                        if (session_gen_.load() == generation) {
                            clipboard_.mark_host_applied(text, applied_seq);
                        }
                        last_clip_seq = applied_seq;
                    }
                }
#endif
                broadcast_event("clipboard.received", "\"text\":" + ipc_json::escape_string(text));
            }
        };

        while (session_gen_.load() == generation) {
            int poll_wait_ms = 10;
            {
                std::lock_guard<std::mutex> mlock(mux_mu_);
                mux_.update_rtt(session->stats().rtt_us);
                const std::uint64_t now_ms = steady_now_us() / 1000u;
                poll_wait_ms = static_cast<int>(std::min<std::uint64_t>(mux_.next_wakeup_ms(now_ms), 10u));
            }
            (void)session->poll_once([&](const e2ee::DecryptedFrame& f, transport::PathKind) {
                if (session_gen_.load() != generation || peer_ended) return;
                const auto timestamp = steady_now_us();
                if (f.inner_type == e2ee::kInnerMuxFrame) {
                    std::vector<mux::PriorityMux::Delivery> reliable_out;
                    std::optional<mux::MotionEvent> motion_out;
                    std::vector<std::vector<std::uint8_t>> media_out;
                    bool ok = false;
                    {
                        std::lock_guard<std::mutex> mlock(mux_mu_);
                        ok = mux_.on_rx(f.payload, timestamp / 1000u, reliable_out, motion_out, media_out);
                    }
                    if (!ok) return;
                    for (const auto& delivery : reliable_out) {
                        if (delivery.payload.empty()) continue;
                        dispatch_inner(delivery.payload[0],
                            std::span<const std::uint8_t>(delivery.payload).subspan(1), timestamp);
                    }
#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
                    if (host && desktop && motion_out.has_value()) {
                        if (motion_out->is_absolute) {
                            sink.pointer({LH_POINTER_ABSOLUTE, motion_out->abs_x, motion_out->abs_y}, ledger, timestamp);
                        } else if (motion_out->dx != 0 || motion_out->dy != 0) {
                            sink.pointer({LH_POINTER_RELATIVE, motion_out->dx, motion_out->dy}, ledger, timestamp);
                        }
                        if (motion_out->wheel_x != 0 || motion_out->wheel_y != 0) {
                            sink.pointer({LH_POINTER_SCROLL, motion_out->wheel_x, motion_out->wheel_y}, ledger, timestamp);
                        }
                    }
#endif
                    return;
                }
                dispatch_inner(f.inner_type, f.payload, timestamp);
            }, poll_wait_ms);
            if (peer_ended) break;

            const auto now = steady_now_us();
#if LH_HAS_DESKTOP_HOST || LH_HAS_DESKTOP_VIEWER
            if (clip_provider && now - last_clip_poll >= 500000u) {
                last_clip_poll = now;
                std::string clip_text;
                std::uint64_t clip_seq = 0;
                bool clip_sensitive = false;
                if (clip_provider->read_text(clip_text, clip_seq, clip_sensitive) == LH_OK && clip_seq != last_clip_seq) {
                    if (clip_text.empty()) {
                        last_clip_seq = clip_seq;
                    } else {
                        std::vector<clipboard::OutgoingChunk> chunks;
                        clipboard::SyncStatus cst;
                        {
                            std::lock_guard lock(session_mu_);
                            if (session_gen_.load() != generation) break;
                            cst = clipboard_.prepare_outbound(clip_text, clip_seq, clip_sensitive, chunks, now);
                        }
                        if (cst == clipboard::SyncStatus::Accepted && !chunks.empty()) {
                            const std::uint64_t now_ms = now / 1000u;
                            bool ok = true;
                            {
                                std::lock_guard<std::mutex> mlock(mux_mu_);
                                if (mux_.queued_count(mux::Lane::BulkClipboard) + chunks.size() > mux::kMaxPendingPerLane) {
                                    ok = false;
                                } else {
                                    for (const auto& c : chunks) {
                                        const auto wrapped = wrap_mux_payload(e2ee::kInnerAppData, c.bytes);
                                        if (!mux_.send_reliable(mux::Lane::BulkClipboard, wrapped, now_ms)) {
                                            ok = false;
                                            break;
                                        }
                                    }
                                }
                            }
                            if (!ok) {
                                std::lock_guard lock(session_mu_);
                                if (session_gen_.load() == generation) clipboard_.outbound_failed();
                            } else {
                                last_clip_seq = clip_seq;
                                flush_mux_tx(*session, mux::kMaxInflightBulk);
                            }
                        } else if (cst != clipboard::SyncStatus::Accepted) {
                            last_clip_seq = clip_seq;
                        }
                    }
                }
            }
#endif
            flush_mux_tx(*session, 32u);
            if (local_input_reset_requested_.exchange(false, std::memory_order_acq_rel)) {
#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
                if (host) ledger.on_input_reset(sink);
#endif
            }
            if (!host && remote_input_reset_requested_.exchange(false, std::memory_order_acq_rel)) {
                (void)send_mux_control(session, e2ee::kInnerInputReset, {}, true);
            }
            if (!host && now - last_ctrl_hold >= kInputHoldIntervalUs) {
                std::set<std::uint16_t> held_keys;
                std::uint8_t held_buttons = 0;
                {
                    std::lock_guard<std::mutex> mlock(mux_mu_);
                    held_keys = ctrl_held_keys_;
                    held_buttons = ctrl_held_buttons_;
                }
                if (held_buttons != 0u || !held_keys.empty()) {
                    last_ctrl_hold = now;
                    (void)session->send_app_data(e2ee::kInnerInputHold, input::encode_input_hold(held_buttons, held_keys));
                }
            }
#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
            if (host) ledger.check_timeout(now, sink);
#endif
            bool gaming = false, relative = false;
            {
                std::lock_guard guard(session_mu_);
                if (!metrics_.active || session_gen_.load() != generation) break;
                gaming = metrics_.profile == "gaming";
                relative = metrics_.relative_mouse;
            }
            if (!stream->tick(now, gaming, relative)) {
                ended = true;
                break;
            }
            if (stream->take_mouse_unlock()) {
                std::lock_guard guard(session_mu_);
                if (session_gen_.load() == generation) metrics_.relative_mouse = false;
            }
            if (now - last_emit >= 500000u) {
                last_emit = now;
                const auto stats = session->stats();
                if (stats.rx_frames != received_frames) {
                    last_received = now;
                    received_frames = stats.rx_frames;
                } else if (now - last_received >= kPeerTimeoutUs) {
                    ended = true;
                    break;
                }
                std::lock_guard guard(session_mu_);
                if (!metrics_.active || session_gen_.load() != generation) break;
                metrics_.path = transport::path_kind_name(stats.active_path);
                metrics_.rtt_ms = stats.rtt_us / 1000u;
                if (host && stream->receiving_requests()) {
                    metrics_.profile = stream->gaming_requested() ? "gaming" : "office";
                }
                stream->measure(now, metrics_.fps, metrics_.bitrate_kbps);
                broadcast_metrics_snapshot(metrics_);
            }
        }
#if !defined(LH_CONTROLLER_ONLY) || !LH_CONTROLLER_ONLY
        if (host) ledger.on_disconnect(sink);
#endif
        {
            std::lock_guard<std::mutex> guard(session_mu_);
            if (active_stream_ == stream) active_stream_.reset();
        }
        if (ended || peer_ended) stop_active_session(!peer_ended, session_id, true);
    });
    lock.unlock();
    if (retired.joinable()) retired.join();
    return true;
}

void ControlRuntime::stop_active_session(bool notify_peer, std::string_view expected_id, bool notify_server) {
    std::shared_ptr<transport::TransportSession> old_t;
    std::shared_ptr<DesktopStream> old_stream;
    std::string old_sid;
    std::string old_peer;
    std::thread old_th;
    {
        std::lock_guard<std::mutex> lock(session_mu_);
        if (!expected_id.empty() && expected_id != active_session_id_hex_) return;
        session_gen_.fetch_add(1u);
        old_t = std::move(active_transport_);
        old_stream = std::move(active_stream_);
        clipboard_ = {};
        old_sid = std::move(active_session_id_hex_);
        old_peer = metrics_.peer_device_id;
        if (pump_thread_.get_id() != std::this_thread::get_id()) old_th = std::move(pump_thread_);
        metrics_.active = false;
        metrics_.role.clear();
        metrics_.peer_device_id.clear();
        metrics_.path = "未连接";
        metrics_.rtt_ms = 0;
        metrics_.fps = 0;
        metrics_.bitrate_kbps = 0;
        metrics_.relative_mouse = false;
    }
    reset_mux_state();
    if (old_th.joinable()) old_th.join();
    old_stream.reset();
    if (old_t) {
        if (notify_peer) (void)old_t->send_app_data(e2ee::kInnerSessionEnd, {});
        old_t->close();
    }
    if (notify_server && !old_sid.empty() && !old_peer.empty()) {
        std::shared_ptr<control::ControlClient> c;
        {
            std::lock_guard<std::mutex> lock(mu_);
            c = client_;
        }
        if (c && c->ws_connected()) {
            notify_session_bye(*c, old_sid, old_peer);
        }
    }
    if (!old_t) return;
    SessionMetrics snap{};
    {
        std::lock_guard<std::mutex> lock(session_mu_);
        snap = metrics_;
    }
    broadcast_metrics_snapshot(snap);
}

lh_error_t ControlRuntime::connect_device(
    std::string_view target_device_id,
    std::string_view profile,
    SessionMetrics& out_metrics,
    std::string& out_error_code,
    std::uint16_t p2p_override_port,
    bool disable_p2p
) {
    out_metrics = {};
    out_error_code.clear();
    if (target_device_id.empty()) return LH_ERR_INVALID_ARG;
    cancel_connect_.store(false, std::memory_order_release);

    std::unique_lock auth_lock(auth_mu_);
    std::shared_ptr<control::ControlClient> c;
    std::shared_ptr<crypto::IKeyStore> ks;
    std::string uid, server_url, policy;
    net::TlsOptions tls_copy{};
    bool desktop = false;
    DeviceSnapshot snap{};
    {
        std::lock_guard<std::mutex> lock(mu_);
        ensure_keystore_and_identity_locked();
        if (!client_ || !client_->is_logged_in()) {
            out_error_code = "ERR_UNAUTHORIZED";
            return LH_ERR_AUTH_FAILED;
        }
        if (target_device_id == device_id_) {
            out_error_code = "ERR_SELF_CONNECT";
            return LH_ERR_INVALID_ARG;
        }
        c = client_;
        ks = keystore_;
        uid = client_->current_user_id();
        server_url = server_url_;
        policy = relay_policy_;
        tls_copy = tls_;
        desktop = desktop_;
        snap = {device_id_, device_name_, can_host_, identity_};
    }

    std::vector<control::DeviceInfo> devices;
    const lh_error_t lrc = refresh_devices_with_snapshot(*c, snap, devices);
    auth_lock.unlock();
    if (lrc != LH_OK) return lrc;
    auto it = std::find_if(devices.begin(), devices.end(), [&](const control::DeviceInfo& d) {
        return d.id == target_device_id;
    });
    if (it == devices.end() || !it->online) {
        out_error_code = "ERR_HOST_OFFLINE";
        broadcast_event("session.error", "\"code\":\"ERR_HOST_OFFLINE\",\"targetDeviceId\":" + ipc_json::escape_string(target_device_id));
        return LH_ERR_IO;
    }
    if (!it->can_host) {
        out_error_code = "ERR_UNSUPPORTED_ROLE";
        return LH_ERR_UNSUPPORTED_ROLE;
    }
    if (it->busy) {
        bool recent_bye = false;
        {
            std::lock_guard<std::mutex> lock(mu_);
            recent_bye = (last_bye_peer_ == target_device_id)
                && (std::chrono::steady_clock::now() - last_bye_at_ < std::chrono::milliseconds(1000));
        }
        if (recent_bye) {
            for (int attempt = 0; attempt < 15 && it != devices.end() && it->online && it->busy; ++attempt) {
                if (cancel_connect_.load(std::memory_order_acquire)) return LH_ERR_INVALID_STATE;
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                if (c->list_devices(devices) != LH_OK) break;
                it = std::find_if(devices.begin(), devices.end(), [&](const control::DeviceInfo& d) {
                    return d.id == target_device_id;
                });
            }
            if (it == devices.end() || !it->online) {
                out_error_code = "ERR_HOST_OFFLINE";
                broadcast_event("session.error", "\"code\":\"ERR_HOST_OFFLINE\",\"targetDeviceId\":" + ipc_json::escape_string(target_device_id));
                return LH_ERR_IO;
            }
        }
    }
    if (it->busy) {
        out_error_code = "ERR_HOST_BUSY";
        broadcast_event("session.error", "\"code\":\"ERR_HOST_BUSY\",\"targetDeviceId\":" + ipc_json::escape_string(target_device_id));
        return LH_ERR_HOST_BUSY;
    }
    const std::string server_peer_pk_hex = it->identity_pubkey_hex;

    stop_active_session(true);
    if (cancel_connect_.load(std::memory_order_acquire)) {
        return LH_ERR_INVALID_STATE;
    }
    const auto generation = session_gen_.load();

    std::array<std::uint8_t, 16> sid{};
    (void)crypto::random_bytes(sid.data(), sid.size());
    sid[0] |= 1u;
    const std::string sid_hex = crypto::bytes_to_hex(sid);
    e2ee::SessionContext sctx{sid, uid, snap.device_id, std::string(target_device_id), server_url};

    transport::TransportConfig tcfg{};
    tcfg.role = e2ee::Role::Controller;
    tcfg.allow_p2p = !disable_p2p;
    tcfg.direct_first_window = std::chrono::milliseconds(350);
    tcfg.ping_interval = std::chrono::milliseconds(100);
    tcfg.path_timeout = std::chrono::milliseconds(400);

    std::string relay_id, relay_udp_addr, relay_wss_url, relay_mode;
    if (policy != "p2p_only") {
        std::vector<control::RelayEntry> relays;
        std::string pub_hex;
        if (c->list_relays(relays, pub_hex) == LH_OK) {
            for (const auto& r : relays) {
                if (!r.enabled) continue;
                if (policy == "private_relay" && r.mode != "private") continue;
                if (policy == "public_fallback" && r.mode != "public" && !relay_id.empty()) continue;
                relay_id = r.id;
                relay_udp_addr = r.udp_addr;
                relay_wss_url = r.wss_url;
                relay_mode = r.mode;
                if (policy == "public_fallback" && r.mode == "public") break;
                if (policy == "private_relay") break;
            }
        }
        if (!relay_id.empty()) {
            std::string rhost;
            std::uint16_t rport = 0;
            (void)parse_host_port(relay_udp_addr, rhost, rport);
            const bool is_priv = (relay_mode == "private");
            net::TlsOptions wtls{};
            wtls.ca_cert_pem = tls_copy.ca_cert_pem;
            wtls.allow_insecure_http = tls_copy.allow_insecure_http;
            wtls.timeout_ms = tls_copy.timeout_ms;
            tcfg.relay = {true, is_priv, rhost, rport, relay_wss_url, wtls, {}, {}};
            configure_private_ticket(tcfg, c, relay_id, sctx, generation);
        }
    }

    auto e2ee_session = std::make_unique<e2ee::E2eeSession>(e2ee::Role::Controller, sctx, snap.identity);
    std::vector<std::uint8_t> server_pk_bytes;
    if (!server_peer_pk_hex.empty() && crypto::hex_to_bytes(server_peer_pk_hex, server_pk_bytes)
        && server_pk_bytes.size() == crypto::kEd25519PublicKeyBytes) {
        std::array<std::uint8_t, crypto::kEd25519PublicKeyBytes> expected_pk{};
        std::copy(server_pk_bytes.begin(), server_pk_bytes.end(), expected_pk.begin());
        e2ee_session->set_expected_peer_pk(expected_pk);
    }

    auto ctrl_t = std::make_shared<transport::TransportSession>(tcfg, std::move(e2ee_session));
    if (ctrl_t->open_udp() != LH_OK) return LH_ERR_IO;
    const bool relay_udp_cfg = tcfg.relay.enabled && !tcfg.relay.udp_host.empty() && tcfg.relay.udp_port > 0u;
    bool udp_relay_ok = false;
    if (relay_udp_cfg) {
        udp_relay_ok = (ctrl_t->prewarm_udp_relay() == LH_OK);
    }
    if (tcfg.relay.enabled && !udp_relay_ok && !tcfg.relay.wss_url.empty()) {
        (void)ctrl_t->prewarm_wss_relay();
    }

    struct PendingConnectGuard {
        std::mutex& mu;
        std::string& sid;
        std::string& peer;
        bool& bye;
        std::string& bye_reason;
        const std::string& expected_sid;
        bool active = true;
        void clear() noexcept {
            if (!active) return;
            active = false;
            std::lock_guard<std::mutex> lock(mu);
            if (sid == expected_sid) {
                sid.clear();
                peer.clear();
                bye = false;
                bye_reason.clear();
            }
        }
        ~PendingConnectGuard() noexcept { clear(); }
    };
    {
        std::lock_guard<std::mutex> lock(sig_mu_);
        pending_connecting_sid_ = sid_hex;
        pending_connecting_peer_.assign(target_device_id);
        pending_connecting_bye_ = false;
        pending_connecting_bye_reason_.clear();
        pending_answer_ = {};
    }
    PendingConnectGuard pending_guard{
        sig_mu_, pending_connecting_sid_, pending_connecting_peer_, pending_connecting_bye_, pending_connecting_bye_reason_, sid_hex};

    const std::string prof = (profile == "gaming") ? "gaming" : "office";
    const auto offer_cands = gather_p2p_candidates(*ctrl_t, relay_udp_cfg, disable_p2p, p2p_override_port);
    const std::string offer_ip = offer_cands.empty() ? "" : offer_cands.front().ip;
    const std::uint16_t advertised_port = offer_cands.empty() ? 0u : offer_cands.front().port;
    const std::string offer_payload = "{\"udp_ip\":" + ipc_json::escape_string(offer_ip)
        + ",\"udp_port\":" + std::to_string(advertised_port)
        + ",\"candidates\":" + candidates_to_json_array(offer_cands)
        + ",\"profile\":" + ipc_json::escape_string(prof)
        + ",\"relay_id\":" + ipc_json::escape_string(relay_id) + "}";
    const std::string connect_msg = "{\"type\":\"signal.connect\",\"session_id\":" + ipc_json::escape_string(sid_hex)
        + ",\"target_device_id\":" + ipc_json::escape_string(target_device_id)
        + ",\"payload\":" + ipc_json::escape_string(offer_payload) + "}";
    if (c->send_signal_json(connect_msg) != LH_OK) {
        pending_guard.clear();
        ctrl_t->close();
        return LH_ERR_IO;
    }

    PendingOffer ans{};
    {
        std::unique_lock<std::mutex> lock(sig_mu_);
        const bool woke = sig_cv_.wait_for(lock, std::chrono::milliseconds(3000), [this, &sid_hex]() {
            return cancel_connect_.load(std::memory_order_acquire)
                || (pending_answer_.ready && pending_answer_.session_id == sid_hex);
        });
        const bool cancelled = cancel_connect_.load(std::memory_order_acquire);
        const bool got_bye = pending_connecting_bye_;
        if (!woke || (cancelled && !got_bye)) {
            pending_answer_ = {};
            lock.unlock();
            pending_guard.clear();
            notify_session_bye(*c, sid_hex, target_device_id);
            ctrl_t->close();
            if (cancelled) {
                return LH_ERR_INVALID_STATE;
            }
            out_error_code = "ERR_TIMEOUT";
            return LH_ERR_TIMEOUT;
        }
        ans = pending_answer_;
        pending_answer_ = {};
    }

    if (!ans.error_code.empty()) {
        pending_guard.clear();
        ctrl_t->close();
        if (ans.error_code == "ERR_TIMEOUT") {
            out_error_code = "ERR_TIMEOUT";
            return LH_ERR_TIMEOUT;
        }
        if (ans.error_code == "ERR_HOST_BUSY" || ans.error_code == "host_busy") {
            out_error_code = "ERR_HOST_BUSY";
            broadcast_event("session.error", "\"code\":\"ERR_HOST_BUSY\",\"targetDeviceId\":" + ipc_json::escape_string(target_device_id));
            return LH_ERR_HOST_BUSY;
        }
        if (ans.error_code == "ERR_DEVICE_OFFLINE" || ans.error_code == "ERR_HOST_OFFLINE" || ans.error_code == "device_offline") {
            out_error_code = "ERR_HOST_OFFLINE";
            broadcast_event("session.error", "\"code\":\"ERR_HOST_OFFLINE\",\"targetDeviceId\":" + ipc_json::escape_string(target_device_id));
            return LH_ERR_IO;
        }
        if (ans.error_code == "ERR_UNSUPPORTED_ROLE" || ans.error_code == "unsupported_role") {
            out_error_code = "ERR_UNSUPPORTED_ROLE";
            broadcast_event("session.error", "\"code\":\"ERR_UNSUPPORTED_ROLE\",\"targetDeviceId\":" + ipc_json::escape_string(target_device_id));
            return LH_ERR_UNSUPPORTED_ROLE;
        }
        out_error_code = ans.error_code;
        broadcast_event("session.error", "\"code\":" + ipc_json::escape_string(ans.error_code));
        return LH_ERR_HANDSHAKE_FAILED;
    }

    bool peer_key_tap = false;
    if (const auto ans_doc = ipc_json::parse(ans.payload); ans_doc && ans_doc->is_object()) {
        const auto* tap = ans_doc->find("key_tap");
        peer_key_tap = tap && tap->is_bool() && tap->as_bool();
        if (!disable_p2p) {
            auto peers = peer_candidates(*ans_doc);
            if (p2p_override_port > 0u && !peers.empty()) {
                peers.resize(1);
                peers.front().port = p2p_override_port;
            }
            ctrl_t->add_p2p_candidates(std::move(peers));
        }
    }

    crypto::TofuResult tofu{};
    const lh_error_t hrc = ctrl_t->perform_handshake_controller(*ks, tofu, 3500, &cancel_connect_);
    bool bye_during_hs = false;
    std::string bye_reason;
    {
        std::lock_guard<std::mutex> lock(sig_mu_);
        bye_during_hs = pending_connecting_bye_;
        bye_reason = pending_connecting_bye_reason_;
    }
    pending_guard.clear();
    if (hrc == LH_ERR_PEER_KEY_MISMATCH) {
        ctrl_t->close();
        const std::string expected_hex = crypto::bytes_to_hex(tofu.existing_pk);
        const std::string received_hex = crypto::bytes_to_hex(tofu.received_pk);
        {
            std::lock_guard<std::mutex> lock(mu_);
            pending_tofu_device_id_.assign(target_device_id);
            pending_tofu_received_hex_ = received_hex;
        }
        notify_session_bye(*c, sid_hex, target_device_id);
        out_error_code = "ERR_PEER_KEY_MISMATCH";
        broadcast_event("session.tofu_mismatch",
            "\"targetDeviceId\":" + ipc_json::escape_string(target_device_id)
            + ",\"expectedPubkeyHex\":" + ipc_json::escape_string(expected_hex)
            + ",\"receivedPubkeyHex\":" + ipc_json::escape_string(received_hex));
        return LH_ERR_PEER_KEY_MISMATCH;
    }
    if (hrc != LH_OK) {
        ctrl_t->close();
        notify_session_bye(*c, sid_hex, target_device_id);
        if (bye_during_hs) {
            if (bye_reason == "handshake_timeout") {
                out_error_code = "ERR_TIMEOUT";
                return LH_ERR_TIMEOUT;
            }
            out_error_code = "ERR_PEER_DISCONNECTED";
            return (hrc == LH_ERR_INVALID_STATE) ? LH_ERR_HANDSHAKE_FAILED : hrc;
        }
        if (!cancel_connect_.load(std::memory_order_acquire)) {
            out_error_code = "ERR_HANDSHAKE_FAILED";
        }
        return hrc;
    }

    if (!start_session_pump(ctrl_t, "controller", std::string(target_device_id), generation, sid_hex, prof, desktop, peer_key_tap)) {
        notify_session_bye(*c, sid_hex, target_device_id);
        ctrl_t->close();
        return LH_ERR_INVALID_STATE;
    }
    out_metrics = current_metrics();
    return LH_OK;
}

lh_error_t ControlRuntime::resolve_tofu(
    std::string_view target_device_id,
    bool accept,
    std::string_view new_pubkey_hex
) {
    std::lock_guard<std::mutex> lock(mu_);
    ensure_keystore_and_identity_locked();
    if (target_device_id.empty()) return LH_ERR_INVALID_ARG;
    if (!accept) {
        if (pending_tofu_device_id_ == target_device_id) {
            pending_tofu_device_id_.clear();
            pending_tofu_received_hex_.clear();
        }
        return LH_OK;
    }
    if (pending_tofu_device_id_.empty() || pending_tofu_device_id_ != target_device_id) {
        return LH_ERR_INVALID_STATE;
    }
    const std::string_view pk_hex = !new_pubkey_hex.empty() ? new_pubkey_hex : pending_tofu_received_hex_;
    std::vector<std::uint8_t> pk_bytes;
    if (!crypto::hex_to_bytes(pk_hex, pk_bytes) || pk_bytes.size() != crypto::kEd25519PublicKeyBytes) {
        return LH_ERR_INVALID_ARG;
    }
    if (!new_pubkey_hex.empty() && !pending_tofu_received_hex_.empty()) {
        std::vector<std::uint8_t> expected_bytes;
        if (!crypto::hex_to_bytes(pending_tofu_received_hex_, expected_bytes) || pk_bytes != expected_bytes) {
            return LH_ERR_INVALID_ARG;
        }
    }
    std::array<std::uint8_t, crypto::kEd25519PublicKeyBytes> pk{};
    std::copy(pk_bytes.begin(), pk_bytes.end(), pk.begin());
    const lh_error_t rc = keystore_->trust_new_peer_key(server_url_, target_device_id, pk);
    if (rc == LH_OK) {
        pending_tofu_device_id_.clear();
        pending_tofu_received_hex_.clear();
    }
    return rc;
}

lh_error_t ControlRuntime::set_session_controls(
    std::optional<std::string_view> profile,
    std::optional<bool> relative_mouse,
    SessionMetrics& out_metrics
) {
    {
        std::lock_guard<std::mutex> lock(session_mu_);
        if (profile.has_value()) {
            if (*profile != "office" && *profile != "gaming") return LH_ERR_INVALID_ARG;
            metrics_.profile.assign(*profile);
        }
        if (relative_mouse.has_value()) metrics_.relative_mouse = *relative_mouse;
        out_metrics = metrics_;
    }
    broadcast_metrics_snapshot(out_metrics);
    return LH_OK;
}

lh_error_t ControlRuntime::request_keyframe() {
    std::shared_ptr<DesktopStream> stream;
    {
        std::lock_guard<std::mutex> lock(session_mu_);
        if (!metrics_.active || metrics_.role != "controller" || !active_stream_) {
            return LH_ERR_INVALID_STATE;
        }
        stream = active_stream_;
    }
    stream->request_keyframe();
    return LH_OK;
}

void ControlRuntime::request_cancel_connect() noexcept {
    cancel_connect_.store(true, std::memory_order_release);
    cancel_offer_.store(true, std::memory_order_release);
    sig_cv_.notify_all();
    offers_cv_.notify_all();
}

lh_error_t ControlRuntime::send_clipboard_text(std::string_view utf8_text, bool& sent) {
    sent = false;
    std::shared_ptr<transport::TransportSession> t;
    std::vector<clipboard::OutgoingChunk> chunks;
    clipboard::SyncStatus st;
    const std::uint64_t now_us = steady_now_us();
    {
        std::lock_guard lock(session_mu_);
        t = active_transport_;
        if (!t) return LH_ERR_INVALID_STATE;
        st = clipboard_.prepare_outbound(utf8_text, 0u, false, chunks, now_us);
    }
    if (st == clipboard::SyncStatus::RejectedOversize || st == clipboard::SyncStatus::RejectedInvalidUtf8) {
        return LH_ERR_CLIPBOARD_REJECTED;
    }
    if (st != clipboard::SyncStatus::Accepted) return LH_OK;

    const std::uint64_t now_ms = now_us / 1000u;
    bool ok = true;
    {
        std::lock_guard<std::mutex> mlock(mux_mu_);
        if (mux_.queued_count(mux::Lane::BulkClipboard) + chunks.size() > mux::kMaxPendingPerLane) {
            ok = false;
        } else {
            for (const auto& c : chunks) {
                const auto wrapped = wrap_mux_payload(e2ee::kInnerAppData, c.bytes);
                if (!mux_.send_reliable(mux::Lane::BulkClipboard, wrapped, now_ms)) {
                    ok = false;
                    break;
                }
            }
        }
    }
    if (!ok) {
        std::lock_guard lock(session_mu_);
        if (active_transport_ == t) clipboard_.outbound_failed();
        return LH_ERR_IO;
    }
    flush_mux_tx(*t, mux::kMaxInflightBulk);
    sent = true;
    return LH_OK;
}

lh_error_t ControlRuntime::probe_p2p(std::string_view ip, std::uint16_t port) {
    std::shared_ptr<transport::TransportSession> t;
    {
        std::lock_guard<std::mutex> lock(session_mu_);
        t = active_transport_;
    }
    if (!t) return LH_ERR_INVALID_STATE;
    if (!ip.empty() && port > 0u) {
        t->set_p2p_peer(std::string(ip), port);
    }
    return t->send_path_challenge(transport::PathKind::P2P);
}

lh_error_t ControlRuntime::reset_input_state() {
    // Set atomic flags first so callers from UI/delegate contexts (e.g. macOS resign key) never block on session_mu_.
    local_input_reset_requested_.store(true, std::memory_order_release);
    remote_input_reset_requested_.store(true, std::memory_order_release);
    std::shared_ptr<transport::TransportSession> t;
    {
        std::unique_lock<std::mutex> lock(session_mu_, std::try_to_lock);
        if (lock.owns_lock() && active_transport_ && metrics_.role == "controller") {
            t = active_transport_;
            remote_input_reset_requested_.store(false, std::memory_order_release);
        }
    }
    if (t) {
        (void)send_mux_control(t, e2ee::kInnerInputReset, {}, true);
    }
    broadcast_event("session.input_reset", "\"reason\":\"client_reset\"");
    return LH_OK;
}

lh_error_t ControlRuntime::send_key_event(std::uint16_t hid_usage, bool pressed, std::uint8_t modifier_mask) {
    if (hid_usage == 0u) return LH_ERR_INVALID_ARG;
    std::shared_ptr<transport::TransportSession> t;
    {
        std::lock_guard<std::mutex> lock(session_mu_);
        if (metrics_.role == "controller") t = active_transport_;
    }
    if (!t) return LH_ERR_INVALID_STATE;
    const auto payload = input::encode_key_event({hid_usage, pressed, modifier_mask, 1u});
    return send_mux_control(t, e2ee::kInnerKeyEvent, payload, true);
}

void ControlRuntime::set_video_sink(VideoSink::Callback callback) {
    video_sink_.set(std::move(callback));
}

lh_error_t ControlRuntime::send_pointer(std::uint32_t action, std::int32_t x, std::int32_t y) {
    const bool held = action == LH_POINTER_BUTTON_HELD;
    const input::PointerEvent event{held ? LH_POINTER_BUTTON_DOWN : action, x, y};
    if (!event.valid()) return LH_ERR_INVALID_ARG;
    std::shared_ptr<transport::TransportSession> session;
    {
        std::lock_guard lock(session_mu_);
        if (metrics_.role == "controller") session = active_transport_;
    }
    if (!session) return LH_ERR_INVALID_STATE;
    if (held) {
        std::set<std::uint16_t> held_keys;
        {
            std::lock_guard<std::mutex> mlock(mux_mu_);
            held_keys = ctrl_held_keys_;
        }
        return session->send_app_data(e2ee::kInnerInputHold, input::encode_input_hold(static_cast<std::uint8_t>(x), held_keys));
    }
    return send_mux_control(session, e2ee::kInnerPointer, input::encode_pointer(event), true);
}

lh_error_t ControlRuntime::send_key_tap(std::uint16_t hid_usage, std::uint8_t modifier_mask, bool reset_input) {
    if (hid_usage == 0u) return LH_ERR_INVALID_ARG;
    std::shared_ptr<transport::TransportSession> t;
    bool peer_key_tap = false;
    {
        std::lock_guard<std::mutex> lock(session_mu_);
        if (metrics_.role == "controller") t = active_transport_;
        peer_key_tap = peer_key_tap_;
    }
    if (!t) return LH_ERR_INVALID_STATE;
    if (reset_input) {
        (void)send_mux_control(t, e2ee::kInnerInputReset, {}, true);
    } else {
        std::lock_guard<std::mutex> mlock(mux_mu_);
        auto has = [&](std::uint16_t hid) { return ctrl_held_keys_.count(hid) > 0u; };
        if (has(input::kHidLCtrl)) modifier_mask |= input::kModLCtrl;
        if (has(input::kHidLShift)) modifier_mask |= input::kModLShift;
        if (has(input::kHidLAlt)) modifier_mask |= input::kModLAlt;
        if (has(input::kHidLGui)) modifier_mask |= input::kModLGui;
        if (has(input::kHidRCtrl)) modifier_mask |= input::kModRCtrl;
        if (has(input::kHidRShift)) modifier_mask |= input::kModRShift;
        if (has(input::kHidRAlt)) modifier_mask |= input::kModRAlt;
        if (has(input::kHidRGui)) modifier_mask |= input::kModRGui;
    }
    const auto down = input::encode_key_event({hid_usage, true, modifier_mask, 1u});
    auto rc = send_mux_control(t, peer_key_tap ? e2ee::kInnerKeyTap : e2ee::kInnerKeyEvent, down, !peer_key_tap);
    if (!peer_key_tap && rc == LH_OK) {
        rc = send_mux_control(t, e2ee::kInnerKeyEvent, input::encode_key_event({hid_usage, false, 0, 1u}), true);
    }
    if (reset_input || rc != LH_OK) (void)send_mux_control(t, e2ee::kInnerInputReset, {}, true);
    return rc;
}

lh_error_t ControlRuntime::send_ctrl_alt_del() {
    return send_key_tap(0x4Cu, input::kModLCtrl | input::kModLAlt, true);
}

lh_error_t ControlRuntime::disconnect_session() {
    request_cancel_connect();
    stop_active_session(true);
    return LH_OK;
}

SessionMetrics ControlRuntime::current_metrics() const {
    std::lock_guard<std::mutex> lock(session_mu_);
    return metrics_;
}

}
