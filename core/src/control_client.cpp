#include "lighthop/control_client.hpp"
#include "lighthop/crypto.hpp"
#include "ipc_json.hpp"

#include <array>
#include <chrono>
#include <future>

namespace lighthop::control {

namespace {

constexpr std::string_view kRefreshStorageKey = "control.auth_state";

std::int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string strip_trailing_slash(std::string url) {
    while (url.size() > 1u && url.back() == '/') {
        url.pop_back();
    }
    return url;
}

std::string http_to_ws_url(const std::string& http_url) {
    if (http_url.rfind("https://", 0) == 0) {
        return "wss://" + http_url.substr(8u);
    }
    if (http_url.rfind("http://", 0) == 0) {
        return "ws://" + http_url.substr(7u);
    }
    return http_url;
}

std::string extract_string(const ipc_json::Value* obj, std::string_view key) {
    if (obj == nullptr) return {};
    const auto* v = obj->find(key);
    return (v != nullptr && v->is_string()) ? v->as_string() : std::string{};
}

bool extract_bool(const ipc_json::Value* obj, std::string_view key) {
    if (obj == nullptr) return false;
    const auto* v = obj->find(key);
    return (v != nullptr && v->is_bool()) ? v->as_bool() : false;
}

std::int64_t extract_i64(const ipc_json::Value* obj, std::string_view key) {
    if (obj == nullptr) return 0;
    const auto* v = obj->find(key);
    return (v != nullptr && v->is_int()) ? v->as_int() : 0;
}

}

ControlClient::ControlClient(
    std::shared_ptr<crypto::IKeyStore> keystore,
    std::unique_ptr<net::IHttpClient> http,
    std::unique_ptr<net::IWsClient> ws
)
    : keystore_(std::move(keystore)), http_(std::move(http)), ws_(std::move(ws)) {}

ControlClient::ControlClient(
    crypto::IKeyStore& keystore,
    std::unique_ptr<net::IHttpClient> http,
    std::unique_ptr<net::IWsClient> ws
)
    : keystore_(std::shared_ptr<crypto::IKeyStore>(&keystore, [](crypto::IKeyStore*) {})),
      http_(std::move(http)),
      ws_(std::move(ws)) {}

ControlClient::~ControlClient() {
    stop_presence_ws();
    std::lock_guard<std::mutex> lock(mu_);
    crypto::secure_zero(auth_.access_token);
    crypto::secure_zero(auth_.refresh_token);
}

lh_error_t ControlClient::configure_server(std::string server_url, net::TlsOptions tls_opts) {
    net::ParsedUrl parsed{};
    const std::string cleaned = strip_trailing_slash(std::move(server_url));
    if (!net::parse_url(cleaned, parsed)) return LH_ERR_INVALID_ARG;
    if (parsed.scheme != "https" && !(parsed.scheme == "http" && tls_opts.allow_insecure_http)) {
        return LH_ERR_AUTH_FAILED;
    }
    std::lock_guard<std::mutex> lock(mu_);
    server_url_ = cleaned;
    tls_ = std::move(tls_opts);
    return LH_OK;
}

std::string ControlClient::server_url() const {
    std::lock_guard<std::mutex> lock(mu_);
    return server_url_;
}

std::string ControlClient::current_user_id() const {
    std::lock_guard<std::mutex> lock(mu_);
    return auth_.user_id;
}

std::string ControlClient::current_username() const {
    std::lock_guard<std::mutex> lock(mu_);
    return auth_.username;
}

bool ControlClient::is_logged_in() const {
    std::lock_guard<std::mutex> lock(mu_);
    return !auth_.access_token.empty() && !auth_.user_id.empty();
}

void ControlClient::set_on_signal(std::function<void(const SignalEvent&)> cb) {
    std::lock_guard<std::mutex> lock(mu_);
    on_signal_ = std::move(cb);
}

void ControlClient::set_on_revoked(std::function<void(const std::string&)> cb) {
    std::lock_guard<std::mutex> lock(mu_);
    on_revoked_ = std::move(cb);
}

void ControlClient::set_on_reconnected(std::function<void()> cb) {
    std::lock_guard<std::mutex> lock(mu_);
    on_reconnected_ = std::move(cb);
}

void ControlClient::persist_auth_locked() {
    if (!keystore_) return;
    std::string json = "{\"server_url\":" + ipc_json::escape_string(server_url_)
        + ",\"user_id\":" + ipc_json::escape_string(auth_.user_id)
        + ",\"username\":" + ipc_json::escape_string(auth_.username)
        + ",\"refresh_token\":" + ipc_json::escape_string(auth_.refresh_token)
        + ",\"refresh_expires_at_ms\":" + std::to_string(auth_.refresh_expires_at_ms) + "}";
    (void)keystore_->save_secret_blob(
        kRefreshStorageKey,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(json.data()), json.size()));
    crypto::secure_zero(json);
}

void ControlClient::clear_auth_locked() {
    crypto::secure_zero(auth_.access_token);
    crypto::secure_zero(auth_.refresh_token);
    auth_ = {};
    ++auth_epoch_;
    if (keystore_) (void)keystore_->delete_secret_blob(kRefreshStorageKey);
}

void ControlClient::handle_revocation(const std::string& reason) {
    std::function<void(const std::string&)> cb;
    {
        std::lock_guard<std::mutex> lock(mu_);
        clear_auth_locked();
        cb = on_revoked_;
    }
    if (cb) cb(reason);
}

lh_error_t ControlClient::login(std::string_view username, std::string_view password) {
    std::string url;
    net::TlsOptions tls;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (server_url_.empty()) return LH_ERR_INVALID_STATE;
        url = server_url_ + "/api/v1/auth/login";
        tls = tls_;
    }
    std::string body = "{\"username\":" + ipc_json::escape_string(username)
        + ",\"password\":" + ipc_json::escape_string(password) + "}";
    net::HttpResponse resp{};
    const lh_error_t rc = http_->request("POST", url, {{"Content-Type", "application/json"}}, body, tls, resp);
    crypto::secure_zero(body);
    if (rc != LH_OK) return rc;
    if (resp.status == 401 || resp.status == 403 || resp.status == 429) return LH_ERR_AUTH_FAILED;
    if (resp.status != 200) return LH_ERR_IO;

    const auto doc = ipc_json::parse(resp.body);
    if (!doc.has_value() || !doc->is_object()) return LH_ERR_IO;
    const auto* user_obj = doc->find("user");
    std::string user_id = extract_string(user_obj, "id");
    std::string uname = extract_string(user_obj, "username");
    std::string access_token = extract_string(&(*doc), "access_token");
    std::string refresh_token = extract_string(&(*doc), "refresh_token");
    const std::int64_t access_exp = extract_i64(&(*doc), "access_expires_at_ms");
    const std::int64_t refresh_exp = extract_i64(&(*doc), "refresh_expires_at_ms");
    if (access_token.empty() || refresh_token.empty()) {
        crypto::secure_zero(access_token);
        crypto::secure_zero(refresh_token);
        return LH_ERR_IO;
    }

    std::lock_guard<std::mutex> lock(mu_);
    crypto::secure_zero(auth_.access_token);
    crypto::secure_zero(auth_.refresh_token);
    auth_.user_id = std::move(user_id);
    auth_.username = std::move(uname);
    auth_.access_token = std::move(access_token);
    auth_.refresh_token = std::move(refresh_token);
    auth_.access_expires_at_ms = access_exp;
    auth_.refresh_expires_at_ms = refresh_exp;
    ++auth_epoch_;
    persist_auth_locked();
    return LH_OK;
}

lh_error_t ControlClient::refresh_tokens() {
    return refresh_tokens_dedup({});
}

lh_error_t ControlClient::refresh_tokens_dedup(std::string_view failed_access_token) {
    std::lock_guard<std::mutex> rlock(refresh_mu_);
    std::string url;
    std::string refresh_tok;
    net::TlsOptions tls;
    std::uint64_t start_epoch = 0;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!failed_access_token.empty() && !auth_.access_token.empty() && auth_.access_token != failed_access_token) {
            return LH_OK;
        }
        if (server_url_.empty() || auth_.refresh_token.empty()) return LH_ERR_AUTH_FAILED;
        url = server_url_ + "/api/v1/auth/refresh";
        refresh_tok = auth_.refresh_token;
        tls = tls_;
        start_epoch = auth_epoch_;
    }
    std::string body = "{\"refresh_token\":" + ipc_json::escape_string(refresh_tok) + "}";
    crypto::secure_zero(refresh_tok);
    net::HttpResponse resp{};
    const lh_error_t rc = http_->request("POST", url, {{"Content-Type", "application/json"}}, body, tls, resp);
    crypto::secure_zero(body);
    if (rc != LH_OK) return rc;
    if (resp.status == 401 || resp.status == 403) {
        std::function<void(const std::string&)> cb;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (auth_epoch_ != start_epoch) return LH_ERR_AUTH_FAILED;
            clear_auth_locked();
            cb = on_revoked_;
        }
        if (cb) cb("token_revoked");
        return LH_ERR_AUTH_FAILED;
    }
    if (resp.status != 200) return LH_ERR_IO;

    const auto doc = ipc_json::parse(resp.body);
    if (!doc.has_value() || !doc->is_object()) return LH_ERR_IO;
    const auto* user_obj = doc->find("user");
    std::string user_id = extract_string(user_obj, "id");
    std::string uname = extract_string(user_obj, "username");
    std::string access_token = extract_string(&(*doc), "access_token");
    std::string refresh_token = extract_string(&(*doc), "refresh_token");
    const std::int64_t access_exp = extract_i64(&(*doc), "access_expires_at_ms");
    const std::int64_t refresh_exp = extract_i64(&(*doc), "refresh_expires_at_ms");
    if (access_token.empty() || refresh_token.empty()) {
        crypto::secure_zero(access_token);
        crypto::secure_zero(refresh_token);
        return LH_ERR_IO;
    }

    std::lock_guard<std::mutex> lock(mu_);
    // Reject late refresh completion if logout or a new login changed auth_epoch_.
    if (auth_epoch_ != start_epoch) {
        crypto::secure_zero(access_token);
        crypto::secure_zero(refresh_token);
        return LH_ERR_AUTH_FAILED;
    }
    if (user_id.empty() && auth_.user_id.empty()) {
        crypto::secure_zero(access_token);
        crypto::secure_zero(refresh_token);
        return LH_ERR_IO;
    }
    crypto::secure_zero(auth_.access_token);
    crypto::secure_zero(auth_.refresh_token);
    if (!user_id.empty()) auth_.user_id = std::move(user_id);
    if (!uname.empty()) auth_.username = std::move(uname);
    auth_.access_token = std::move(access_token);
    auth_.refresh_token = std::move(refresh_token);
    auth_.access_expires_at_ms = access_exp;
    auth_.refresh_expires_at_ms = refresh_exp;
    persist_auth_locked();
    return LH_OK;
}

lh_error_t ControlClient::restore_session() {
    if (!keystore_) return LH_ERR_AUTH_FAILED;
    std::vector<std::uint8_t> raw;
    bool found = false;
    const lh_error_t lrc = keystore_->load_secret_blob(kRefreshStorageKey, raw, found);
    if (lrc != LH_OK || !found) return LH_ERR_AUTH_FAILED;
    std::string text(raw.begin(), raw.end());
    crypto::secure_zero(raw.data(), raw.size());
    const auto doc = ipc_json::parse(text);
    crypto::secure_zero(text);
    if (!doc.has_value() || !doc->is_object()) return LH_ERR_AUTH_FAILED;
    {
        std::lock_guard<std::mutex> lock(mu_);
        const std::string saved_url = extract_string(&(*doc), "server_url");
        if (saved_url.empty() || saved_url != server_url_) return LH_ERR_AUTH_FAILED;
        auth_.user_id = extract_string(&(*doc), "user_id");
        auth_.username = extract_string(&(*doc), "username");
        auth_.refresh_token = extract_string(&(*doc), "refresh_token");
        auth_.refresh_expires_at_ms = extract_i64(&(*doc), "refresh_expires_at_ms");
    }
    return refresh_tokens();
}

lh_error_t ControlClient::logout() {
    stop_presence_ws();
    net::HttpResponse resp{};
    (void)auth_json_request("POST", "/api/v1/auth/logout", "", resp, false);
    std::lock_guard<std::mutex> lock(mu_);
    clear_auth_locked();
    return LH_OK;
}

lh_error_t ControlClient::auth_json_request(
    std::string_view method,
    std::string_view path,
    std::string_view body,
    net::HttpResponse& out,
    bool allow_refresh
) {
    std::string url;
    std::string token;
    net::TlsOptions tls;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (server_url_.empty() || auth_.access_token.empty()) return LH_ERR_AUTH_FAILED;
        url = server_url_ + std::string(path);
        token = auth_.access_token;
        tls = tls_;
    }
    std::map<std::string, std::string> headers{
        {"Authorization", "Bearer " + token},
    };
    if (!body.empty()) headers["Content-Type"] = "application/json";
    const lh_error_t rc = http_->request(method, url, headers, body, tls, out);
    if (rc != LH_OK) {
        crypto::secure_zero(token);
        return rc;
    }
    if (out.status == 401 && allow_refresh) {
        const lh_error_t ref_rc = refresh_tokens_dedup(token);
        crypto::secure_zero(token);
        if (ref_rc != LH_OK) return LH_ERR_AUTH_FAILED;
        return auth_json_request(method, path, body, out, false);
    }
    crypto::secure_zero(token);
    if (out.status == 401) {
        handle_revocation("unauthorized");
        return LH_ERR_AUTH_FAILED;
    }
    return LH_OK;
}

lh_error_t ControlClient::register_device(
    std::string_view device_id,
    std::string_view name,
    std::string_view platform,
    bool can_host,
    const crypto::Ed25519KeyPair& identity
) {
    const std::string uid = current_user_id();
    if (uid.empty()) return LH_ERR_AUTH_FAILED;
    const std::string pub_hex = identity.public_key_hex();
    const std::int64_t ts = now_ms();
    const std::string pop = "lighthop-device-pop-v1\n" + uid + "\n" + std::string(device_id)
        + "\n" + std::string(platform) + "\n" + (can_host ? "1" : "0") + "\n" + pub_hex + "\n" + std::to_string(ts);
    std::array<std::uint8_t, crypto::kEd25519SignatureBytes> sig{};
    if (identity.sign(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(pop.data()), pop.size()), sig) != LH_OK) {
        return LH_ERR_CRYPTO;
    }
    std::string body = "{\"device_id\":" + ipc_json::escape_string(device_id)
        + ",\"name\":" + ipc_json::escape_string(name)
        + ",\"platform\":" + ipc_json::escape_string(platform)
        + ",\"can_host\":" + (can_host ? "true" : "false")
        + ",\"identity_pubkey_hex\":" + ipc_json::escape_string(pub_hex)
        + ",\"timestamp_ms\":" + std::to_string(ts)
        + ",\"signature_hex\":" + ipc_json::escape_string(crypto::bytes_to_hex(sig)) + "}";
    net::HttpResponse resp{};
    const lh_error_t rc = auth_json_request("POST", "/api/v1/devices/register", body, resp);
    if (rc != LH_OK) return rc;
    if (resp.status == 409) return LH_ERR_PEER_KEY_MISMATCH;
    if (resp.status != 200 && resp.status != 201) return LH_ERR_IO;
    return LH_OK;
}

lh_error_t ControlClient::list_devices(std::vector<DeviceInfo>& out) {
    out.clear();
    net::HttpResponse resp{};
    const lh_error_t rc = auth_json_request("GET", "/api/v1/devices", "", resp);
    if (rc != LH_OK) return rc;
    if (resp.status != 200) return LH_ERR_IO;
    const auto doc = ipc_json::parse(resp.body);
    if (!doc.has_value() || !doc->is_object()) return LH_ERR_IO;
    const auto* arr = doc->find("devices");
    if (arr == nullptr || !arr->is_array()) return LH_ERR_IO;
    for (const auto& item : arr->as_array().items) {
        if (!item.is_object()) continue;
        DeviceInfo d{};
        d.id = extract_string(&item, "id");
        d.name = extract_string(&item, "name");
        d.platform = extract_string(&item, "platform");
        d.can_host = extract_bool(&item, "can_host");
        d.identity_pubkey_hex = extract_string(&item, "identity_pubkey_hex");
        d.online = extract_bool(&item, "online");
        d.busy = extract_bool(&item, "busy");
        d.last_seen_at_ms = extract_i64(&item, "last_seen_at_ms");
        out.push_back(std::move(d));
    }
    return LH_OK;
}

lh_error_t ControlClient::list_relays(std::vector<RelayEntry>& out, std::string& out_verify_pubkey_hex) {
    out.clear();
    out_verify_pubkey_hex.clear();
    net::HttpResponse resp{};
    const lh_error_t rc = auth_json_request("GET", "/api/v1/relays", "", resp);
    if (rc != LH_OK) return rc;
    if (resp.status != 200) return LH_ERR_IO;
    const auto doc = ipc_json::parse(resp.body);
    if (!doc.has_value() || !doc->is_object()) return LH_ERR_IO;
    out_verify_pubkey_hex = extract_string(&(*doc), "ticket_verify_pubkey_hex");
    const auto* arr = doc->find("relays");
    if (arr == nullptr || !arr->is_array()) return LH_ERR_IO;
    for (const auto& item : arr->as_array().items) {
        if (!item.is_object()) continue;
        RelayEntry r{};
        r.id = extract_string(&item, "id");
        r.name = extract_string(&item, "name");
        r.udp_addr = extract_string(&item, "udp_addr");
        r.wss_url = extract_string(&item, "wss_url");
        r.mode = extract_string(&item, "mode");
        r.enabled = extract_bool(&item, "enabled");
        r.max_bps = extract_i64(&item, "max_bps");
        out.push_back(std::move(r));
    }
    return LH_OK;
}

lh_error_t ControlClient::issue_relay_ticket(
    std::string_view relay_id,
    std::string_view session_id_hex,
    std::string_view caller_device_id,
    std::string_view peer_device_id,
    std::string_view role,
    RelayTicket& out
) {
    out = {};
    std::string body = "{\"relay_id\":" + ipc_json::escape_string(relay_id)
        + ",\"session_id\":" + ipc_json::escape_string(session_id_hex)
        + ",\"caller_device_id\":" + ipc_json::escape_string(caller_device_id)
        + ",\"peer_device_id\":" + ipc_json::escape_string(peer_device_id)
        + ",\"role\":" + ipc_json::escape_string(role) + "}";
    net::HttpResponse resp{};
    const lh_error_t rc = auth_json_request("POST", "/api/v1/relays/tickets", body, resp);
    if (rc != LH_OK) return rc;
    if (resp.status == 403) return LH_ERR_PERMISSION_DENIED;
    if (resp.status != 200) return LH_ERR_IO;
    const auto doc = ipc_json::parse(resp.body);
    if (!doc.has_value() || !doc->is_object()) return LH_ERR_IO;
    out.ticket = extract_string(&(*doc), "ticket");
    out.relay_id = extract_string(&(*doc), "relay_id");
    out.exp_ms = extract_i64(&(*doc), "exp_ms");
    out.max_bps = extract_i64(&(*doc), "max_bps");
    out.verify_pubkey_hex = extract_string(&(*doc), "ticket_verify_pubkey_hex");
    return out.ticket.empty() ? LH_ERR_IO : LH_OK;
}

lh_error_t ControlClient::start_presence_ws(std::string_view device_id, const crypto::Ed25519KeyPair& identity) {
    std::lock_guard<std::mutex> lifecycle_lock(ws_lifecycle_mu_);
    stop_presence_ws_locked();
    std::string ws_url;
    std::string token;
    std::string uid;
    net::TlsOptions tls;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (server_url_.empty() || auth_.access_token.empty()) return LH_ERR_AUTH_FAILED;
        ws_url = http_to_ws_url(server_url_) + "/api/v1/ws?device_id=" + std::string(device_id);
        token = auth_.access_token;
        uid = auth_.user_id;
        tls = tls_;
    }

    const std::int64_t ts = now_ms();
    const std::string pop = "lighthop-ws-pop-v1\n" + uid + "\n" + std::string(device_id) + "\n" + std::to_string(ts);
    std::array<std::uint8_t, crypto::kEd25519SignatureBytes> sig{};
    if (identity.sign(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(pop.data()), pop.size()), sig) != LH_OK) {
        return LH_ERR_CRYPTO;
    }

    std::map<std::string, std::string> headers{
        {"Authorization", "Bearer " + token},
        {"X-Lighthop-Timestamp", std::to_string(ts)},
        {"X-Lighthop-Signature", crypto::bytes_to_hex(sig)},
    };
    const lh_error_t crc = ws_->connect(ws_url, headers, tls);
    crypto::secure_zero(token);
    if (crc != LH_OK) return crc;

    const auto ping = ws_->send_text(R"({"type":"ping"})");
    if (ping != LH_OK) {
        ws_->close();
        return ping;
    }
    std::promise<lh_error_t> registered;
    auto ready = registered.get_future();
    ws_stop_.store(false, std::memory_order_release);
    ws_thread_ = std::thread([this, dev_id = std::string(device_id), identity, registered = std::move(registered)]() mutable {
        constexpr auto kPingInterval = std::chrono::seconds(15);
        constexpr auto kLivenessTimeout = std::chrono::seconds(45);
        constexpr std::array<int, 4> kBackoffSec{1, 2, 5, 15};

        bool confirmed = false;
        bool revoked = false;
        std::size_t backoff_idx = 0;

        auto connect_ws = [&]() -> lh_error_t {
            std::string url, tok, uid_cur;
            net::TlsOptions tls_cur;
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (server_url_.empty() || auth_.access_token.empty()) return LH_ERR_AUTH_FAILED;
                url = http_to_ws_url(server_url_) + "/api/v1/ws?device_id=" + dev_id;
                tok = auth_.access_token;
                uid_cur = auth_.user_id;
                tls_cur = tls_;
            }
            const std::int64_t ts_cur = now_ms();
            const std::string pop_cur = "lighthop-ws-pop-v1\n" + uid_cur + "\n" + dev_id + "\n" + std::to_string(ts_cur);
            std::array<std::uint8_t, crypto::kEd25519SignatureBytes> sig_cur{};
            if (identity.sign(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(pop_cur.data()), pop_cur.size()), sig_cur) != LH_OK) {
                crypto::secure_zero(tok);
                return LH_ERR_CRYPTO;
            }
            std::map<std::string, std::string> hdrs{
                {"Authorization", "Bearer " + tok},
                {"X-Lighthop-Timestamp", std::to_string(ts_cur)},
                {"X-Lighthop-Signature", crypto::bytes_to_hex(sig_cur)},
            };
            std::lock_guard<std::mutex> slock(ws_send_mu_);
            const lh_error_t rc = ws_->connect(url, hdrs, tls_cur);
            crypto::secure_zero(tok);
            if (rc != LH_OK) return rc;
            const lh_error_t prc = ws_->send_text(R"({"type":"ping"})");
            if (prc != LH_OK) {
                ws_->close();
                return prc;
            }
            return LH_OK;
        };

        auto sleep_interruptible = [&](std::chrono::milliseconds dur) {
            const auto end = std::chrono::steady_clock::now() + dur;
            while (!ws_stop_.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < end) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        };

        while (!ws_stop_.load(std::memory_order_acquire) && !revoked) {
            if (confirmed) {
                ws_connected_.store(false, std::memory_order_release);
                {
                    std::lock_guard<std::mutex> slock(ws_send_mu_);
                    if (ws_) ws_->close();
                }
                const int wait_s = kBackoffSec[std::min(backoff_idx, kBackoffSec.size() - 1u)];
                if (backoff_idx + 1u < kBackoffSec.size()) ++backoff_idx;
                sleep_interruptible(std::chrono::seconds(wait_s));
                if (ws_stop_.load(std::memory_order_acquire)) break;
                lh_error_t crc = connect_ws();
                if (crc == LH_ERR_AUTH_FAILED) {
                    const lh_error_t rrc = refresh_tokens();
                    if (rrc == LH_OK) {
                        crc = connect_ws();
                    } else if (rrc == LH_ERR_AUTH_FAILED) {
                        break;
                    } else {
                        continue;
                    }
                }
                if (crc != LH_OK) continue;
            }

            auto last_rx = std::chrono::steady_clock::now();
            auto last_ping = last_rx;
            bool reconnected_notified = false;

            while (!ws_stop_.load(std::memory_order_acquire)) {
                const auto now = std::chrono::steady_clock::now();
                if (now - last_rx >= kLivenessTimeout) break;
                if (now - last_ping >= kPingInterval) {
                    last_ping = now;
                    std::lock_guard<std::mutex> slock(ws_send_mu_);
                    if (!ws_ || ws_->send_text(R"({"type":"ping"})") != LH_OK) break;
                }
                net::WsMessage msg{};
                const lh_error_t rrc = ws_->recv(msg, 100);
                if (rrc == LH_ERR_TIMEOUT) continue;
                if (rrc != LH_OK) break;
                last_rx = std::chrono::steady_clock::now();
                if (msg.opcode != net::WsOpcode::Text) continue;
                const std::string text(msg.data.begin(), msg.data.end());
                const auto doc = ipc_json::parse(text);
                if (!doc.has_value() || !doc->is_object()) continue;

                SignalEvent ev{};
                ev.type = extract_string(&(*doc), "type");
                ev.session_id = extract_string(&(*doc), "session_id");
                ev.from_device_id = extract_string(&(*doc), "from_device_id");
                ev.from_pubkey_hex = extract_string(&(*doc), "from_pubkey_hex");
                ev.target_device_id = extract_string(&(*doc), "target_device_id");
                ev.payload = extract_string(&(*doc), "payload");
                ev.code = extract_string(&(*doc), "code");
                ev.message = extract_string(&(*doc), "message");
                ev.reason = extract_string(&(*doc), "reason");
                ev.device_id = extract_string(&(*doc), "device_id");
                ev.online = extract_bool(&(*doc), "online");
                ev.busy = extract_bool(&(*doc), "busy");

                if (ev.type == "session.terminated") {
                    ws_connected_.store(false, std::memory_order_release);
                    revoked = true;
                    handle_revocation(ev.reason.empty() ? "revoked" : ev.reason);
                    break;
                }
                if (ev.type == "pong" || ev.type == "presence.update" || ev.type == "signal.connect") {
                    backoff_idx = 0;
                    if (!confirmed) {
                        confirmed = true;
                        ws_connected_.store(true, std::memory_order_release);
                        registered.set_value(LH_OK);
                    } else if (!reconnected_notified) {
                        ws_connected_.store(true, std::memory_order_release);
                        reconnected_notified = true;
                        std::function<void()> rec_cb;
                        {
                            std::lock_guard<std::mutex> lock(mu_);
                            rec_cb = on_reconnected_;
                        }
                        if (rec_cb) rec_cb();
                    }
                }
                if (ev.type == "pong") continue;
                std::function<void(const SignalEvent&)> cb;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    cb = on_signal_;
                }
                if (cb) cb(ev);
            }
            if (!confirmed) break;
        }
        ws_connected_.store(false, std::memory_order_release);
        if (!confirmed) registered.set_value(LH_ERR_IO);
    });
    const auto timeout = std::chrono::milliseconds(tls.timeout_ms > 0 ? tls.timeout_ms : 5000);
    const auto result = ready.wait_for(timeout) == std::future_status::ready ? ready.get() : LH_ERR_TIMEOUT;
    if (result != LH_OK) stop_presence_ws_locked();
    return result;
}

void ControlClient::stop_presence_ws_locked() {
    ws_stop_.store(true, std::memory_order_release);
    if (ws_thread_.joinable()) ws_thread_.join();
    {
        std::lock_guard<std::mutex> lock(ws_send_mu_);
        if (ws_) ws_->close();
    }
    ws_connected_.store(false, std::memory_order_release);
}

void ControlClient::stop_presence_ws() {
    std::lock_guard<std::mutex> lifecycle_lock(ws_lifecycle_mu_);
    stop_presence_ws_locked();
}

lh_error_t ControlClient::send_signal_json(std::string_view json_text) {
    if (!ws_connected_.load(std::memory_order_acquire) || !ws_) return LH_ERR_IO;
    std::lock_guard<std::mutex> lock(ws_send_mu_);
    return ws_->send_text(json_text);
}

}
