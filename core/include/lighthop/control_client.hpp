#pragma once

#include "lighthop/http_ws.hpp"
#include "lighthop/keystore.hpp"
#include "lighthop_core.h"

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace lighthop::control {

struct DeviceInfo {
    std::string id;
    std::string name;
    std::string platform;
    bool can_host = false;
    std::string identity_pubkey_hex;
    bool online = false;
    bool busy = false;
    std::int64_t last_seen_at_ms = 0;
};

struct RelayEntry {
    std::string id;
    std::string name;
    std::string udp_addr;
    std::string wss_url;
    std::string mode;
    bool enabled = false;
    std::int64_t max_bps = 0;
};

struct RelayTicket {
    std::string ticket;
    std::string relay_id;
    std::int64_t exp_ms = 0;
    std::int64_t max_bps = 0;
    std::string verify_pubkey_hex;
};

struct SignalEvent {
    std::string type;
    std::string session_id;
    std::string from_device_id;
    std::string from_pubkey_hex;
    std::string target_device_id;
    std::string payload;
    std::string candidate_json;
    std::string code;
    std::string message;
    std::string reason;
    std::string device_id;
    bool online = false;
    bool busy = false;
};

struct AuthState {
    std::string user_id;
    std::string username;
    std::string access_token;
    std::string refresh_token;
    std::int64_t access_expires_at_ms = 0;
    std::int64_t refresh_expires_at_ms = 0;
};

class ControlClient {
public:
    explicit ControlClient(
        std::shared_ptr<crypto::IKeyStore> keystore,
        std::unique_ptr<net::IHttpClient> http = net::create_default_http_client(),
        std::unique_ptr<net::IWsClient> ws = net::create_default_ws_client()
    );
    // Borrowing overload for callers guaranteeing keystore outlives ControlClient.
    explicit ControlClient(
        crypto::IKeyStore& keystore,
        std::unique_ptr<net::IHttpClient> http = net::create_default_http_client(),
        std::unique_ptr<net::IWsClient> ws = net::create_default_ws_client()
    );
    ~ControlClient();

    ControlClient(const ControlClient&) = delete;
    ControlClient& operator=(const ControlClient&) = delete;

    lh_error_t configure_server(std::string server_url, net::TlsOptions tls_opts);
    lh_error_t login(std::string_view username, std::string_view password);
    lh_error_t refresh_tokens();
    lh_error_t logout();
    lh_error_t restore_session();

    lh_error_t register_device(
        std::string_view device_id,
        std::string_view name,
        std::string_view platform,
        bool can_host,
        const crypto::Ed25519KeyPair& identity
    );

    lh_error_t list_devices(std::vector<DeviceInfo>& out);
    lh_error_t list_relays(std::vector<RelayEntry>& out, std::string& out_verify_pubkey_hex);
    lh_error_t issue_relay_ticket(
        std::string_view relay_id,
        std::string_view session_id_hex,
        std::string_view caller_device_id,
        std::string_view peer_device_id,
        std::string_view role,
        RelayTicket& out
    );

    lh_error_t start_presence_ws(std::string_view device_id, const crypto::Ed25519KeyPair& identity);
    void stop_presence_ws();
    lh_error_t send_signal_json(std::string_view json_text);

    void set_on_signal(std::function<void(const SignalEvent&)> cb);
    void set_on_revoked(std::function<void(const std::string& reason)> cb);
    void set_on_reconnected(std::function<void()> cb);

    std::string server_url() const;
    std::string current_user_id() const;
    std::string current_username() const;
    bool is_logged_in() const;
    bool ws_connected() const noexcept { return ws_connected_.load(std::memory_order_acquire); }

private:
    lh_error_t refresh_tokens_dedup(std::string_view failed_access_token);
    lh_error_t auth_json_request(
        std::string_view method,
        std::string_view path,
        std::string_view body,
        net::HttpResponse& out,
        bool allow_refresh = true
    );
    void persist_auth_locked();
    void clear_auth_locked();
    void handle_revocation(const std::string& reason);
    void stop_presence_ws_locked();

    std::shared_ptr<crypto::IKeyStore> keystore_;
    std::unique_ptr<net::IHttpClient> http_;
    std::unique_ptr<net::IWsClient> ws_;

    mutable std::mutex mu_;
    std::mutex refresh_mu_;
    std::string server_url_;
    net::TlsOptions tls_;
    AuthState auth_;
    std::uint64_t auth_epoch_ = 0;
    std::function<void(const SignalEvent&)> on_signal_;
    std::function<void(const std::string&)> on_revoked_;
    std::function<void()> on_reconnected_;

    // Guards start_presence_ws / stop_presence_ws / ws_thread_; never acquired by ws_thread_.
    std::mutex ws_lifecycle_mu_;
    std::mutex ws_send_mu_;
    std::atomic<bool> ws_stop_{false};
    std::atomic<bool> ws_connected_{false};
    std::thread ws_thread_;
};

}
