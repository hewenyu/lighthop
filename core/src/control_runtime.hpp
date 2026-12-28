#pragma once

#include "desktop_stream.hpp"
#include "lighthop/clipboard_sync.hpp"
#include "lighthop/control_client.hpp"
#include "lighthop/e2ee.hpp"
#include "lighthop/keystore.hpp"
#include "lighthop/mux.hpp"
#include "lighthop/transport.hpp"
#include "lighthop_core.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace lighthop {

struct ControlRuntimeConfig {
    std::string server_url;
    bool allow_insecure_http = false;
    std::string ca_cert_pem;
    std::string state_dir;
    std::string device_name;
    std::optional<bool> can_host;
    bool desktop = false;
};

struct RuntimeStatus {
    bool configured = false;
    bool logged_in = false;
    bool insecure_http = false;
    std::string server_url;
    std::string user_id;
    std::string username;
    std::string device_id;
    std::string device_name;
    bool can_host = false;
    std::string relay_policy = "public_fallback";
};

struct SessionMetrics {
    bool active = false;
    std::string role;
    std::string peer_device_id;
    std::string path = "未连接";
    std::uint64_t rtt_ms = 0;
    std::uint32_t fps = 0;
    std::uint32_t bitrate_kbps = 0;
    std::string profile = "office";
    bool relative_mouse = false;
};

class ControlRuntime {
public:
    explicit ControlRuntime(std::function<void(std::string)> broadcast_fn, std::string initial_state_dir = {});
    ~ControlRuntime();

    ControlRuntime(const ControlRuntime&) = delete;
    ControlRuntime& operator=(const ControlRuntime&) = delete;

    lh_error_t configure_server(const ControlRuntimeConfig& cfg, RuntimeStatus& out_status);
    lh_error_t auth_register(std::string_view username, std::string_view password, RuntimeStatus& out_status);
    lh_error_t auth_login(std::string_view username, std::string_view password, RuntimeStatus& out_status);
    lh_error_t auth_status(RuntimeStatus& out_status);
    lh_error_t auth_logout();
    lh_error_t rename_device(std::string name);
#if LH_HAS_DESKTOP_HOST
    lh_error_t set_host_enabled(bool enabled);
#endif

    lh_error_t list_devices(std::string& out_local_device_id, std::vector<control::DeviceInfo>& out_devices);
    std::string get_relay_policy() const;
    lh_error_t set_relay_policy(std::string_view policy);

    lh_error_t connect_device(
        std::string_view target_device_id,
        std::string_view profile,
        SessionMetrics& out_metrics,
        std::string& out_error_code,
        std::uint16_t p2p_override_port = 0,
        bool disable_p2p = false
    );
    lh_error_t resolve_tofu(
        std::string_view target_device_id,
        bool accept,
        std::string_view new_pubkey_hex
    );
    lh_error_t set_session_controls(
        std::optional<std::string_view> profile,
        std::optional<bool> relative_mouse,
        SessionMetrics& out_metrics
    );
    lh_error_t request_keyframe();
    void request_cancel_connect() noexcept;
    lh_error_t send_clipboard_text(std::string_view utf8_text, bool& sent);
    lh_error_t probe_p2p(std::string_view ip, std::uint16_t port);
    lh_error_t reset_input_state();
    lh_error_t send_key_event(std::uint16_t hid_usage, bool pressed, std::uint8_t modifier_mask = 0);
    lh_error_t send_key_tap(std::uint16_t hid_usage, std::uint8_t modifier_mask, bool reset_input = false);
    lh_error_t send_pointer(std::uint32_t action, std::int32_t x, std::int32_t y);
    void set_video_sink(VideoSink::Callback callback);
    lh_error_t send_ctrl_alt_del();
    lh_error_t disconnect_session();
    SessionMetrics current_metrics() const;

private:
    struct PendingOffer {
        bool ready = false;
        std::string session_id;
        std::string peer_device_id;
        std::string peer_pubkey_hex;
        std::string payload;
        std::string error_code;
        std::string error_message;
    };

    struct DeviceSnapshot {
        std::string device_id;
        std::string device_name;
        bool can_host = false;
        crypto::Ed25519KeyPair identity;
    };

    struct PendingAbs {
        bool has = false;
        std::uint16_t x = 0;
        std::uint16_t y = 0;
    };

    void ensure_keystore_and_identity_locked();
    lh_error_t login(std::string_view username, std::string_view password, RuntimeStatus& out_status);
    lh_error_t refresh_devices_with_snapshot(
        control::ControlClient& client,
        const DeviceSnapshot& snap,
        std::vector<control::DeviceInfo>& devices
    );
    void read_status_locked(RuntimeStatus& out_status);
    void setup_signal_handlers();
    void handle_signal_event(const control::SignalEvent& ev);
    void handle_incoming_offer(
        const control::SignalEvent& ev,
        std::shared_ptr<control::ControlClient>& bye_client,
        std::string& bye_reason
    );
    void notify_session_bye(
        control::ControlClient& client,
        std::string_view session_id,
        std::string_view peer_id,
        std::string_view reason = {}
    );
    void configure_private_ticket(transport::TransportConfig& cfg, const std::shared_ptr<control::ControlClient>& client,
        const std::string& relay_id, const e2ee::SessionContext& context, std::uint64_t generation);
    lh_error_t send_mux_control(
        const std::shared_ptr<transport::TransportSession>& session,
        std::uint8_t inner_type,
        std::span<const std::uint8_t> body,
        bool is_controller_input
    );
    void flush_mux_tx(transport::TransportSession& session, std::size_t max_pkts = 16);
    void reset_mux_state();
    bool start_session_pump(
        std::shared_ptr<transport::TransportSession> session,
        std::string role,
        std::string peer_device_id,
        std::uint64_t generation,
        std::string session_id,
        std::string profile,
        bool desktop,
        bool peer_key_tap = false
    );
    void stop_active_session(bool notify_peer, std::string_view expected_id = {}, bool notify_server = true);
    void join_host_offer_thread();
    void broadcast_event(std::string_view event_name, const std::string& fields_json);
    void broadcast_metrics_snapshot(const SessionMetrics& m);
    std::string next_seq();
    static std::string resolve_default_state_dir();
    static std::string platform_name();

    std::function<void(std::string)> broadcast_fn_;
    std::atomic<std::uint64_t> seq_{0};

    mutable std::mutex mu_;
    std::mutex auth_mu_;
    std::string state_dir_;
    std::string server_url_;
    net::TlsOptions tls_;
    std::string device_id_;
    std::string device_name_;
    bool can_host_ = false;
    bool desktop_ = false;
    VideoSink video_sink_;
    std::string relay_policy_ = "public_fallback";
    crypto::Ed25519KeyPair identity_;
    bool identity_loaded_ = false;
    lh_error_t identity_error_ = LH_OK;
    std::shared_ptr<crypto::IKeyStore> keystore_;
    std::shared_ptr<control::ControlClient> client_;
    std::string last_bye_peer_;
    std::chrono::steady_clock::time_point last_bye_at_{};

    std::mutex sig_mu_;
    std::condition_variable sig_cv_;
    std::string pending_connecting_sid_;
    std::string pending_connecting_peer_;
    bool pending_connecting_bye_ = false;
    std::string pending_connecting_bye_reason_;
    PendingOffer pending_answer_;

    std::atomic<bool> cancel_connect_{false};
    std::atomic<bool> shutting_down_{false};
    std::atomic<bool> offer_in_progress_{false};
    std::atomic<bool> cancel_offer_{false};
    std::atomic<bool> local_input_reset_requested_{false};
    std::atomic<bool> remote_input_reset_requested_{false};
    std::mutex offers_mu_;
    std::condition_variable offers_cv_;
    std::string pending_offer_sid_;
    std::string pending_offer_peer_;
    std::thread host_offer_thread_;

    std::string pending_tofu_device_id_;
    std::string pending_tofu_received_hex_;

    mutable std::mutex session_mu_;
    std::atomic<std::uint64_t> session_gen_{0};
    std::shared_ptr<transport::TransportSession> active_transport_;
    std::shared_ptr<DesktopStream> active_stream_;
    bool peer_key_tap_ = false;
    std::thread pump_thread_;
    std::future<void> ticket_worker_;
    SessionMetrics metrics_;
    std::string active_session_id_hex_;
    std::vector<std::string> early_bye_sids_;
    clipboard::ClipboardSyncEngine clipboard_;

    mutable std::mutex mux_mu_;
    mux::PriorityMux mux_;
    PendingAbs pending_click_abs_{};
    std::set<std::uint16_t> ctrl_held_keys_;
    std::uint8_t ctrl_held_buttons_ = 0;
};

}
