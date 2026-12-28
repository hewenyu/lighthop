#pragma once

#include "lighthop/e2ee.hpp"
#include "lighthop/http_ws.hpp"
#include "lighthop/stun.hpp"
#include "lighthop_core.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace lighthop::transport {

enum class PathKind : std::uint8_t {
    None = 0,
    P2P = 1,
    UdpRelay = 2,
    WssRelay = 3,
};

const char* path_kind_name(PathKind kind) noexcept;

struct RelayTicket {
    std::string value;
    std::int64_t exp_ms = 0;
};

struct RelayBindConfig {
    bool enabled = false;
    bool private_mode = false;
    std::string udp_host;
    std::uint16_t udp_port = 0;
    std::string wss_url;
    net::TlsOptions wss_tls;
    RelayTicket ticket;
    std::array<std::uint8_t, 16> slot_secret{};
    std::function<std::future<RelayTicket>()> renew_ticket{};
};

struct TransportConfig {
    e2ee::Role role = e2ee::Role::Controller;
    bool allow_p2p = true;
    std::chrono::milliseconds direct_first_window{300};
    std::chrono::milliseconds grace_window{2000};
    std::chrono::milliseconds ping_interval{250};
    std::chrono::milliseconds path_timeout{1000};
    RelayBindConfig relay;
};

struct TransportStats {
    PathKind active_path = PathKind::None;
    std::uint64_t rtt_us = 0;
    std::uint64_t tx_frames_p2p = 0;
    std::uint64_t tx_frames_udp_relay = 0;
    std::uint64_t tx_frames_wss_relay = 0;
    std::uint64_t rx_frames = 0;
    std::uint64_t ignored_unvalidated_spoofs = 0;
    std::uint64_t path_switches = 0;
};

inline constexpr std::size_t kMtuProbeWireBytes = 1173u;

class UdpSocket {
public:
    UdpSocket();
    ~UdpSocket();

    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;

    lh_error_t bind_any(std::uint16_t port = 0);
    std::uint16_t local_port() const noexcept;
    bool is_open() const noexcept;
    bool is_ipv6() const noexcept;
    lh_error_t send_to(const std::string& ip, std::uint16_t port, std::span<const std::uint8_t> data);
    int recv_from(std::uint8_t* buf, std::size_t cap, std::string& out_ip, std::uint16_t& out_port, int timeout_ms);
    void close() noexcept;

private:
    mutable std::mutex sock_mu_;
    std::intptr_t fd_ = -1;
    std::uint16_t port_ = 0;
    bool open_ = false;
    bool is_ipv6_ = false;
};

std::array<std::uint8_t, 16> derive_slot_secret(
    std::span<const std::uint8_t, crypto::kEd25519PublicKeyBytes> slot_pk
) noexcept;

std::vector<std::uint8_t> build_bind_init_frame(
    const std::array<std::uint8_t, 16>& session_id,
    bool private_mode,
    e2ee::Role role,
    const std::array<std::uint8_t, 16>& nonce
);

std::vector<std::uint8_t> build_bind_proof_frame(
    const std::array<std::uint8_t, 16>& session_id,
    bool private_mode,
    e2ee::Role role,
    const std::array<std::uint8_t, 16>& nonce,
    std::uint32_t ts_sec,
    std::span<const std::uint8_t, 32> cookie,
    const std::array<std::uint8_t, 16>& slot_secret,
    std::string_view ticket,
    const crypto::Ed25519KeyPair* slot_key = nullptr
);

class TransportSession {
public:
    TransportSession(
        TransportConfig cfg,
        std::unique_ptr<e2ee::E2eeSession> e2ee,
        std::unique_ptr<net::IWsClient> wss_client = net::create_default_ws_client()
    );
    ~TransportSession();

    TransportSession(const TransportSession&) = delete;
    TransportSession& operator=(const TransportSession&) = delete;

    lh_error_t open_udp(std::uint16_t port = 0);
    std::uint16_t local_udp_port() const noexcept { return udp_.local_port(); }
    void set_p2p_peer(std::string ip, std::uint16_t port);
    void add_p2p_candidates(std::vector<stun::Endpoint> peers);
    void clear_p2p_peer();

    lh_error_t prewarm_udp_relay(int timeout_ms = 800);
    lh_error_t prewarm_wss_relay(int timeout_ms = 1500);
    lh_error_t discover_stun_endpoint(stun::Endpoint& out_mapped, int timeout_ms = 600);

    bool send_raw_on_path(PathKind kind, std::span<const std::uint8_t> frame);
    lh_error_t perform_handshake_controller(
        crypto::IKeyStore& keystore,
        crypto::TofuResult& tofu_out,
        int timeout_ms = 3000,
        std::atomic<bool>* cancel = nullptr
    );
    lh_error_t perform_handshake_host(
        e2ee::HostSessionAuthorizer& authorizer,
        int phase_timeout_ms = 3000,
        std::atomic<bool>* cancel = nullptr
    );

    lh_error_t send_app_data(std::uint8_t inner_type, std::span<const std::uint8_t> payload);
    lh_error_t send_path_challenge(PathKind candidate_kind);
    lh_error_t poll_once(
        std::function<void(const e2ee::DecryptedFrame&, PathKind)> on_app_frame,
        int timeout_ms = 50
    );

    TransportStats stats() const;
    PathKind active_path() const;
    bool is_ready() const noexcept;
    void close() noexcept;

private:
    struct UdpBind {
        std::array<std::uint8_t, 16> nonce{};
        bool proof_sent = false;
        std::uint64_t ticket_gen = 0;
        bool has_ticket = false;
    };
    struct BufferedFrame {
        e2ee::DecryptedFrame frame;
        PathKind from_kind = PathKind::None;
        std::string src_ip;
        std::uint16_t src_port = 0;
    };
    struct PendingChallenge {
        bool active = false;
        PathKind path = PathKind::None;
        std::array<std::uint8_t, 8> nonce{};
        std::uint64_t sent_ts_us = 0;
        stun::Endpoint peer;
    };

    void install_ticket_locked(RelayTicket ticket, std::chrono::steady_clock::time_point now, bool from_renewal);
    bool ticket_needs_renewal_locked(std::chrono::steady_clock::time_point now) const;
    void refresh_relay_ips(bool advance_cursor);
    std::string current_relay_ip() const;
    lh_error_t start_udp_bind(UdpBind& bind);
    std::optional<lh_error_t> handle_udp_bind_reply(UdpBind& bind, std::span<const std::uint8_t> raw);
    void poll_relay_recovery();
    void rebind_relay(PathKind path);

    bool send_direct(const stun::Endpoint& peer, std::span<const std::uint8_t> frame);
    lh_error_t challenge_peer(PathKind kind, const stun::Endpoint& peer);
    void record_validated_p2p_endpoint_locked(const std::string& ip, std::uint16_t port);
    void dispatch_decrypted_frame(
        const e2ee::DecryptedFrame& dec,
        PathKind from_kind,
        const std::string& src_ip,
        std::uint16_t src_port,
        std::chrono::steady_clock::time_point now,
        const std::function<void(const e2ee::DecryptedFrame&, PathKind)>& on_app_frame
    );
    void handle_incoming_frame(
        std::span<const std::uint8_t> raw,
        PathKind from_kind,
        const std::string& src_ip,
        std::uint16_t src_port,
        const std::function<void(const e2ee::DecryptedFrame&, PathKind)>& on_app_frame
    );
    void record_p2p_timeout_locked(std::chrono::steady_clock::time_point now);
    void promote_path_locked(PathKind new_path, std::uint64_t rtt_us, std::chrono::steady_clock::time_point now);
    void check_liveness_and_fallback(std::chrono::steady_clock::time_point now);
    bool is_known_relay_source(const std::string& ip, std::uint16_t port) const;
    bool is_validated_p2p_source(const std::string& ip, std::uint16_t port) const;

    TransportConfig cfg_;
    std::unique_ptr<e2ee::E2eeSession> e2ee_;
    // Independent leaf lock guarding all IWsClient calls; never acquired while holding mu_ (and vice versa).
    mutable std::mutex wss_mu_;
    std::unique_ptr<net::IWsClient> wss_;
    UdpSocket udp_;
    std::atomic<bool> closed_{false};
    crypto::Ed25519KeyPair slot_key_{};
    std::array<std::uint8_t, 16> slot_secret_{};
    bool has_slot_key_ = false;

    mutable std::mutex mu_;
    std::vector<stun::Endpoint> p2p_candidates_;
    std::size_t local_count_ = 0;
    std::size_t next_candidate_ = 0;
    std::chrono::steady_clock::time_point next_direct_probe_{};
    std::string p2p_active_ip_;
    std::uint16_t p2p_active_port_ = 0;
    std::vector<std::string> relay_resolved_ips_;
    std::size_t relay_ip_cursor_ = 0;

    bool udp_relay_bound_ = false;
    bool wss_relay_bound_ = false;
    bool wss_rebind_in_flight_ = false;
    bool probed_udp_on_wss_timeout_ = false;
    PathKind active_path_ = PathKind::None;
    std::chrono::steady_clock::time_point last_rx_active_{};
    std::chrono::steady_clock::time_point last_ping_sent_{};
    std::chrono::steady_clock::time_point next_relay_probe_{};
    std::chrono::steady_clock::time_point next_rebind_{};
    std::chrono::steady_clock::time_point next_udp_recovery_probe_{};
    std::chrono::steady_clock::time_point p2p_promoted_at_{};
    std::chrono::steady_clock::time_point p2p_backoff_until_{};
    unsigned p2p_flap_count_ = 0;
    bool p2p_flap_armed_ = false;
    unsigned p2p_probe_streak_ = 0;
    stun::Endpoint p2p_probe_streak_peer_{};
    std::chrono::steady_clock::time_point p2p_probe_streak_ts_{};

    std::chrono::steady_clock::time_point ticket_installed_steady_{};
    std::int64_t ticket_ttl_at_install_ms_ = 0;
    std::chrono::steady_clock::time_point ticket_renew_backoff_until_{};
    std::uint64_t ticket_gen_ = 0;
    bool ticket_bind_attempted_ = false;
    bool ticket_rejected_ = false;

    std::optional<UdpBind> rebind_;
    std::future<RelayTicket> ticket_renewal_;
    std::future<lh_error_t> wss_rebind_;
    std::vector<std::uint8_t> pending_ready_frame_;
    int ready_retries_left_ = 0;
    std::chrono::steady_clock::time_point next_ready_retry_{};
    std::vector<BufferedFrame> deferred_rx_frames_;

    std::vector<PendingChallenge> direct_challenges_;
    PendingChallenge relay_challenge_{};
    std::uint64_t rtt_us_ = 0;
    std::uint64_t tx_p2p_ = 0;
    std::uint64_t tx_udp_relay_ = 0;
    std::uint64_t tx_wss_relay_ = 0;
    std::uint64_t rx_frames_ = 0;
    std::uint64_t ignored_spoofs_ = 0;
    std::uint64_t path_switches_ = 0;
};

}
