// Package relay implements the Lighthop standalone blind-relay entry point.
package relay

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
)

var Version = "0.1.0"

type Config struct {
	ListenAddr            string   `json:"listen_addr"`
	UDPListenAddr         string   `json:"udp_listen_addr,omitempty"`
	PublicURL             string   `json:"public_url"`
	TLSCertFile           string   `json:"tls_cert_file,omitempty"`
	TLSKeyFile            string   `json:"tls_key_file,omitempty"`
	AllowInsecureHTTP     bool     `json:"allow_insecure_http,omitempty"`
	TrustedProxies        []string `json:"trusted_proxies,omitempty"`
	RelayID               string   `json:"relay_id,omitempty"`
	PublicMode            bool     `json:"public_mode"`
	PrivateMode           bool     `json:"private_mode"`
	TicketVerifyPubKeyHex string   `json:"ticket_verify_pubkey_hex,omitempty"`
	SessionMaxBps         int64    `json:"session_max_bps,omitempty"`
	GlobalMaxBps          int64    `json:"global_max_bps,omitempty"`
	MaxSessions           int      `json:"max_sessions,omitempty"`
	MaxSessionsPerOwner   int      `json:"max_sessions_per_owner,omitempty"`
	HalfOpenTimeoutMs     int      `json:"half_open_timeout_ms,omitempty"`
	IdleTimeoutMs         int      `json:"idle_timeout_ms,omitempty"`
}

func DefaultConfig() Config {
	return Config{
		ListenAddr:          "0.0.0.0:9443",
		RelayID:             "default-relay",
		PublicMode:          true,
		PrivateMode:         false,
		MaxSessions:         4096,
		MaxSessionsPerOwner: 64,
		HalfOpenTimeoutMs:   15000,
		IdleTimeoutMs:       60000,
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func parsePort(port string) error {
	if port == "" {
		return errors.New("port must be an integer in 1..65535")
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return fmt.Errorf("port %q must contain only ASCII digits", port)
		}
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("port %q must be an integer in 1..65535", port)
	}
	return nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("listen_addr is required")
	}
	listenHost, port, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen_addr %q: %w", c.ListenAddr, err)
	}
	if err := parsePort(port); err != nil {
		return fmt.Errorf("listen_addr %q: %w", c.ListenAddr, err)
	}
	if strings.TrimSpace(c.UDPListenAddr) != "" {
		_, uport, err := net.SplitHostPort(c.UDPListenAddr)
		if err != nil {
			return fmt.Errorf("udp_listen_addr %q: %w", c.UDPListenAddr, err)
		}
		if err := parsePort(uport); err != nil {
			return fmt.Errorf("udp_listen_addr %q: %w", c.UDPListenAddr, err)
		}
	}
	var publicScheme string
	if c.PublicURL != "" {
		parsed, err := url.Parse(c.PublicURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return fmt.Errorf("public_url %q must be an absolute http or https URL with a host", c.PublicURL)
		}
		publicScheme = strings.ToLower(parsed.Scheme)
		if parsed.User != nil {
			return fmt.Errorf("public_url %q must not embed credentials", c.PublicURL)
		}
		if strings.HasSuffix(parsed.Host, ":") {
			return fmt.Errorf("public_url %q has an empty port", c.PublicURL)
		}
		if explicitPort := parsed.Port(); explicitPort != "" {
			if err := parsePort(explicitPort); err != nil {
				return fmt.Errorf("public_url %q: %w", c.PublicURL, err)
			}
		}
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return errors.New("tls_cert_file and tls_key_file must be set together")
	}
	for _, raw := range c.TrustedProxies {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return errors.New("trusted_proxies entries must not be empty")
		}
		if _, err := netip.ParsePrefix(entry); err != nil {
			return fmt.Errorf("trusted_proxies entry %q: %w", raw, err)
		}
	}
	if (publicScheme == "https" || publicScheme == "wss") &&
		!isLoopbackHost(listenHost) &&
		c.TLSCertFile == "" &&
		len(c.TrustedProxies) == 0 &&
		!c.AllowInsecureHTTP {
		return errors.New("non-loopback public https/wss requires tls_cert_file/tls_key_file, trusted_proxies, or allow_insecure_http")
	}
	if c.PrivateMode {
		raw, err := hex.DecodeString(strings.TrimSpace(c.TicketVerifyPubKeyHex))
		if err != nil || len(raw) != 32 {
			return errors.New("ticket_verify_pubkey_hex must be 64 hex characters when private_mode is enabled")
		}
	}
	if c.SessionMaxBps < 0 || c.GlobalMaxBps < 0 {
		return errors.New("session_max_bps and global_max_bps must be non-negative")
	}
	if c.MaxSessions < 0 || c.MaxSessionsPerOwner < 0 {
		return errors.New("max_sessions and max_sessions_per_owner must be non-negative")
	}
	if !c.PublicMode && !c.PrivateMode {
		return errors.New("at least one of public_mode or private_mode must be enabled")
	}
	if c.HalfOpenTimeoutMs < 0 || c.IdleTimeoutMs < 0 {
		return errors.New("half_open_timeout_ms and idle_timeout_ms must be non-negative")
	}
	return nil
}

func loadConfig(path string) (Config, error) {
	config := DefaultConfig()
	if path == "" {
		return config, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Config{}, fmt.Errorf("parse config %s: top-level JSON value must be an object", path)
	}
	type rawConfig struct {
		Config
		PublicMode  *bool `json:"public_mode"`
		PrivateMode *bool `json:"private_mode"`
	}
	raw := rawConfig{Config: config}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse config %s: trailing data after JSON object", path)
	}
	config = raw.Config
	if raw.PrivateMode != nil {
		config.PrivateMode = *raw.PrivateMode
	}
	if raw.PublicMode != nil {
		config.PublicMode = *raw.PublicMode
	} else if config.PrivateMode {
		// Fail closed when operators enable private_mode without explicitly opting into public_mode.
		config.PublicMode = false
	}
	return config, nil
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("lighthop-relay serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to a JSON configuration file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "lighthop-relay serve: unexpected argument %q\n", flags.Arg(0))
		return 2
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-relay: %v\n", err)
		return 1
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "lighthop-relay: invalid configuration: %v\n", err)
		return 1
	}
	logger := slog.New(slog.NewTextHandler(stderr, nil))
	srv, err := NewRelayServer(cfg, WithLogger(logger))
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-relay: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "relay listening udp=%s wss=%s public_mode=%t private_mode=%t\n",
		srv.UDPAddr(), srv.WSSAddr(), cfg.PublicMode, cfg.PrivateMode)
	if err := srv.Serve(ctx); err != nil {
		fmt.Fprintf(stderr, "lighthop-relay: %v\n", err)
		return 1
	}
	return 0
}

func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if err := ctx.Err(); err != nil {
		fmt.Fprintf(stderr, "lighthop-relay: %v\n", err)
		return 1
	}
	if len(args) > 0 && args[0] == "serve" {
		return runServe(ctx, args[1:], stdout, stderr)
	}
	flags := flag.NewFlagSet("lighthop-relay", flag.ContinueOnError)
	flags.SetOutput(stderr)
	showVersion := flags.Bool("version", false, "print version and exit")
	validateConfig := flags.Bool("validate-config", false, "validate configuration and exit")
	configPath := flags.String("config", "", "path to a JSON configuration file")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "usage: lighthop-relay [--version] [--validate-config] [--config <path>] | serve [--config <path>]")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(stderr, "lighthop-relay: unexpected argument %q\n", flags.Arg(0))
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "lighthop-relay %s\n", Version)
		return 0
	}
	config, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "lighthop-relay: %v\n", err)
		return 1
	}
	if err := config.Validate(); err != nil {
		fmt.Fprintf(stderr, "lighthop-relay: invalid configuration: %v\n", err)
		return 1
	}
	if *validateConfig {
		fmt.Fprintf(stdout, "configuration valid: listen_addr=%s\n", config.ListenAddr)
		return 0
	}
	flags.Usage()
	return 2
}
