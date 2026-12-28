package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/hewenyu/lighthop/internal/server/store"
)

type AuthConfig struct {
	AllowRegistration bool     `json:"allow_registration"`
	TrustedProxies    []string `json:"trusted_proxies,omitempty"`
}

// AdminConfig is retained solely so legacy server.json files still parse under DisallowUnknownFields.
type AdminConfig struct {
	RuntimeDir string `json:"runtime_dir,omitempty"`
}

type RelayDirectoryEntry struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	UDPAddr string `json:"udp_addr,omitempty"`
	WSSURL  string `json:"wss_url,omitempty"`
	Mode    string `json:"mode"`
	Enabled bool   `json:"enabled"`
	MaxBps  int64  `json:"max_bps,omitempty"`
}

type Config struct {
	ListenAddr           string                `json:"listen_addr"`
	PublicURL            string                `json:"public_url"`
	TLSCertFile          string                `json:"tls_cert_file,omitempty"`
	TLSKeyFile           string                `json:"tls_key_file,omitempty"`
	AllowInsecureHTTP    bool                  `json:"allow_insecure_http,omitempty"`
	Database             store.Config          `json:"database"`
	Auth                 AuthConfig            `json:"auth"`
	Admin                AdminConfig           `json:"admin,omitempty"`
	TicketSigningSeedHex string                `json:"ticket_signing_seed_hex,omitempty"`
	Relays               []RelayDirectoryEntry `json:"relays,omitempty"`
}

func isLoopbackHost(host string) bool {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return false
	}
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return false
	}
	return addr.WithZone("").Unmap().IsLoopback()
}

func DefaultConfig() Config {
	return Config{
		ListenAddr: "127.0.0.1:8443",
		Database:   store.DefaultConfig(),
		Auth:       AuthConfig{AllowRegistration: false},
	}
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

func parseListenPort(port string) error {
	if port == "0" {
		return nil
	}
	return parsePort(port)
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("listen_addr is required")
	}
	listenHost, port, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen_addr %q: %w", c.ListenAddr, err)
	}
	if err := parseListenPort(port); err != nil {
		return fmt.Errorf("listen_addr %q: %w", c.ListenAddr, err)
	}
	publicScheme := ""
	if c.PublicURL != "" {
		parsed, err := url.Parse(c.PublicURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return fmt.Errorf("public_url %q must be an absolute http or https URL with a host", c.PublicURL)
		}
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
		publicScheme = parsed.Scheme
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return errors.New("tls_cert_file and tls_key_file must be set together")
	}
	if publicScheme == "https" && !isLoopbackHost(listenHost) && c.TLSCertFile == "" && len(c.Auth.TrustedProxies) == 0 && !c.AllowInsecureHTTP {
		return fmt.Errorf("listen_addr %q with https public_url requires tls_cert_file/tls_key_file, auth.trusted_proxies, or allow_insecure_http=true", c.ListenAddr)
	}
	if err := c.Database.Validate(); err != nil {
		return err
	}
	if _, err := c.TrustedProxyPrefixes(); err != nil {
		return err
	}
	if seed := strings.TrimSpace(c.TicketSigningSeedHex); seed != "" {
		raw, err := hex.DecodeString(seed)
		if err != nil || len(raw) != 32 {
			return errors.New("ticket_signing_seed_hex must be 64 hex characters (32 bytes)")
		}
	}
	seenRelays := make(map[string]struct{}, len(c.Relays))
	hasEnabledPrivateRelay := false
	for i, r := range c.Relays {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			return fmt.Errorf("relays[%d].id is required", i)
		}
		if _, dup := seenRelays[id]; dup {
			return fmt.Errorf("relays[%d].id %q is duplicated", i, id)
		}
		seenRelays[id] = struct{}{}
		if r.Mode != "public" && r.Mode != "private" {
			return fmt.Errorf("relays[%d].mode %q must be public or private", i, r.Mode)
		}
		if r.MaxBps < 0 {
			return fmt.Errorf("relays[%d].max_bps must be non-negative", i)
		}
		if r.Enabled && r.Mode == "private" {
			hasEnabledPrivateRelay = true
		}
	}
	if hasEnabledPrivateRelay && strings.TrimSpace(c.TicketSigningSeedHex) == "" {
		return errors.New("ticket_signing_seed_hex is required when an enabled relay uses private mode")
	}
	return nil
}

func (c Config) TrustedProxyPrefixes() ([]netip.Prefix, error) {
	if len(c.Auth.TrustedProxies) == 0 {
		return nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(c.Auth.TrustedProxies))
	for _, raw := range c.Auth.TrustedProxies {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("auth.trusted_proxies %q: must be a valid CIDR prefix", raw)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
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
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("parse config %s: trailing data after JSON object", path)
	}
	return config, nil
}
