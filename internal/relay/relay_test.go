package relay

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "relay.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestRunVersion(t *testing.T) {
	code, stdout, stderr := run(t, "--version")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if stdout != "lighthop-relay "+Version+"\n" {
		t.Fatalf("stdout = %q", stdout)
	}
}

func TestRunValidateDefaultConfig(t *testing.T) {
	code, stdout, stderr := run(t, "--validate-config")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "listen_addr="+DefaultConfig().ListenAddr) {
		t.Fatalf("stdout = %q, want listen_addr", stdout)
	}
}

func TestRunValidateConfigFile(t *testing.T) {
	path := writeConfig(t, `{
		"listen_addr": "0.0.0.0:3443",
		"public_url": "https://relay.example.com:3443",
		"tls_cert_file": "/etc/lighthop/relay-cert.pem",
		"tls_key_file": "/etc/lighthop/relay-key.pem"
	}`)
	code, stdout, stderr := run(t, "--config", path, "--validate-config")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "listen_addr=0.0.0.0:3443") {
		t.Fatalf("stdout = %q", stdout)
	}
}

func TestRunRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "invalid listen addr", body: `{"listen_addr": "not-an-address"}`},
		{name: "port out of range", body: `{"listen_addr": "0.0.0.0:0"}`},
		{name: "port with plus sign", body: `{"listen_addr": "127.0.0.1:+8443"}`},
		{name: "port with minus sign", body: `{"listen_addr": "127.0.0.1:-80"}`},
		{name: "unsupported public url scheme", body: `{"public_url": "tcp://relay.example.com"}`},
		{name: "public url without host", body: `{"public_url": "https://"}`},
		{name: "public url port only", body: `{"public_url": "https://:443"}`},
		{name: "public url empty port", body: `{"public_url": "https://relay.example.com:"}`},
		{name: "public url invalid port", body: `{"public_url": "https://relay.example.com:0"}`},
		{name: "public url with credentials", body: `{"public_url": "https://user:pass@relay.example.com"}`},
		{name: "tls key without cert", body: `{"tls_key_file": "/etc/key.pem"}`},
		{name: "unknown field", body: `{"listen_addr": "0.0.0.0:9443", "unexpected": true}`},
		{name: "top-level null", body: `null`},
		{name: "top-level array", body: `[]`},
		{name: "top-level scalar", body: `"hello"`},
		{name: "trailing json object", body: `{"listen_addr": "0.0.0.0:9443"}{}`},
		{name: "no modes enabled", body: `{"public_mode": false, "private_mode": false}`},
		{name: "negative half_open_timeout_ms", body: `{"half_open_timeout_ms": -1}`},
		{name: "negative idle_timeout_ms", body: `{"idle_timeout_ms": -1}`},
		{name: "malformed json", body: `{"listen_addr":`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.body)
			code, stdout, stderr := run(t, "--config", path, "--validate-config")
			if code != 1 {
				t.Fatalf("exit = %d, want 1 (stdout: %s, stderr: %s)", code, stdout, stderr)
			}
			if stdout != "" {
				t.Fatalf("stdout = %q, want empty", stdout)
			}
			if !strings.Contains(stderr, "lighthop-relay:") {
				t.Fatalf("stderr = %q", stderr)
			}
		})
	}
}

func TestRunRejectsMissingConfigFile(t *testing.T) {
	code, _, stderr := run(t, "--config", filepath.Join(t.TempDir(), "missing.json"), "--validate-config")
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stderr, "read config") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestRunUsageErrors(t *testing.T) {
	if code, _, _ := run(t, "--unknown-flag"); code != 2 {
		t.Fatalf("unknown flag exit = %d, want 2", code)
	}
	if code, _, _ := run(t, "extra"); code != 2 {
		t.Fatalf("extra argument exit = %d, want 2", code)
	}
	if code, _, _ := run(t); code != 2 {
		t.Fatalf("no command exit = %d, want 2", code)
	}
	if code, _, _ := run(t, "--help"); code != 0 {
		t.Fatalf("--help exit = %d, want 0", code)
	}
}

func TestRunCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stdout, stderr bytes.Buffer
	if code := Run(ctx, []string{"--version"}, &stdout, &stderr); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
}

func TestDefaultConfigValidates(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatalf("DefaultConfig().Validate() = %v", err)
	}
}

func TestPrivateOnlyConfigDefaultsPublicModeFalse(t *testing.T) {
	path := writeConfig(t, `{
		"private_mode": true,
		"ticket_verify_pubkey_hex": "`+strings.Repeat("22", 32)+`"
	}`)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.PublicMode {
		t.Fatalf("expected PublicMode=false when private_mode=true and public_mode omitted")
	}
	if !cfg.PrivateMode {
		t.Fatalf("expected PrivateMode=true")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestRunPublicHTTPSRequiresTLSProxyOrOptIn(t *testing.T) {
	rejectCases := []struct {
		name string
		body string
	}{
		{
			name: "public https on 0.0.0.0 without tls",
			body: `{"listen_addr": "0.0.0.0:9443", "public_url": "https://relay.example.com:9443"}`,
		},
		{
			name: "invalid trusted proxy cidr",
			body: `{"trusted_proxies": ["not-a-cidr"]}`,
		},
		{
			name: "trusted proxy missing prefix length",
			body: `{"trusted_proxies": ["10.0.0.1"]}`,
		},
		{
			name: "empty trusted proxy entry",
			body: `{"trusted_proxies": [""]}`,
		},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.body)
			code, stdout, stderr := run(t, "--config", path, "--validate-config")
			if code != 1 {
				t.Fatalf("exit = %d, want 1 (stdout: %s, stderr: %s)", code, stdout, stderr)
			}
		})
	}

	acceptCases := []struct {
		name string
		body string
	}{
		{
			name: "allow_insecure_http opt-in",
			body: `{"listen_addr": "0.0.0.0:9443", "public_url": "https://relay.example.com:9443", "allow_insecure_http": true}`,
		},
		{
			name: "trusted_proxies configured",
			body: `{"listen_addr": "0.0.0.0:9443", "public_url": "https://relay.example.com:9443", "trusted_proxies": ["10.0.0.0/8", "::1/128"]}`,
		},
		{
			name: "loopback ipv4",
			body: `{"listen_addr": "127.0.0.1:9443", "public_url": "https://relay.example.com:9443"}`,
		},
		{
			name: "loopback ipv6",
			body: `{"listen_addr": "[::1]:9443", "public_url": "https://relay.example.com:9443"}`,
		},
		{
			name: "loopback localhost",
			body: `{"listen_addr": "localhost:9443", "public_url": "https://relay.example.com:9443"}`,
		},
		{
			name: "plain http public url",
			body: `{"listen_addr": "0.0.0.0:9443", "public_url": "http://relay.example.com:9443"}`,
		},
		{
			name: "tls configured",
			body: `{"listen_addr": "0.0.0.0:9443", "public_url": "https://relay.example.com:9443", "tls_cert_file": "/etc/cert.pem", "tls_key_file": "/etc/key.pem"}`,
		},
	}
	for _, tc := range acceptCases {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.body)
			code, stdout, stderr := run(t, "--config", path, "--validate-config")
			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stdout: %s, stderr: %s)", code, stdout, stderr)
			}
		})
	}
}
