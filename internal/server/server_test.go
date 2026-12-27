package server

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
	path := filepath.Join(t.TempDir(), "server.json")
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
	if stdout != "lighthop-server "+Version+"\n" {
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
		"listen_addr": "0.0.0.0:9443",
		"public_url": "https://control.example.com:8443",
		"tls_cert_file": "/etc/lighthop/cert.pem",
		"tls_key_file": "/etc/lighthop/key.pem"
	}`)
	code, stdout, stderr := run(t, "--config", path, "--validate-config")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "listen_addr=0.0.0.0:9443") {
		t.Fatalf("stdout = %q", stdout)
	}
}

func TestRunRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "invalid listen addr", body: `{"listen_addr": "not-an-address"}`},
		{name: "port out of range", body: `{"listen_addr": "127.0.0.1:70000"}`},
		{name: "port with plus sign", body: `{"listen_addr": "127.0.0.1:+8443"}`},
		{name: "port with minus sign", body: `{"listen_addr": "127.0.0.1:-80"}`},
		{name: "unsupported public url scheme", body: `{"public_url": "ftp://control.example.com"}`},
		{name: "public url without host", body: `{"public_url": "https://"}`},
		{name: "public url port only", body: `{"public_url": "https://:443"}`},
		{name: "public url empty port", body: `{"public_url": "https://control.example.com:"}`},
		{name: "public url zero port", body: `{"public_url": "https://control.example.com:0"}`},
		{name: "public url invalid port", body: `{"public_url": "https://control.example.com:70000"}`},
		{name: "public url with credentials", body: `{"public_url": "https://user:pass@control.example.com"}`},
		{name: "tls cert without key", body: `{"tls_cert_file": "/etc/cert.pem"}`},
		{name: "unknown field", body: `{"listen_addr": "127.0.0.1:8443", "unexpected": true}`},
		{name: "top-level null", body: `null`},
		{name: "top-level array", body: `[]`},
		{name: "top-level scalar", body: `123`},
		{name: "trailing json object", body: `{"listen_addr": "127.0.0.1:8443"}{}`},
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
			if !strings.Contains(stderr, "lighthop-server:") {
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

func TestEphemeralListenPortValidatesConsistently(t *testing.T) {
	path := writeConfig(t, `{"listen_addr": "127.0.0.1:0"}`)
	code, stdout, stderr := run(t, "--config", path, "--validate-config")
	if code != 0 {
		t.Fatalf("exit = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "listen_addr=127.0.0.1:0") {
		t.Fatalf("stdout = %q", stdout)
	}
}

func TestPrivateRelayRequiresTicketSigningSeed(t *testing.T) {
	path := writeConfig(t, `{
		"listen_addr": "127.0.0.1:0",
		"relays": [{"id": "r1", "name": "Priv", "mode": "private", "enabled": true}]
	}`)
	code, _, stderr := run(t, "--config", path, "--validate-config")
	if code != 1 || !strings.Contains(stderr, "ticket_signing_seed_hex") {
		t.Fatalf("expected missing seed rejection, exit=%d stderr=%q", code, stderr)
	}

	seed := strings.Repeat("11", 32)
	okPath := writeConfig(t, `{
		"listen_addr": "127.0.0.1:0",
		"ticket_signing_seed_hex": "`+seed+`",
		"relays": [{"id": "r1", "name": "Priv", "mode": "private", "enabled": true}]
	}`)
	code, pubOut, stderr := run(t, "ticket-pubkey", "--config", okPath)
	if code != 0 {
		t.Fatalf("ticket-pubkey exit=%d stderr=%q", code, stderr)
	}
	pub := strings.TrimSpace(pubOut)
	if len(pub) != 64 {
		t.Fatalf("ticket-pubkey output len=%d, got %q", len(pub), pub)
	}

	code, _, stderr = run(t, "ticket-pubkey", "--config", path)
	if code != 1 || !strings.Contains(stderr, "ticket_signing_seed_hex") {
		t.Fatalf("ticket-pubkey without seed exit=%d stderr=%q", code, stderr)
	}
}
