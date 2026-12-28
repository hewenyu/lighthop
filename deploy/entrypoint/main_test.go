package main

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestDispatchServerAndRelay(t *testing.T) {
	tmp := t.TempDir()
	runtimeDir := filepath.Join(tmp, "run")
	if err := os.Mkdir(runtimeDir, 0o755); err != nil {
		t.Fatalf("mkdir runtime dir: %v", err)
	}
	if err := os.Chmod(runtimeDir, 0o755); err != nil {
		t.Fatalf("chmod runtime dir: %v", err)
	}
	cfgPath := filepath.Join(tmp, "server.json")
	cfgBody := fmt.Sprintf(`{"listen_addr":"0.0.0.0:8443","admin":{"runtime_dir":%q}}`, runtimeDir)
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var gotBin string
	var gotArgv []string
	execStub := func(bin string, argv []string, _ []string) error {
		gotBin = bin
		gotArgv = append([]string(nil), argv...)
		return nil
	}
	env := func(key string) string {
		switch key {
		case "LIGHTHOP_SERVER_BIN":
			return "/custom/lighthop-server"
		case "LIGHTHOP_RELAY_BIN":
			return "/custom/lighthop-relay"
		default:
			return ""
		}
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"server", "serve", "--config", cfgPath}, env, execStub, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("server dispatch code = %d, stderr = %s", code, stderr.String())
	}
	if gotBin != "/custom/lighthop-server" {
		t.Fatalf("server bin = %q", gotBin)
	}
	wantServerArgv := []string{"lighthop-server", "serve", "--config", cfgPath}
	if !reflect.DeepEqual(gotArgv, wantServerArgv) {
		t.Fatalf("server argv = %v, want %v", gotArgv, wantServerArgv)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(runtimeDir)
		if err != nil {
			t.Fatalf("stat runtime dir: %v", err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("runtime dir perm = %04o, want 0755 (legacy admin.runtime_dir must be ignored)", info.Mode().Perm())
		}
	}

	gotBin = ""
	gotArgv = nil
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"relay", "--validate-config", "--config", "/etc/lighthop/relay.json"}, env, execStub, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("relay dispatch code = %d, stderr = %s", code, stderr.String())
	}
	if gotBin != "/custom/lighthop-relay" {
		t.Fatalf("relay bin = %q", gotBin)
	}
	wantRelayArgv := []string{"lighthop-relay", "--validate-config", "--config", "/etc/lighthop/relay.json"}
	if !reflect.DeepEqual(gotArgv, wantRelayArgv) {
		t.Fatalf("relay argv = %v, want %v", gotArgv, wantRelayArgv)
	}
}

func TestDispatchVersionAndRejectsInvalidRole(t *testing.T) {
	execFail := func(string, []string, []string) error {
		t.Fatal("exec should not be called")
		return nil
	}
	emptyEnv := func(string) string { return "" }

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, emptyEnv, execFail, &stdout, &stderr); code != 0 {
		t.Fatalf("--version code = %d, stderr = %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), Version) {
		t.Fatalf("--version output = %q, want %q", stdout.String(), Version)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(nil, emptyEnv, execFail, &stdout, &stderr); code != 2 {
		t.Fatalf("empty args code = %d, want 2", code)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"both"}, emptyEnv, execFail, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown role code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unknown role") {
		t.Fatalf("stderr = %q, want unknown role", stderr.String())
	}
}

func TestHealthcheckHTTPAndTLS(t *testing.T) {
	statusCode := http.StatusOK
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	httpSrv := httptest.NewServer(handler)
	defer httpSrv.Close()
	_, httpPort, err := net.SplitHostPort(httpSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split http addr: %v", err)
	}

	tlsSrv := httptest.NewTLSServer(handler)
	defer tlsSrv.Close()
	_, tlsPort, err := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split tls addr: %v", err)
	}

	tmp := t.TempDir()
	httpCfg := filepath.Join(tmp, "http.json")
	if err := os.WriteFile(httpCfg, []byte(fmt.Sprintf(`{"listen_addr":"0.0.0.0:%s"}`, httpPort)), 0o600); err != nil {
		t.Fatalf("write http config: %v", err)
	}
	tlsCfg := filepath.Join(tmp, "tls.json")
	if err := os.WriteFile(tlsCfg, []byte(fmt.Sprintf(`{"listen_addr":"0.0.0.0:%s","tls_cert_file":"/etc/lighthop/tls/fullchain.pem"}`, tlsPort)), 0o600); err != nil {
		t.Fatalf("write tls config: %v", err)
	}

	execFail := func(string, []string, []string) error {
		t.Fatal("exec should not be called")
		return nil
	}
	emptyEnv := func(string) string { return "" }

	var stdout, stderr bytes.Buffer
	if code := run([]string{"healthcheck", "server", "--config", httpCfg}, emptyEnv, execFail, &stdout, &stderr); code != 0 {
		t.Fatalf("http healthcheck code = %d, stderr = %s", code, stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"healthcheck", "relay", "--config=" + tlsCfg}, emptyEnv, execFail, &stdout, &stderr); code != 0 {
		t.Fatalf("tls healthcheck code = %d, stderr = %s", code, stderr.String())
	}

	statusCode = http.StatusServiceUnavailable
	stderr.Reset()
	if code := run([]string{"healthcheck", "server", "--config", httpCfg}, emptyEnv, execFail, &stdout, &stderr); code != 1 {
		t.Fatalf("unhealthy 503 code = %d, want 1", code)
	}

	httpSrv.Close()
	stderr.Reset()
	if code := run([]string{"healthcheck", "server", "--config", httpCfg}, emptyEnv, execFail, &stdout, &stderr); code != 1 {
		t.Fatalf("closed port code = %d, want 1", code)
	}
}

func TestHealthcheckExplicitHostIPv6(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split ipv6 addr: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "ipv6.json")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(`{"listen_addr":"[::1]:%s"}`, port)), 0o600); err != nil {
		t.Fatalf("write ipv6 config: %v", err)
	}
	execFail := func(string, []string, []string) error {
		t.Fatal("exec should not be called")
		return nil
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"healthcheck", "server", "--config", cfgPath}, func(string) string { return "" }, execFail, &stdout, &stderr); code != 0 {
		t.Fatalf("ipv6 healthcheck code = %d, stderr = %s", code, stderr.String())
	}
}
