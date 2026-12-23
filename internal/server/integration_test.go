package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/pgtest"
	"github.com/hewenyu/lighthop/internal/server/store"
)

var testPG *pgtest.Cluster

func TestMain(m *testing.M) {
	cluster, err := pgtest.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgtest.Start failed: %v\n", err)
		os.Exit(1)
	}
	testPG = cluster
	code := m.Run()
	if err := cluster.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "pgtest.Close failed: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type httpTokenResp struct {
	User struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	} `json:"user"`
	TokenType    string `json:"token_type"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

func runCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := RunWithStdin(context.Background(), args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func httpJSON(t *testing.T, client *http.Client, method, url, body, bearer string) (int, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp.StatusCode, raw
}

func waitForEvent(t *testing.T, ch <-chan auth.RevocationEvent) auth.RevocationEvent {
	t.Helper()
	select {
	case ev := <-ch:
		return ev
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RevocationObserver event")
		return auth.RevocationEvent{}
	}
}

func TestUserCLIInstantRevocationAndZeroSecretLeakageDualDriver(t *testing.T) {
	drivers := []string{store.DriverSQLite, store.DriverPostgres}
	for _, drv := range drivers {
		drv := drv
		t.Run(drv, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.ListenAddr = "127.0.0.1:0"
			if drv == store.DriverSQLite {
				cfg.Database = store.Config{
					Driver: store.DriverSQLite,
					Path:   filepath.Join(t.TempDir(), "server.db"),
				}
			} else {
				cfg.Database = store.Config{
					Driver: store.DriverPostgres,
					DSN:    testPG.NewSchemaDSN(t),
				}
			}
			cfgBytes, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("marshal config: %v", err)
			}
			cfgPath := writeConfig(t, string(cfgBytes))

			logBuf := &syncBuffer{}
			logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

			eventCh := make(chan auth.RevocationEvent, 8)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			srv, err := NewServer(ctx, cfg, WithLogger(logger))
			if err != nil {
				t.Fatalf("NewServer(%s): %v", drv, err)
			}
			srv.SubscribeRevocations(auth.RevocationObserverFunc(func(_ context.Context, ev auth.RevocationEvent) {
				eventCh <- ev
			}))

			serveDone := make(chan error, 1)
			go func() {
				serveDone <- srv.Serve(ctx)
			}()
			t.Cleanup(func() {
				cancel()
				if err := <-serveDone; err != nil {
					t.Errorf("srv.Serve: %v", err)
				}
			})

			baseURL := "http://" + srv.Addr()
			client := &http.Client{Timeout: 5 * time.Second}

			if status, _ := httpJSON(t, client, http.MethodGet, baseURL+"/healthz", "", ""); status != http.StatusOK {
				t.Fatalf("healthz status = %d, want 200", status)
			}

			pw1 := "Initial-Secret-Passphrase-01!"
			pw2 := "Rotated-Secret-Passphrase-02!"

			code, stdout, stderr := runCLI(t, pw1+"\n", "user", "create", "--config", cfgPath, "--password-stdin", "Alice")
			if code != 0 {
				t.Fatalf("user create exit=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			if strings.Contains(stdout+stderr, pw1) {
				t.Fatalf("user create leaked password in output")
			}

			code, listOut, listErr := runCLI(t, "", "user", "list", "--config", cfgPath)
			if code != 0 {
				t.Fatalf("user list exit=%d stderr=%q", code, listErr)
			}
			if !strings.Contains(listOut, "\talice\tactive\tauth_version=1") {
				t.Fatalf("unexpected user list output: %q", listOut)
			}
			if strings.Contains(listOut, "$argon2id$") {
				t.Fatalf("user list leaked password hash: %q", listOut)
			}

			status, raw := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/login",
				fmt.Sprintf(`{"username":"alice","password":%q}`, pw1), "")
			if status != http.StatusOK {
				t.Fatalf("login status = %d, body = %s", status, string(raw))
			}
			var tok0 httpTokenResp
			if err := json.Unmarshal(raw, &tok0); err != nil {
				t.Fatalf("unmarshal tok0: %v", err)
			}
			if status, _ := httpJSON(t, client, http.MethodGet, baseURL+"/api/v1/auth/me", "", tok0.AccessToken); status != http.StatusOK {
				t.Fatalf("me before disable = %d, want 200", status)
			}

			code, disableOut, disableErr := runCLI(t, "", "user", "disable", "--config", cfgPath, "alice")
			if code != 0 {
				t.Fatalf("user disable exit=%d stdout=%q stderr=%q", code, disableOut, disableErr)
			}
			evDisable := waitForEvent(t, eventCh)
			if evDisable.Type != auth.RevocationTypeUser || evDisable.UserID != tok0.User.ID || evDisable.AuthVersion != 2 {
				t.Fatalf("unexpected disable revocation event: %+v", evDisable)
			}
			if status, _ := httpJSON(t, client, http.MethodGet, baseURL+"/api/v1/auth/me", "", tok0.AccessToken); status != http.StatusUnauthorized {
				t.Fatalf("me after disable = %d, want 401", status)
			}
			if status, _ := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/refresh",
				fmt.Sprintf(`{"refresh_token":%q}`, tok0.RefreshToken), ""); status != http.StatusUnauthorized {
				t.Fatalf("refresh after disable = %d, want 401", status)
			}

			code, _, enableErr := runCLI(t, "", "user", "enable", "--config", cfgPath, "alice")
			if code != 0 {
				t.Fatalf("user enable exit=%d stderr=%q", code, enableErr)
			}
			if status, _ := httpJSON(t, client, http.MethodGet, baseURL+"/api/v1/auth/me", "", tok0.AccessToken); status != http.StatusUnauthorized {
				t.Fatalf("old access token resurrected after enable: status = %d", status)
			}
			if status, _ := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/refresh",
				fmt.Sprintf(`{"refresh_token":%q}`, tok0.RefreshToken), ""); status != http.StatusUnauthorized {
				t.Fatalf("old refresh token resurrected after enable: status = %d", status)
			}

			status, raw = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/login",
				fmt.Sprintf(`{"username":"alice","password":%q}`, pw1), "")
			if status != http.StatusOK {
				t.Fatalf("login after enable = %d, body = %s", status, string(raw))
			}
			var tok1 httpTokenResp
			if err := json.Unmarshal(raw, &tok1); err != nil {
				t.Fatalf("unmarshal tok1: %v", err)
			}

			code, passwdOut, passwdErr := runCLI(t, pw2+"\n", "user", "passwd", "--config", cfgPath, "--password-stdin", "alice")
			if code != 0 {
				t.Fatalf("user passwd exit=%d stdout=%q stderr=%q", code, passwdOut, passwdErr)
			}
			evPasswd := waitForEvent(t, eventCh)
			if evPasswd.Type != auth.RevocationTypeUser || evPasswd.UserID != tok0.User.ID || evPasswd.AuthVersion != 4 {
				t.Fatalf("unexpected passwd revocation event: %+v", evPasswd)
			}
			if status, _ := httpJSON(t, client, http.MethodGet, baseURL+"/api/v1/auth/me", "", tok1.AccessToken); status != http.StatusUnauthorized {
				t.Fatalf("me after passwd = %d, want 401", status)
			}
			if status, _ := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/refresh",
				fmt.Sprintf(`{"refresh_token":%q}`, tok1.RefreshToken), ""); status != http.StatusUnauthorized {
				t.Fatalf("refresh after passwd = %d, want 401", status)
			}

			if status, _ := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/login",
				fmt.Sprintf(`{"username":"alice","password":%q}`, pw1), ""); status != http.StatusUnauthorized {
				t.Fatalf("login with old password = %d, want 401", status)
			}
			if status, _ := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/login",
				fmt.Sprintf(`{"username":"alice","password":%q}`, pw2), ""); status != http.StatusOK {
				t.Fatalf("login with new password = %d, want 200", status)
			}

			allCaptured := strings.Join([]string{
				logBuf.String(),
				stdout, stderr, listOut, listErr, disableOut, disableErr, passwdOut, passwdErr,
			}, "\n")
			for _, secret := range []string{pw1, pw2, tok0.AccessToken, tok0.RefreshToken, tok1.AccessToken, tok1.RefreshToken} {
				if strings.Contains(allCaptured, secret) {
					t.Fatalf("captured logs/CLI output leaked secret %q", secret)
				}
			}
		})
	}
}

func TestUserCLIRejectsPasswordFlagWithoutEchoingSecret(t *testing.T) {
	secret := "TOP_SECRET_VALUE_99999"
	cases := [][]string{
		{"user", "create", "--password", secret, "alice"},
		{"user", "create", "--password=" + secret, "alice"},
		{"user", "passwd", "--password", secret, "alice"},
		{"user", "passwd", "--password=" + secret, "alice"},
		{"user", "create", "alice", secret},
		{"user", "passwd", "alice", secret},
	}
	for _, args := range cases {
		code, stdout, stderr := runCLI(t, "", args...)
		if code != 2 {
			t.Fatalf("args %v exit = %d, want 2 (stderr=%q)", args, code, stderr)
		}
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Fatalf("args %v leaked secret in output! stdout=%q stderr=%q", args, stdout, stderr)
		}
	}

	code, _, stderr := runCLI(t, "ValidPassword123!\n", "user", "create", "alice")
	if code != 2 {
		t.Fatalf("non-tty without --password-stdin exit = %d, want 2 (stderr=%q)", code, stderr)
	}
}

func TestServeSubcommandGracefulShutdown(t *testing.T) {
	for _, drv := range []string{store.DriverSQLite, store.DriverPostgres} {
		drv := drv
		t.Run(drv, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.ListenAddr = "127.0.0.1:0"
			if drv == store.DriverSQLite {
				cfg.Database = store.Config{Driver: store.DriverSQLite, Path: filepath.Join(t.TempDir(), "serve.db")}
			} else {
				cfg.Database = store.Config{Driver: store.DriverPostgres, DSN: testPG.NewSchemaDSN(t)}
			}
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			cfgPath := writeConfig(t, string(raw))

			ctx, cancel := context.WithCancel(context.Background())
			var stdout, stderr syncBuffer
			done := make(chan int, 1)
			go func() {
				done <- RunWithStdin(ctx, []string{"serve", "--config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
			}()

			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if strings.Contains(stdout.String(), "listening on 127.0.0.1:") {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if !strings.Contains(stdout.String(), "listening on 127.0.0.1:") {
				cancel()
				t.Fatalf("server(%s) did not start listening: stdout=%q stderr=%q", drv, stdout.String(), stderr.String())
			}
			cancel()
			if code := <-done; code != 0 {
				t.Fatalf("serve(%s) exit = %d, want 0 (stderr=%q)", drv, code, stderr.String())
			}
		})
	}
}

func TestAdminUnixSocketGuards(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	for _, drv := range []string{store.DriverSQLite, store.DriverPostgres} {
		drv := drv
		t.Run(drv, func(t *testing.T) {
			newDBCfg := func(name string) store.Config {
				if drv == store.DriverSQLite {
					return store.Config{Driver: store.DriverSQLite, Path: filepath.Join(t.TempDir(), name)}
				}
				return store.Config{Driver: store.DriverPostgres, DSN: testPG.NewSchemaDSN(t)}
			}

			longDir := filepath.Join(t.TempDir(), strings.Repeat("a", 120))
			cfg := DefaultConfig()
			cfg.ListenAddr = "127.0.0.1:0"
			cfg.Database = newDBCfg("long.db")
			cfg.Admin.RuntimeDir = longDir
			if _, err := NewServer(context.Background(), cfg); err == nil {
				t.Fatal("expected overly long unix socket path to fail gracefully")
			}

			shortDir, err := os.MkdirTemp("/tmp", "lh-adm-")
			if err != nil {
				t.Fatalf("mkdirtemp: %v", err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
			if err := os.Chmod(shortDir, 0o700); err != nil {
				t.Fatalf("chmod: %v", err)
			}

			symlinkTarget := filepath.Join(shortDir, "target")
			if err := os.Mkdir(symlinkTarget, 0o755); err != nil {
				t.Fatalf("mkdir target: %v", err)
			}
			if err := os.Chmod(symlinkTarget, 0o755); err != nil {
				t.Fatalf("chmod target: %v", err)
			}
			symlinkDir := filepath.Join(shortDir, "symdir")
			if err := os.Symlink(symlinkTarget, symlinkDir); err != nil {
				t.Fatalf("symlink dir: %v", err)
			}
			cfgSym := DefaultConfig()
			cfgSym.ListenAddr = "127.0.0.1:0"
			cfgSym.Database = newDBCfg("sym.db")
			cfgSym.Admin.RuntimeDir = symlinkDir
			if _, err := NewServer(context.Background(), cfgSym); err == nil {
				t.Fatal("expected symlink admin runtime dir to be rejected")
			}
			targetInfo, err := os.Lstat(symlinkTarget)
			if err != nil || targetInfo.Mode().Perm() != 0o755 {
				t.Fatalf("symlink target permissions modified: mode=%v err=%v", targetInfo.Mode().Perm(), err)
			}

			regSockDir := filepath.Join(shortDir, "regsock")
			if err := os.Mkdir(regSockDir, 0o700); err != nil {
				t.Fatalf("mkdir regsock: %v", err)
			}
			regSockPath := filepath.Join(regSockDir, "admin.sock")
			if err := os.WriteFile(regSockPath, []byte("keep-me"), 0o600); err != nil {
				t.Fatalf("write regular file at sock path: %v", err)
			}
			cfgReg := DefaultConfig()
			cfgReg.ListenAddr = "127.0.0.1:0"
			cfgReg.Database = newDBCfg("reg.db")
			cfgReg.Admin.RuntimeDir = regSockDir
			if _, err := NewServer(context.Background(), cfgReg); err == nil {
				t.Fatal("expected regular file at admin.sock to be rejected")
			}
			if _, err := os.Lstat(regSockPath); err != nil {
				t.Fatalf("regular file at admin.sock was removed: %v", err)
			}

			liveDir := filepath.Join(shortDir, "live")
			cfg1 := DefaultConfig()
			cfg1.ListenAddr = "127.0.0.1:0"
			cfg1.Database = newDBCfg("live.db")
			cfg1.Admin.RuntimeDir = liveDir

			srv1, err := NewServer(context.Background(), cfg1)
			if err != nil {
				t.Fatalf("srv1: %v", err)
			}
			defer func() { _ = srv1.Close() }()

			if _, err := NewServer(context.Background(), cfg1); err == nil {
				t.Fatal("expected second server to fail when admin socket is served by live instance")
			}
		})
	}
}

func TestServeRejectsExistingInsecureAdminRuntimeDirWithoutChmod(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	baseDir, err := os.MkdirTemp("/tmp", "lh-mode-")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(baseDir) })

	insecureDir := filepath.Join(baseDir, "runtime-0755")
	if err := os.Mkdir(insecureDir, 0o755); err != nil {
		t.Fatalf("mkdir insecure dir: %v", err)
	}
	if err := os.Chmod(insecureDir, 0o755); err != nil {
		t.Fatalf("chmod insecure dir: %v", err)
	}

	cfg := DefaultConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.Database = store.Config{
		Driver: store.DriverSQLite,
		Path:   filepath.Join(t.TempDir(), "serve-insecure.db"),
	}
	cfg.Admin.RuntimeDir = insecureDir
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	cfgPath := writeConfig(t, string(raw))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var stdout, stderr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- RunWithStdin(ctx, []string{"serve", "--config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
	}()

	var code int
	select {
	case code = <-done:
	case <-time.After(1 * time.Second):
		cancel()
		code = <-done
	}

	if code != 1 {
		t.Fatalf("serve exit = %d, want 1 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "has mode 0755, want 0700") {
		t.Fatalf("stderr = %q, want mode 0755 rejection", stderr.String())
	}
	info, err := os.Lstat(insecureDir)
	if err != nil {
		t.Fatalf("lstat insecure dir: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("existing admin runtime dir mode modified: got %04o, want 0755", got)
	}
}
