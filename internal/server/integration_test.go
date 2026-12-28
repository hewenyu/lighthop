package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/pgtest"
	"github.com/hewenyu/lighthop/internal/server/presence"
	"github.com/hewenyu/lighthop/internal/server/store"
	"github.com/hewenyu/lighthop/internal/ws"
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

func registerAndDialWS(t *testing.T, client *http.Client, baseURL, accessToken, userID, deviceID string, priv ed25519.PrivateKey) *ws.Conn {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	pubHex := hex.EncodeToString(pub)
	nowMs := time.Now().UTC().UnixMilli()
	sigHex := hex.EncodeToString(ed25519.Sign(priv, DevicePopMessage(userID, deviceID, "linux", true, pubHex, nowMs)))
	body := fmt.Sprintf(`{"device_id":%q,"name":"Alice Host","platform":"linux","can_host":true,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
		deviceID, pubHex, nowMs, sigHex)
	status, raw := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register", body, accessToken)
	if status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("register device status=%d body=%s", status, string(raw))
	}
	wsTS := time.Now().UTC().UnixMilli()
	wsSig := hex.EncodeToString(ed25519.Sign(priv, WSPopMessage(userID, deviceID, wsTS)))
	h := http.Header{}
	h.Set("Authorization", "Bearer "+accessToken)
	h.Set("X-Lighthop-Timestamp", strconv.FormatInt(wsTS, 10))
	h.Set("X-Lighthop-Signature", wsSig)
	wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/api/v1/ws?device_id=" + deviceID
	conn, _, err := ws.Dial(context.Background(), wsURL, h, nil, 64<<10)
	if err != nil {
		t.Fatalf("ws.Dial: %v", err)
	}
	return conn
}

func waitForWSTerminated(t *testing.T, conn *ws.Conn, wantReason string) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		op, payload, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("expected session.terminated(%s) before read err: %v", wantReason, err)
		}
		if op != ws.OpcodeText {
			continue
		}
		var msg presence.SignalMessage
		if err := json.Unmarshal(payload, &msg); err != nil {
			t.Fatalf("unmarshal ws signal: %v", err)
		}
		if msg.Type == "session.terminated" {
			if msg.Reason != wantReason {
				t.Fatalf("session.terminated reason=%q, want %q", msg.Reason, wantReason)
			}
			return
		}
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

			srv, err := NewServer(ctx, cfg, WithLogger(logger), WithSessionVerifyInterval(50*time.Millisecond))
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

			// Origin header must be rejected on unauthenticated auth POST endpoints.
			for _, ep := range []struct {
				path string
				body string
			}{
				{"/api/v1/auth/register", `{"username":"mallory","password":"ValidPassword123!"}`},
				{"/api/v1/auth/login", fmt.Sprintf(`{"username":"alice","password":%q}`, pw1)},
				{"/api/v1/auth/refresh", `{"refresh_token":"dummy"}`},
			} {
				req, err := http.NewRequest(http.MethodPost, baseURL+ep.path, strings.NewReader(ep.body))
				if err != nil {
					t.Fatalf("new origin req: %v", err)
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", "https://evil.example")
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("origin req %s: %v", ep.path, err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("%s with Origin returned %d, want 403", ep.path, resp.StatusCode)
				}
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

			_, devPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("generate device key: %v", err)
			}
			ws0 := registerAndDialWS(t, client, baseURL, tok0.AccessToken, tok0.User.ID, "alice-host-1", devPriv)
			defer ws0.Close()

			code, disableOut, disableErr := runCLI(t, "", "user", "disable", "--config", cfgPath, "alice")
			if code != 0 {
				t.Fatalf("user disable exit=%d stdout=%q stderr=%q", code, disableOut, disableErr)
			}
			waitForWSTerminated(t, ws0, "revoked")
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

			ws1 := registerAndDialWS(t, client, baseURL, tok1.AccessToken, tok1.User.ID, "alice-host-1", devPriv)
			defer ws1.Close()

			code, passwdOut, passwdErr := runCLI(t, pw2+"\n", "user", "passwd", "--config", cfgPath, "--password-stdin", "alice")
			if code != 0 {
				t.Fatalf("user passwd exit=%d stdout=%q stderr=%q", code, passwdOut, passwdErr)
			}
			waitForWSTerminated(t, ws1, "revoked")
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
			status, raw = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/login",
				fmt.Sprintf(`{"username":"alice","password":%q}`, pw2), "")
			if status != http.StatusOK {
				t.Fatalf("login with new password = %d, want 200", status)
			}
			var tok2 httpTokenResp
			if err := json.Unmarshal(raw, &tok2); err != nil {
				t.Fatalf("unmarshal tok2: %v", err)
			}

			// In-process logout still publishes RevocationTypeFamily immediately.
			if status, _ := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/logout", "", tok2.AccessToken); status != http.StatusNoContent {
				t.Fatalf("logout status = %d, want 204", status)
			}
			evLogout := waitForEvent(t, eventCh)
			if evLogout.Type != auth.RevocationTypeFamily || evLogout.UserID != tok0.User.ID {
				t.Fatalf("unexpected logout revocation event: %+v", evLogout)
			}

			// Verify PruneExpiredSessions removes old revoked sessions.
			pruned, err := srv.Store().PruneExpiredSessions(ctx, time.Now().UTC().Add(time.Minute).UnixMilli())
			if err != nil || pruned == 0 {
				t.Fatalf("PruneExpiredSessions pruned=%d err=%v", pruned, err)
			}

			// Verify revoked device cannot be reactivated with the same revoked key (409).
			status, raw = httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/auth/login",
				fmt.Sprintf(`{"username":"alice","password":%q}`, pw2), "")
			if status != http.StatusOK {
				t.Fatalf("login tok3 = %d", status)
			}
			var tok3 httpTokenResp
			_ = json.Unmarshal(raw, &tok3)
			if status, _ := httpJSON(t, client, http.MethodDelete, baseURL+"/api/v1/devices/alice-host-1", "", tok3.AccessToken); status != http.StatusNoContent {
				t.Fatalf("delete device status=%d, want 204", status)
			}
			samePub := devPriv.Public().(ed25519.PublicKey)
			samePubHex := hex.EncodeToString(samePub)
			tsRev := time.Now().UTC().UnixMilli()
			sameSig := hex.EncodeToString(ed25519.Sign(devPriv, DevicePopMessage(tok3.User.ID, "alice-host-1", "linux", true, samePubHex, tsRev)))
			reviveBody := fmt.Sprintf(`{"device_id":"alice-host-1","name":"Revive","platform":"linux","can_host":true,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
				samePubHex, tsRev, sameSig)
			if status, _ := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register", reviveBody, tok3.AccessToken); status != http.StatusConflict {
				t.Fatalf("revoked same key re-register status=%d, want 409", status)
			}

			// Same owner with a fresh different key can re-register the revoked device_id.
			otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
			wsRe := registerAndDialWS(t, client, baseURL, tok3.AccessToken, tok3.User.ID, "alice-host-1", otherPriv)
			_ = wsRe.Close()

			// Overwriting an active device's public key must still fail with 409.
			thirdPub, thirdPriv, _ := ed25519.GenerateKey(rand.Reader)
			thirdPubHex := hex.EncodeToString(thirdPub)
			tsNow := time.Now().UTC().UnixMilli()
			thirdSig := hex.EncodeToString(ed25519.Sign(thirdPriv, DevicePopMessage(tok3.User.ID, "alice-host-1", "linux", true, thirdPubHex, tsNow)))
			conflictBody := fmt.Sprintf(`{"device_id":"alice-host-1","name":"Evil","platform":"linux","can_host":true,"identity_pubkey_hex":%q,"timestamp_ms":%d,"signature_hex":%q}`,
				thirdPubHex, tsNow, thirdSig)
			_ = otherPub
			if status, _ := httpJSON(t, client, http.MethodPost, baseURL+"/api/v1/devices/register", conflictBody, tok3.AccessToken); status != http.StatusConflict {
				t.Fatalf("active device different key overwrite status=%d, want 409", status)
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

func TestUserListReadOnlyDoesNotCreateSQLiteFile(t *testing.T) {
	missingDB := filepath.Join(t.TempDir(), "does-not-exist.db")
	cfgPath := writeConfig(t, fmt.Sprintf(`{"database":{"driver":"sqlite","path":%q}}`, missingDB))
	code, stdout, stderr := runCLI(t, "", "user", "list", "--config", cfgPath)
	if code != 0 || stdout != "" {
		t.Fatalf("user list missing db exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if _, err := os.Stat(missingDB); !os.IsNotExist(err) {
		t.Fatalf("user list unexpectedly created %s (err=%v)", missingDB, err)
	}
}

func TestUserListOnReadOnlySQLiteFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ro")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbPath := filepath.Join(dir, "users.db")
	st, err := store.Open(context.Background(), store.Config{Driver: store.DriverSQLite, Path: dbPath})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := st.CreateUser(context.Background(), "readonlyuser", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", time.Now().UTC().UnixMilli()); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	if err := os.Chmod(dbPath, 0o444); err != nil {
		t.Fatalf("chmod db: %v", err)
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
		_ = os.Chmod(dbPath, 0o600)
	})

	cfgPath := writeConfig(t, fmt.Sprintf(`{"database":{"driver":"sqlite","path":%q}}`, dbPath))
	code, stdout, stderr := runCLI(t, "", "user", "list", "--config", cfgPath)
	if code != 0 || !strings.Contains(stdout, "readonlyuser") {
		t.Fatalf("user list on read-only db exit=%d stdout=%q stderr=%q", code, stdout, stderr)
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
