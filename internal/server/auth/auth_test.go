package auth_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hewenyu/lighthop/internal/server/auth"
	"github.com/hewenyu/lighthop/internal/server/pgtest"
	"github.com/hewenyu/lighthop/internal/server/store"
)

var testPG *pgtest.Cluster

var fastTestArgon2 = auth.Argon2Params{
	Memory:      8192,
	Iterations:  1,
	Parallelism: 1,
	SaltLength:  16,
	KeyLength:   32,
}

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

func forEachDriver(t *testing.T, fn func(t *testing.T, st *store.Store)) {
	t.Helper()
	for _, drv := range []string{store.DriverSQLite, store.DriverPostgres} {
		drv := drv
		t.Run(drv, func(t *testing.T) {
			ctx := context.Background()
			var cfg store.Config
			if drv == store.DriverSQLite {
				cfg = store.Config{Driver: store.DriverSQLite, Path: filepath.Join(t.TempDir(), "auth.db")}
			} else {
				cfg = store.Config{Driver: store.DriverPostgres, DSN: testPG.NewSchemaDSN(t)}
			}
			st, err := store.Open(ctx, cfg)
			if err != nil {
				t.Fatalf("open %s: %v", drv, err)
			}
			t.Cleanup(func() { _ = st.Close() })
			if err := st.Migrate(ctx); err != nil {
				t.Fatalf("migrate %s: %v", drv, err)
			}
			fn(t, st)
		})
	}
}

func newTestService(t *testing.T, st *store.Store, cfg auth.ServiceConfig) *auth.Service {
	t.Helper()
	if cfg.Hasher == nil {
		h, err := auth.NewPasswordHasher(fastTestArgon2, 4, 5*time.Second)
		if err != nil {
			t.Fatalf("new hasher: %v", err)
		}
		cfg.Hasher = h
	}
	svc, err := auth.NewService(st, cfg)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	return svc
}

func doJSON(t *testing.T, handler http.Handler, method, path, body, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

type authTokens struct {
	User struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	} `json:"user"`
	TokenType          string `json:"token_type"`
	AccessToken        string `json:"access_token"`
	RefreshToken       string `json:"refresh_token"`
	AccessExpiresAtMs  int64  `json:"access_expires_at_ms"`
	RefreshExpiresAtMs int64  `json:"refresh_expires_at_ms"`
}

func TestDefaultProductionArgon2idAndPHCValidation(t *testing.T) {
	hasher, err := auth.NewPasswordHasher(auth.DefaultArgon2Params(), 2, 5*time.Second)
	if err != nil {
		t.Fatalf("default argon2id hasher: %v", err)
	}
	pw := "  leading-and-trailing-space-pw!  "
	phc, err := hasher.Hash(context.Background(), pw)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(phc, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("unexpected phc prefix: %s", phc)
	}
	ok, err := hasher.Verify(context.Background(), pw, phc)
	if err != nil || !ok {
		t.Fatalf("verify exact password = (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = hasher.Verify(context.Background(), strings.TrimSpace(pw), phc)
	if err != nil || ok {
		t.Fatalf("verify trimmed password = (%v, %v), want (false, nil)", ok, err)
	}

	for _, badPW := range []string{"short7!", strings.Repeat("a", 129), "has\x00nulbyte"} {
		if _, err := hasher.Hash(context.Background(), badPW); err == nil {
			t.Fatalf("expected invalid password %q to fail", badPW)
		}
	}

	malformedPHCs := []string{
		"",
		"$argon2i$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=18$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=0,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65536,t=0,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65536,t=3,p=0$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=4096,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65536,t=3,p=1$not-valid-b64!$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}
	for _, bad := range malformedPHCs {
		if ok, err := hasher.Verify(context.Background(), "valid-password", bad); err == nil || ok {
			t.Fatalf("malformed PHC %q returned (%v, %v), want error", bad, ok, err)
		}
	}
}

func TestRegistrationSwitchAndConcurrentCaseVariantConflict(t *testing.T) {
	forEachDriver(t, func(t *testing.T, st *store.Store) {
		closedSvc := newTestService(t, st, auth.ServiceConfig{AllowRegistration: false})
		rec := doJSON(t, closedSvc.Handler(), http.MethodPost, "/api/v1/auth/register",
			`{"username":"admin","password":"CorrectPassword123!"}`, "127.0.0.1:1234", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("closed register status = %d, want 403 (body=%s)", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("missing security headers: %v", rec.Header())
		}
		users, err := st.ListUsers(context.Background())
		if err != nil || len(users) != 0 {
			t.Fatalf("expected 0 users when registration disabled, got %d (err=%v)", len(users), err)
		}

		openSvc := newTestService(t, st, auth.ServiceConfig{AllowRegistration: true})
		handler := openSvc.Handler()
		variants := []string{"Admin", "admin", "  ADMIN  ", "aDmIn", "\tAdmin "}
		const workers = 20
		var wg sync.WaitGroup
		var created, conflicts, others atomic.Int32
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			i := i
			name := variants[i%len(variants)]
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				body := fmt.Sprintf(`{"username":%q,"password":"CorrectPassword123!"}`, name)
				r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/register", body, fmt.Sprintf("127.0.0.%d:2000", i+1), nil)
				switch r.Code {
				case http.StatusCreated:
					created.Add(1)
				case http.StatusConflict:
					conflicts.Add(1)
				default:
					t.Errorf("unexpected register status %d: %s", r.Code, r.Body.String())
					others.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()

		if created.Load() != 1 || conflicts.Load() != workers-1 || others.Load() != 0 {
			t.Fatalf("created=%d conflicts=%d others=%d, want 1/%d/0", created.Load(), conflicts.Load(), others.Load(), workers-1)
		}
	})
}

func TestRefreshRotationReplayDetectionAndConcurrency(t *testing.T) {
	forEachDriver(t, func(t *testing.T, st *store.Store) {
		var mu sync.Mutex
		var events []auth.RevocationEvent
		hub := auth.NewRevocationHub()
		hub.Subscribe(auth.RevocationObserverFunc(func(_ context.Context, ev auth.RevocationEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}))

		svc := newTestService(t, st, auth.ServiceConfig{
			AllowRegistration: true,
			Revocations:       hub,
		})
		handler := svc.Handler()

		reg := doJSON(t, handler, http.MethodPost, "/api/v1/auth/register",
			`{"username":"alice","password":"CorrectPassword123!"}`, "127.0.0.1:3000", nil)
		if reg.Code != http.StatusCreated {
			t.Fatalf("register = %d: %s", reg.Code, reg.Body.String())
		}

		login1 := doJSON(t, handler, http.MethodPost, "/api/v1/auth/login",
			`{"username":"Alice","password":"CorrectPassword123!"}`, "127.0.0.1:3001", nil)
		if login1.Code != http.StatusOK {
			t.Fatalf("login1 = %d: %s", login1.Code, login1.Body.String())
		}
		var tok0 authTokens
		if err := json.Unmarshal(login1.Body.Bytes(), &tok0); err != nil {
			t.Fatalf("unmarshal tok0: %v", err)
		}

		me0 := doJSON(t, handler, http.MethodGet, "/api/v1/auth/me", "", "127.0.0.1:3001",
			map[string]string{"Authorization": "Bearer " + tok0.AccessToken})
		if me0.Code != http.StatusOK {
			t.Fatalf("me0 = %d: %s", me0.Code, me0.Body.String())
		}

		ref1 := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
			fmt.Sprintf(`{"refresh_token":%q}`, tok0.RefreshToken), "127.0.0.1:3001", nil)
		if ref1.Code != http.StatusOK {
			t.Fatalf("ref1 = %d: %s", ref1.Code, ref1.Body.String())
		}
		var tok1 authTokens
		if err := json.Unmarshal(ref1.Body.Bytes(), &tok1); err != nil {
			t.Fatalf("unmarshal tok1: %v", err)
		}

		if r := doJSON(t, handler, http.MethodGet, "/api/v1/auth/me", "", "127.0.0.1:3001",
			map[string]string{"Authorization": "Bearer " + tok0.AccessToken}); r.Code != http.StatusUnauthorized {
			t.Fatalf("rotated old access token status = %d, want 401", r.Code)
		}
		if r := doJSON(t, handler, http.MethodGet, "/api/v1/auth/me", "", "127.0.0.1:3001",
			map[string]string{"Authorization": "Bearer " + tok1.AccessToken}); r.Code != http.StatusOK {
			t.Fatalf("new access token status = %d, want 200", r.Code)
		}

		replay := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
			fmt.Sprintf(`{"refresh_token":%q}`, tok0.RefreshToken), "127.0.0.1:3001", nil)
		if replay.Code != http.StatusUnauthorized {
			t.Fatalf("replay status = %d, want 401", replay.Code)
		}
		if r := doJSON(t, handler, http.MethodGet, "/api/v1/auth/me", "", "127.0.0.1:3001",
			map[string]string{"Authorization": "Bearer " + tok1.AccessToken}); r.Code != http.StatusUnauthorized {
			t.Fatalf("new access token after replay status = %d, want 401", r.Code)
		}
		if r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
			fmt.Sprintf(`{"refresh_token":%q}`, tok1.RefreshToken), "127.0.0.1:3001", nil); r.Code != http.StatusUnauthorized {
			t.Fatalf("new refresh token after replay status = %d, want 401", r.Code)
		}

		mu.Lock()
		if len(events) == 0 || events[len(events)-1].Type != auth.RevocationTypeFamily {
			t.Fatalf("expected family.revoked event, got %+v", events)
		}
		mu.Unlock()

		login2 := doJSON(t, handler, http.MethodPost, "/api/v1/auth/login",
			`{"username":"alice","password":"CorrectPassword123!"}`, "127.0.0.1:3002", nil)
		if login2.Code != http.StatusOK {
			t.Fatalf("login2 = %d: %s", login2.Code, login2.Body.String())
		}
		var shared authTokens
		if err := json.Unmarshal(login2.Body.Bytes(), &shared); err != nil {
			t.Fatalf("unmarshal shared: %v", err)
		}

		const workers = 20
		var wg sync.WaitGroup
		var okCount, unauthCount, otherCount atomic.Int32
		var winnerMu sync.Mutex
		var winner authTokens
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
					fmt.Sprintf(`{"refresh_token":%q}`, shared.RefreshToken), "127.0.0.1:3002", nil)
				switch r.Code {
				case http.StatusOK:
					okCount.Add(1)
					winnerMu.Lock()
					_ = json.Unmarshal(r.Body.Bytes(), &winner)
					winnerMu.Unlock()
				case http.StatusUnauthorized:
					unauthCount.Add(1)
				default:
					t.Errorf("unexpected concurrent refresh status %d: %s", r.Code, r.Body.String())
					otherCount.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()

		if okCount.Load() != 1 || unauthCount.Load() != workers-1 || otherCount.Load() != 0 {
			t.Fatalf("concurrent refresh ok=%d unauth=%d other=%d, want 1/%d/0", okCount.Load(), unauthCount.Load(), otherCount.Load(), workers-1)
		}
		if r := doJSON(t, handler, http.MethodGet, "/api/v1/auth/me", "", "127.0.0.1:3002",
			map[string]string{"Authorization": "Bearer " + winner.AccessToken}); r.Code != http.StatusUnauthorized {
			t.Fatalf("winner access token after concurrent replay status = %d, want 401", r.Code)
		}
		if r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
			fmt.Sprintf(`{"refresh_token":%q}`, winner.RefreshToken), "127.0.0.3:3002", nil); r.Code != http.StatusUnauthorized {
			t.Fatalf("winner refresh token after concurrent replay status = %d, want 401", r.Code)
		}

		for round := 0; round < 30; round++ {
			roundIP := fmt.Sprintf("127.0.1.%d:3100", round+1)
			rLogin := doJSON(t, handler, http.MethodPost, "/api/v1/auth/login",
				`{"username":"alice","password":"CorrectPassword123!"}`, roundIP, nil)
			if rLogin.Code != http.StatusOK {
				t.Fatalf("round %d login = %d", round, rLogin.Code)
			}
			var t0 authTokens
			if err := json.Unmarshal(rLogin.Body.Bytes(), &t0); err != nil {
				t.Fatalf("round %d unmarshal t0: %v", round, err)
			}
			r1 := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
				fmt.Sprintf(`{"refresh_token":%q}`, t0.RefreshToken), roundIP, nil)
			if r1.Code != http.StatusOK {
				t.Fatalf("round %d refresh t0 = %d", round, r1.Code)
			}
			var t1 authTokens
			if err := json.Unmarshal(r1.Body.Bytes(), &t1); err != nil {
				t.Fatalf("round %d unmarshal t1: %v", round, err)
			}

			var (
				roundWG    sync.WaitGroup
				logoutCode int
				rotCode    int
				t2         authTokens
			)
			goCh := make(chan struct{})
			roundWG.Add(2)
			go func() {
				defer roundWG.Done()
				<-goCh
				res := doJSON(t, handler, http.MethodPost, "/api/v1/auth/logout", "", roundIP,
					map[string]string{"Authorization": "Bearer " + t1.AccessToken})
				logoutCode = res.Code
			}()
			go func() {
				defer roundWG.Done()
				<-goCh
				res := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
					fmt.Sprintf(`{"refresh_token":%q}`, t1.RefreshToken), roundIP, nil)
				rotCode = res.Code
				if res.Code == http.StatusOK {
					_ = json.Unmarshal(res.Body.Bytes(), &t2)
				}
			}()
			close(goCh)
			roundWG.Wait()

			if logoutCode != http.StatusNoContent && logoutCode != http.StatusUnauthorized {
				t.Fatalf("round %d unexpected logout status = %d", round, logoutCode)
			}
			if rotCode != http.StatusOK && rotCode != http.StatusUnauthorized {
				t.Fatalf("round %d unexpected rotate status = %d", round, rotCode)
			}
			if logoutCode == http.StatusNoContent {
				if rotCode == http.StatusOK {
					if r := doJSON(t, handler, http.MethodGet, "/api/v1/auth/me", "", roundIP,
						map[string]string{"Authorization": "Bearer " + t2.AccessToken}); r.Code != http.StatusUnauthorized {
						t.Fatalf("round %d t2 survived logout 204: status = %d", round, r.Code)
					}
				}
			}
		}

		for round := 0; round < 30; round++ {
			roundIP := fmt.Sprintf("127.0.2.%d:3200", round+1)
			rLogin := doJSON(t, handler, http.MethodPost, "/api/v1/auth/login",
				`{"username":"alice","password":"CorrectPassword123!"}`, roundIP, nil)
			if rLogin.Code != http.StatusOK {
				t.Fatalf("dual replay round %d login = %d", round, rLogin.Code)
			}
			var t0, t1, t2 authTokens
			if err := json.Unmarshal(rLogin.Body.Bytes(), &t0); err != nil {
				t.Fatalf("unmarshal t0: %v", err)
			}
			r1 := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
				fmt.Sprintf(`{"refresh_token":%q}`, t0.RefreshToken), roundIP, nil)
			if r1.Code != http.StatusOK || json.Unmarshal(r1.Body.Bytes(), &t1) != nil {
				t.Fatalf("dual replay round %d refresh t0 = %d", round, r1.Code)
			}
			r2 := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
				fmt.Sprintf(`{"refresh_token":%q}`, t1.RefreshToken), roundIP, nil)
			if r2.Code != http.StatusOK || json.Unmarshal(r2.Body.Bytes(), &t2) != nil {
				t.Fatalf("dual replay round %d refresh t1 = %d", round, r2.Code)
			}

			var (
				roundWG sync.WaitGroup
				code0   int
				code1   int
			)
			goCh := make(chan struct{})
			roundWG.Add(2)
			go func() {
				defer roundWG.Done()
				<-goCh
				code0 = doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
					fmt.Sprintf(`{"refresh_token":%q}`, t0.RefreshToken), roundIP, nil).Code
			}()
			go func() {
				defer roundWG.Done()
				<-goCh
				code1 = doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
					fmt.Sprintf(`{"refresh_token":%q}`, t1.RefreshToken), roundIP, nil).Code
			}()
			close(goCh)
			roundWG.Wait()

			if code0 != http.StatusUnauthorized || code1 != http.StatusUnauthorized {
				t.Fatalf("dual replay round %d statuses = (%d, %d), want (401, 401)", round, code0, code1)
			}
			if r := doJSON(t, handler, http.MethodGet, "/api/v1/auth/me", "", roundIP,
				map[string]string{"Authorization": "Bearer " + t2.AccessToken}); r.Code != http.StatusUnauthorized {
				t.Fatalf("dual replay round %d t2 survived: status = %d", round, r.Code)
			}
		}
	})
}

func TestRateLimitAntiXFFSpoofBurstAndArgon2ConcurrencyGuard(t *testing.T) {
	forEachDriver(t, func(t *testing.T, st *store.Store) {
		svc := newTestService(t, st, auth.ServiceConfig{
			AllowRegistration: true,
			RateLimiter: auth.NewLoginRateLimiter(auth.RateLimiterConfig{
				Window:      60 * time.Second,
				MaxFailures: 5,
				MaxEntries:  256,
			}),
		})
		handler := svc.Handler()

		if r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/register",
			`{"username":"bob","password":"CorrectPassword123!"}`, "10.0.0.1:4000", nil); r.Code != http.StatusCreated {
			t.Fatalf("register bob = %d", r.Code)
		}

		for i := 0; i < 5; i++ {
			headers := map[string]string{
				"X-Forwarded-For": fmt.Sprintf("203.0.113.%d", i+10),
				"X-Real-IP":       fmt.Sprintf("198.51.100.%d", i+10),
			}
			r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/login",
				`{"username":"bob","password":"WrongPassword123!"}`, "10.0.0.1:5000", headers)
			if r.Code != http.StatusUnauthorized {
				t.Fatalf("attempt %d status = %d, want 401", i+1, r.Code)
			}
		}

		r6 := doJSON(t, handler, http.MethodPost, "/api/v1/auth/login",
			`{"username":"bob","password":"CorrectPassword123!"}`, "10.0.0.1:5001",
			map[string]string{"X-Forwarded-For": "192.0.2.99", "X-Real-IP": "192.0.2.100"})
		if r6.Code != http.StatusTooManyRequests {
			t.Fatalf("6th attempt status = %d, want 429 (body=%s)", r6.Code, r6.Body.String())
		}
		if r6.Header().Get("Retry-After") == "" {
			t.Fatal("expected Retry-After header on 429 response")
		}

		for i := 0; i < 5; i++ {
			r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/login",
				`{"username":"bob","password":"WrongPassword123!"}`,
				fmt.Sprintf("[2001:db8:abcd:1234::%x]:6000", i+1), nil)
			if r.Code != http.StatusUnauthorized {
				t.Fatalf("ipv6 attempt %d status = %d, want 401", i+1, r.Code)
			}
		}
		r6v6 := doJSON(t, handler, http.MethodPost, "/api/v1/auth/login",
			`{"username":"bob","password":"WrongPassword123!"}`, "[2001:db8:abcd:1234::9999]:6000", nil)
		if r6v6.Code != http.StatusTooManyRequests {
			t.Fatalf("ipv6 6th attempt status = %d, want 429", r6v6.Code)
		}

		trustedRL := auth.NewLoginRateLimiter(auth.RateLimiterConfig{
			TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		})
		reqTrusted := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		reqTrusted.RemoteAddr = "10.1.2.3:9000"
		reqTrusted.Header.Set("X-Forwarded-For", "1.1.1.1, 198.51.100.42, 10.9.9.9")
		if got := trustedRL.ClientKey(reqTrusted); got != "198.51.100.42" {
			t.Fatalf("trusted proxy ClientKey = %q, want 198.51.100.42", got)
		}

		burstHasher, err := auth.NewPasswordHasher(auth.DefaultArgon2Params(), 5, 5*time.Second)
		if err != nil {
			t.Fatalf("burst hasher: %v", err)
		}
		burstSvc, err := auth.NewService(st, auth.ServiceConfig{
			Hasher: burstHasher,
			RateLimiter: auth.NewLoginRateLimiter(auth.RateLimiterConfig{
				Window:      60 * time.Second,
				MaxFailures: 5,
				MaxEntries:  256,
			}),
		})
		if err != nil {
			t.Fatalf("burst service: %v", err)
		}
		burstHandler := burstSvc.Handler()
		const burstWorkers = 25
		var burstWG sync.WaitGroup
		var burst401, burst429, burstOther atomic.Int32
		burstStart := make(chan struct{})
		for i := 0; i < burstWorkers; i++ {
			burstWG.Add(1)
			go func() {
				defer burstWG.Done()
				<-burstStart
				r := doJSON(t, burstHandler, http.MethodPost, "/api/v1/auth/login",
					`{"username":"bob","password":"WrongPassword123!"}`, "10.99.0.1:6500", nil)
				switch r.Code {
				case http.StatusUnauthorized:
					burst401.Add(1)
				case http.StatusTooManyRequests:
					if r.Header().Get("Retry-After") == "" {
						t.Errorf("429 missing Retry-After header")
					}
					burst429.Add(1)
				default:
					t.Errorf("unexpected burst status %d: %s", r.Code, r.Body.String())
					burstOther.Add(1)
				}
			}()
		}
		close(burstStart)
		burstWG.Wait()
		if burst401.Load() > 5 || burst401.Load() < 1 || burst401.Load()+burst429.Load() != burstWorkers || burstOther.Load() != 0 {
			t.Fatalf("burst 25 wrong logins: 401=%d 429=%d other=%d, want 401<=5 and remainder 429", burst401.Load(), burst429.Load(), burstOther.Load())
		}

		prodHasher, err := auth.NewPasswordHasher(auth.DefaultArgon2Params(), 1, 20*time.Millisecond)
		if err != nil {
			t.Fatalf("prod hasher: %v", err)
		}
		guardSvc, err := auth.NewService(st, auth.ServiceConfig{
			Hasher: prodHasher,
			RateLimiter: auth.NewLoginRateLimiter(auth.RateLimiterConfig{
				Window:      60 * time.Second,
				MaxFailures: 5,
			}),
		})
		if err != nil {
			t.Fatalf("guard service: %v", err)
		}
		guardHandler := guardSvc.Handler()

		var wg sync.WaitGroup
		var got401, got503 atomic.Int32
		var first503IPMu sync.Mutex
		var first503IP string
		start := make(chan struct{})
		for i := 0; i < 4; i++ {
			i := i
			ip := fmt.Sprintf("127.0.0.%d:7000", 50+i)
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				r := doJSON(t, guardHandler, http.MethodPost, "/api/v1/auth/login",
					fmt.Sprintf(`{"username":"nonexistent_%d","password":"SomePassword123!"}`, i),
					ip, nil)
				switch r.Code {
				case http.StatusUnauthorized:
					got401.Add(1)
				case http.StatusServiceUnavailable:
					if r.Header().Get("Retry-After") != "1" {
						t.Errorf("503 missing Retry-After: 1")
					}
					first503IPMu.Lock()
					if first503IP == "" {
						first503IP = ip
					}
					first503IPMu.Unlock()
					got503.Add(1)
				default:
					t.Errorf("unexpected status %d: %s", r.Code, r.Body.String())
				}
			}()
		}
		close(start)
		wg.Wait()

		if got401.Load() < 1 || got503.Load() < 1 {
			t.Fatalf("expected both 401 and 503 under concurrency cap=1, got 401=%d 503=%d", got401.Load(), got503.Load())
		}
		for i := 0; i < 5; i++ {
			r := doJSON(t, guardHandler, http.MethodPost, "/api/v1/auth/login",
				fmt.Sprintf(`{"username":"nonexistent_follow_%d","password":"SomePassword123!"}`, i),
				first503IP, nil)
			if r.Code != http.StatusUnauthorized {
				t.Fatalf("post-503 attempt %d status = %d, want 401 (503 should have released reservation)", i+1, r.Code)
			}
		}
		rOver := doJSON(t, guardHandler, http.MethodPost, "/api/v1/auth/login",
			`{"username":"nonexistent_follow_over","password":"SomePassword123!"}`,
			first503IP, nil)
		if rOver.Code != http.StatusTooManyRequests {
			t.Fatalf("attempt after exhausting remaining budget = %d, want 429", rOver.Code)
		}
	})
}

func TestProtocolHardeningLogoutAndBearerStrictness(t *testing.T) {
	forEachDriver(t, func(t *testing.T, st *store.Store) {
		var logoutEvent auth.RevocationEvent
		hub := auth.NewRevocationHub()
		hub.Subscribe(auth.RevocationObserverFunc(func(_ context.Context, ev auth.RevocationEvent) {
			logoutEvent = ev
		}))

		svc := newTestService(t, st, auth.ServiceConfig{
			AllowRegistration: true,
			Revocations:       hub,
		})
		handler := svc.Handler()

		if r := doJSON(t, handler, http.MethodGet, "/healthz", "", "127.0.0.1:8000", nil); r.Code != http.StatusOK {
			t.Fatalf("healthz = %d", r.Code)
		}

		huge := `{"username":"alice","password":"` + strings.Repeat("a", 17*1024) + `"}`
		if r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/register", huge, "127.0.0.1:8000", nil); r.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized body status = %d, want 413", r.Code)
		}

		for _, badBody := range []string{
			`{"username":"alice","password":"CorrectPassword123!","extra":1}`,
			`[]`,
			`null`,
			`{"username":"alice","password":"CorrectPassword123!"}{}`,
		} {
			if r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/register", badBody, "127.0.0.1:8000", nil); r.Code != http.StatusBadRequest {
				t.Fatalf("bad body %q status = %d, want 400", badBody, r.Code)
			}
		}

		if r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/register",
			`{"username":"charlie","password":"CorrectPassword123!"}`, "127.0.0.1:8000", nil); r.Code != http.StatusCreated {
			t.Fatalf("register = %d", r.Code)
		}
		login := doJSON(t, handler, http.MethodPost, "/api/v1/auth/login",
			`{"username":"charlie","password":"CorrectPassword123!"}`, "127.0.0.1:8000", nil)
		var tok authTokens
		if err := json.Unmarshal(login.Body.Bytes(), &tok); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}

		reqQuery := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me?token="+tok.AccessToken, nil)
		reqQuery.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		recQuery := httptest.NewRecorder()
		handler.ServeHTTP(recQuery, reqQuery)
		if recQuery.Code != http.StatusUnauthorized {
			t.Fatalf("query token status = %d, want 401", recQuery.Code)
		}

		reqMulti := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		reqMulti.Header.Add("Authorization", "Bearer "+tok.AccessToken)
		reqMulti.Header.Add("Authorization", "Bearer "+tok.AccessToken)
		recMulti := httptest.NewRecorder()
		handler.ServeHTTP(recMulti, reqMulti)
		if recMulti.Code != http.StatusUnauthorized {
			t.Fatalf("multiple Authorization headers status = %d, want 401", recMulti.Code)
		}

		logout := doJSON(t, handler, http.MethodPost, "/api/v1/auth/logout", "", "127.0.0.1:8000",
			map[string]string{"Authorization": "Bearer " + tok.AccessToken})
		if logout.Code != http.StatusNoContent {
			t.Fatalf("logout status = %d, want 204", logout.Code)
		}
		if logoutEvent.Type != auth.RevocationTypeFamily || logoutEvent.UserID != tok.User.ID {
			t.Fatalf("unexpected logout revocation event: %+v", logoutEvent)
		}
		if r := doJSON(t, handler, http.MethodGet, "/api/v1/auth/me", "", "127.0.0.1:8000",
			map[string]string{"Authorization": "Bearer " + tok.AccessToken}); r.Code != http.StatusUnauthorized {
			t.Fatalf("me after logout = %d, want 401", r.Code)
		}
		if r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
			fmt.Sprintf(`{"refresh_token":%q}`, tok.RefreshToken), "127.0.0.1:8000", nil); r.Code != http.StatusUnauthorized {
			t.Fatalf("refresh after logout = %d, want 401", r.Code)
		}
	})
}

func TestRegisterAndRefreshRateLimitsAndDuplicateSkipsArgon2(t *testing.T) {
	forEachDriver(t, func(t *testing.T, st *store.Store) {
		hasher, err := auth.NewPasswordHasher(fastTestArgon2, 1, 25*time.Millisecond)
		if err != nil {
			t.Fatalf("new hasher: %v", err)
		}
		svc := newTestService(t, st, auth.ServiceConfig{
			AllowRegistration: true,
			Hasher:            hasher,
		})
		handler := svc.Handler()

		if r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/register",
			`{"username":"takenuser","password":"CorrectPassword123!"}`, "198.51.100.1:1000", nil); r.Code != http.StatusCreated {
			t.Fatalf("seed register = %d: %s", r.Code, r.Body.String())
		}

		// Occupy the single Argon2id slot to prove duplicate username returns 409 without hashing.
		slowHasher, err := auth.NewPasswordHasher(auth.DefaultArgon2Params(), 1, 20*time.Millisecond)
		if err != nil {
			t.Fatalf("slow hasher: %v", err)
		}
		svcSlow := newTestService(t, st, auth.ServiceConfig{
			AllowRegistration: true,
			Hasher:            slowHasher,
		})
		slowHandler := svcSlow.Handler()
		holdDone := make(chan struct{})
		go func() {
			defer close(holdDone)
			_, _ = slowHasher.Hash(context.Background(), "HoldingSlotPassword123!")
		}()
		time.Sleep(10 * time.Millisecond)
		dup := doJSON(t, slowHandler, http.MethodPost, "/api/v1/auth/register",
			`{"username":"takenuser","password":"CorrectPassword123!"}`, "198.51.100.2:1000", nil)
		<-holdDone
		if dup.Code != http.StatusConflict {
			t.Fatalf("duplicate register under saturated hasher = %d, want 409 (body=%s)", dup.Code, dup.Body.String())
		}

		// Register endpoint must rate limit a single IP.
		var sawReg429 bool
		for i := 0; i < 15; i++ {
			r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/register",
				fmt.Sprintf(`{"username":"reguser%d","password":"CorrectPassword123!"}`, i), "198.51.100.50:1000", nil)
			if r.Code == http.StatusTooManyRequests {
				sawReg429 = true
				if r.Header().Get("Retry-After") == "" {
					t.Fatal("register 429 missing Retry-After")
				}
				break
			}
		}
		if !sawReg429 {
			t.Fatal("expected /api/v1/auth/register to rate limit repeated requests from one IP")
		}

		// Login and verify /refresh rate limits per family across distinct IPs.
		login := doJSON(t, handler, http.MethodPost, "/api/v1/auth/login",
			`{"username":"takenuser","password":"CorrectPassword123!"}`, "198.51.100.60:1000", nil)
		if login.Code != http.StatusOK {
			t.Fatalf("login = %d: %s", login.Code, login.Body.String())
		}
		var tok authTokens
		if err := json.Unmarshal(login.Body.Bytes(), &tok); err != nil {
			t.Fatalf("unmarshal tok: %v", err)
		}
		var sawFamily429 bool
		curRefresh := tok.RefreshToken
		for i := 0; i < 15; i++ {
			r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
				fmt.Sprintf(`{"refresh_token":%q}`, curRefresh), fmt.Sprintf("198.51.101.%d:1000", i+1), nil)
			if r.Code == http.StatusTooManyRequests {
				sawFamily429 = true
				if r.Header().Get("Retry-After") == "" {
					t.Fatal("refresh 429 missing Retry-After")
				}
				break
			}
			if r.Code != http.StatusOK {
				t.Fatalf("refresh %d = %d: %s", i, r.Code, r.Body.String())
			}
			var next authTokens
			if err := json.Unmarshal(r.Body.Bytes(), &next); err != nil {
				t.Fatalf("unmarshal next: %v", err)
			}
			curRefresh = next.RefreshToken
		}
		if !sawFamily429 {
			t.Fatal("expected /api/v1/auth/refresh to rate limit rotations per family across distinct IPs")
		}

		// Verify /refresh rate limits repeated bogus token failures from one IP.
		var sawRefreshFail429 bool
		for i := 0; i < 15; i++ {
			r := doJSON(t, handler, http.MethodPost, "/api/v1/auth/refresh",
				fmt.Sprintf(`{"refresh_token":"bogus-token-%d"}`, i), "198.51.100.70:1000", nil)
			if r.Code == http.StatusTooManyRequests {
				sawRefreshFail429 = true
				break
			}
		}
		if !sawRefreshFail429 {
			t.Fatal("expected /api/v1/auth/refresh to rate limit repeated invalid token failures per IP")
		}
	})
}

