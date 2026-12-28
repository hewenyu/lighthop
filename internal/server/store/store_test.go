package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func forEachStore(t *testing.T, fn func(t *testing.T, st *store.Store)) {
	t.Helper()
	drivers := []string{store.DriverSQLite, store.DriverPostgres}
	for _, drv := range drivers {
		drv := drv
		t.Run(drv, func(t *testing.T) {
			ctx := context.Background()
			var cfg store.Config
			if drv == store.DriverSQLite {
				cfg = store.Config{
					Driver: store.DriverSQLite,
					Path:   filepath.Join(t.TempDir(), "test.db"),
				}
			} else {
				cfg = store.Config{
					Driver: store.DriverPostgres,
					DSN:    testPG.NewSchemaDSN(t),
				}
			}
			st, err := store.Open(ctx, cfg)
			if err != nil {
				t.Fatalf("store.Open(%s): %v", drv, err)
			}
			t.Cleanup(func() {
				if err := st.Close(); err != nil {
					t.Errorf("store.Close(%s): %v", drv, err)
				}
			})
			if err := st.Migrate(ctx); err != nil {
				t.Fatalf("store.Migrate(%s): %v", drv, err)
			}
			fn(t, st)
		})
	}
}

func TestSQLiteURIAndPragmas(t *testing.T) {
	if _, err := store.Open(context.Background(), store.Config{Driver: store.DriverSQLite, Path: ":memory:"}); err == nil {
		t.Fatal("expected :memory: to be rejected")
	}
	if _, err := store.Open(context.Background(), store.Config{Driver: store.DriverSQLite, Path: "file:evil.db?_pragma=foreign_keys(OFF)"}); err == nil {
		t.Fatal("expected raw file: URI to be rejected")
	}

	specialPath := filepath.Join(t.TempDir(), "db #1%test.db")
	st, err := store.Open(context.Background(), store.Config{Driver: store.DriverSQLite, Path: specialPath})
	if err != nil {
		t.Fatalf("open sqlite with special characters in filename: %v", err)
	}
	defer func() { _ = st.Close() }()
	if _, err := os.Stat(specialPath); err != nil {
		t.Fatalf("expected sqlite file at %q: %v", specialPath, err)
	}

	var fk int
	if err := st.DB().QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("PRAGMA foreign_keys = %d, err = %v; want 1", fk, err)
	}
	var journalMode string
	if err := st.DB().QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil || !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("PRAGMA journal_mode = %q, err = %v; want wal", journalMode, err)
	}
	var busyTimeout int
	if err := st.DB().QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout); err != nil || busyTimeout < 5000 {
		t.Fatalf("PRAGMA busy_timeout = %d, err = %v; want >= 5000", busyTimeout, err)
	}
}

func TestForeignKeyAndConstraintErrorMapping(t *testing.T) {
	forEachStore(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		now := time.Now().UTC().UnixMilli()

		_, err := st.DB().ExecContext(ctx,
			`INSERT INTO auth_sessions (
				id, user_id, family_id, user_auth_version,
				access_hash, refresh_hash,
				created_at_ms, access_expires_at_ms, refresh_expires_at_ms
			) VALUES ($1, $2, $3, 1, $4, $5, $6, $7, $8)`,
			"01900000-0000-7000-8000-000000000001",
			"01900000-0000-7000-8000-999999999999",
			"01900000-0000-7000-8000-000000000002",
			strings.Repeat("a", 64),
			strings.Repeat("b", 64),
			now, now+60000, now+120000,
		)
		mapped := store.MapError(err)
		if !errors.Is(mapped, store.ErrForeignKey) {
			t.Fatalf("insert orphan session: err = %v, want ErrForeignKey", mapped)
		}

		_, err = st.CreateUser(ctx, "UpperCase", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", now)
		if !errors.Is(err, store.ErrConstraint) {
			t.Fatalf("insert uppercase username: err = %v, want ErrConstraint", err)
		}

		if _, err := st.CreateUser(ctx, "alice", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", now); err != nil {
			t.Fatalf("create alice: %v", err)
		}
		if _, err := st.CreateUser(ctx, "alice", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", now); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("duplicate username: err = %v, want ErrConflict", err)
		}
	})
}

func TestMigrationIdempotencyAndTamperRejection(t *testing.T) {
	forEachStore(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("second Migrate: %v", err)
		}

		if _, err := st.DB().ExecContext(ctx, "INSERT INTO schema_migrations (version, checksum, applied_at_ms) VALUES (999, 'deadbeef', 1)"); err != nil {
			t.Fatalf("insert future migration: %v", err)
		}
		if err := st.Migrate(ctx); err == nil {
			t.Fatal("expected unknown future migration version to fail")
		}
		if _, err := st.DB().ExecContext(ctx, "DELETE FROM schema_migrations WHERE version = 999"); err != nil {
			t.Fatalf("cleanup future migration: %v", err)
		}

		if _, err := st.DB().ExecContext(ctx, "UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 1"); err != nil {
			t.Fatalf("tamper checksum: %v", err)
		}
		if err := st.Migrate(ctx); err == nil {
			t.Fatal("expected tampered migration checksum to fail")
		}
	})
}

func TestConcurrentCreateUserConflict(t *testing.T) {
	forEachStore(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		now := time.Now().UTC().UnixMilli()
		const workers = 20
		var wg sync.WaitGroup
		var created atomic.Int32
		var conflicts atomic.Int32
		var unexpected atomic.Int32

		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := st.CreateUser(ctx, "admin", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", now)
				if err == nil {
					created.Add(1)
				} else if errors.Is(err, store.ErrConflict) {
					conflicts.Add(1)
				} else {
					t.Errorf("unexpected error: %v", err)
					unexpected.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()

		if created.Load() != 1 || conflicts.Load() != workers-1 || unexpected.Load() != 0 {
			t.Fatalf("created=%d conflicts=%d unexpected=%d, want 1/%d/0", created.Load(), conflicts.Load(), unexpected.Load(), workers-1)
		}
	})
}

func TestBuildSQLiteURIEscaping(t *testing.T) {
	cases := []struct {
		name       string
		input      string
		wantPrefix string
	}{
		{
			name:       "special characters",
			input:      "/tmp/dir with space/db #1?%test.db",
			wantPrefix: "file:/tmp/dir with space/db %231%3F%25test.db?",
		},
		{
			name:       "windows drive path",
			input:      `C:\dir\a #1?%b.db`,
			wantPrefix: "file:C:/dir/a %231%3F%25b.db?",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := store.BuildSQLiteURI(tc.input)
			if err != nil {
				t.Fatalf("BuildSQLiteURI(%q): %v", tc.input, err)
			}
			if !strings.HasPrefix(got, tc.wantPrefix) {
				t.Fatalf("BuildSQLiteURI(%q) = %q, want prefix %q", tc.input, got, tc.wantPrefix)
			}
			for _, pragma := range []string{"_pragma=busy_timeout(5000)", "_pragma=foreign_keys(ON)", "_pragma=journal_mode(WAL)", "_txlock=immediate"} {
				if !strings.Contains(got, pragma) {
					t.Fatalf("BuildSQLiteURI(%q) missing %q: %q", tc.input, pragma, got)
				}
			}
		})
	}
}

func testHash(tag string) string {
	return fmt.Sprintf("%064x", tag)
}

func TestConcurrentRotateVsReplayOldToken(t *testing.T) {
	forEachStore(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		now := time.Now().UTC().UnixMilli()
		u, err := st.CreateUser(ctx, "race_replay", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", now)
		if err != nil {
			t.Fatalf("create user: %v", err)
		}

		for round := 0; round < 30; round++ {
			s0, err := st.CreateSessionForActiveUser(
				ctx, u.ID, u.AuthVersion,
				testHash(fmt.Sprintf("r%d-a0", round)),
				testHash(fmt.Sprintf("r%d-r0", round)),
				now, now+60000, now+120000,
			)
			if err != nil {
				t.Fatalf("round %d create s0: %v", round, err)
			}
			rot1, err := st.RotateRefreshToken(
				ctx, s0.RefreshHash,
				testHash(fmt.Sprintf("r%d-a1", round)),
				testHash(fmt.Sprintf("r%d-r1", round)),
				now+1, now+60001,
			)
			if err != nil {
				t.Fatalf("round %d rotate s0->s1: %v", round, err)
			}
			s1 := rot1.Session
			s2Access := testHash(fmt.Sprintf("r%d-a2", round))
			s2Refresh := testHash(fmt.Sprintf("r%d-r2", round))

			var (
				wg        sync.WaitGroup
				rotErr    error
				replayErr error
			)
			start := make(chan struct{})
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				_, rotErr = st.RotateRefreshToken(ctx, s1.RefreshHash, s2Access, s2Refresh, now+2, now+60002)
			}()
			go func() {
				defer wg.Done()
				<-start
				_, replayErr = st.RotateRefreshToken(
					ctx, s0.RefreshHash,
					testHash(fmt.Sprintf("r%d-rep-a", round)),
					testHash(fmt.Sprintf("r%d-rep-r", round)),
					now+2, now+60002,
				)
			}()
			close(start)
			wg.Wait()

			if !errors.Is(replayErr, store.ErrTokenReplayed) {
				t.Fatalf("round %d replay err = %v, want ErrTokenReplayed", round, replayErr)
			}
			if rotErr != nil && !errors.Is(rotErr, store.ErrNotFound) {
				t.Fatalf("round %d rotate err = %v, want nil or ErrNotFound", round, rotErr)
			}
			if _, _, err := st.LookupActiveAccessSession(ctx, s2Access, now+2); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("round %d s2 survived replay revocation: err = %v", round, err)
			}
			var unrevoked int
			if err := st.DB().QueryRowContext(ctx,
				"SELECT COUNT(*) FROM auth_sessions WHERE family_id = $1 AND revoked_at_ms IS NULL",
				s0.FamilyID,
			).Scan(&unrevoked); err != nil {
				t.Fatalf("round %d count unrevoked: %v", round, err)
			}
			if unrevoked != 0 {
				t.Fatalf("round %d family %s still has %d unrevoked sessions", round, s0.FamilyID, unrevoked)
			}
		}
	})
}

func TestConcurrentDualReplayNoDeadlock(t *testing.T) {
	forEachStore(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		now := time.Now().UTC().UnixMilli()
		u, err := st.CreateUser(ctx, "race_dual_replay", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", now)
		if err != nil {
			t.Fatalf("create user: %v", err)
		}

		for round := 0; round < 30; round++ {
			s0, err := st.CreateSessionForActiveUser(
				ctx, u.ID, u.AuthVersion,
				testHash(fmt.Sprintf("d%d-a0", round)),
				testHash(fmt.Sprintf("d%d-r0", round)),
				now, now+60000, now+120000,
			)
			if err != nil {
				t.Fatalf("round %d create s0: %v", round, err)
			}
			rot1, err := st.RotateRefreshToken(
				ctx, s0.RefreshHash,
				testHash(fmt.Sprintf("d%d-a1", round)),
				testHash(fmt.Sprintf("d%d-r1", round)),
				now+1, now+60001,
			)
			if err != nil {
				t.Fatalf("round %d rotate s0->s1: %v", round, err)
			}
			rot2, err := st.RotateRefreshToken(
				ctx, rot1.Session.RefreshHash,
				testHash(fmt.Sprintf("d%d-a2", round)),
				testHash(fmt.Sprintf("d%d-r2", round)),
				now+2, now+60002,
			)
			if err != nil {
				t.Fatalf("round %d rotate s1->s2: %v", round, err)
			}

			var (
				wg   sync.WaitGroup
				err0 error
				err1 error
			)
			start := make(chan struct{})
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				_, err0 = st.RotateRefreshToken(
					ctx, s0.RefreshHash,
					testHash(fmt.Sprintf("d%d-x0a", round)),
					testHash(fmt.Sprintf("d%d-x0r", round)),
					now+3, now+60003,
				)
			}()
			go func() {
				defer wg.Done()
				<-start
				_, err1 = st.RotateRefreshToken(
					ctx, rot1.Session.RefreshHash,
					testHash(fmt.Sprintf("d%d-x1a", round)),
					testHash(fmt.Sprintf("d%d-x1r", round)),
					now+3, now+60003,
				)
			}()
			close(start)
			wg.Wait()

			replayedCount := 0
			for _, e := range []error{err0, err1} {
				if errors.Is(e, store.ErrTokenReplayed) {
					replayedCount++
				} else if !errors.Is(e, store.ErrNotFound) {
					t.Fatalf("round %d unexpected dual replay err = %v", round, e)
				}
			}
			if replayedCount != 1 {
				t.Fatalf("round %d replayedCount = %d (err0=%v err1=%v), want 1", round, replayedCount, err0, err1)
			}
			if _, _, err := st.LookupActiveAccessSession(ctx, rot2.Session.AccessHash, now+3); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("round %d s2 still active after dual replay: err = %v", round, err)
			}
			var unrevoked int
			if err := st.DB().QueryRowContext(ctx,
				"SELECT COUNT(*) FROM auth_sessions WHERE family_id = $1 AND revoked_at_ms IS NULL",
				s0.FamilyID,
			).Scan(&unrevoked); err != nil {
				t.Fatalf("round %d count unrevoked: %v", round, err)
			}
			if unrevoked != 0 {
				t.Fatalf("round %d family still has %d unrevoked sessions", round, unrevoked)
			}
		}
	})
}

func TestConcurrentLogoutVsRotate(t *testing.T) {
	forEachStore(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		now := time.Now().UTC().UnixMilli()
		u, err := st.CreateUser(ctx, "race_logout", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", now)
		if err != nil {
			t.Fatalf("create user: %v", err)
		}

		for round := 0; round < 30; round++ {
			s0, err := st.CreateSessionForActiveUser(
				ctx, u.ID, u.AuthVersion,
				testHash(fmt.Sprintf("l%d-a0", round)),
				testHash(fmt.Sprintf("l%d-r0", round)),
				now, now+60000, now+120000,
			)
			if err != nil {
				t.Fatalf("round %d create s0: %v", round, err)
			}
			rot1, err := st.RotateRefreshToken(
				ctx, s0.RefreshHash,
				testHash(fmt.Sprintf("l%d-a1", round)),
				testHash(fmt.Sprintf("l%d-r1", round)),
				now+1, now+60001,
			)
			if err != nil {
				t.Fatalf("round %d rotate s0->s1: %v", round, err)
			}
			s1 := rot1.Session
			s2Access := testHash(fmt.Sprintf("l%d-a2", round))
			s2Refresh := testHash(fmt.Sprintf("l%d-r2", round))

			var (
				wg        sync.WaitGroup
				logoutErr error
				rotErr    error
			)
			start := make(chan struct{})
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				_, _, _, logoutErr = st.RevokeSessionFamilyByAccessHash(ctx, s1.AccessHash, now+2)
			}()
			go func() {
				defer wg.Done()
				<-start
				_, rotErr = st.RotateRefreshToken(ctx, s1.RefreshHash, s2Access, s2Refresh, now+2, now+60002)
			}()
			close(start)
			wg.Wait()

			if logoutErr != nil && !errors.Is(logoutErr, store.ErrNotFound) {
				t.Fatalf("round %d logout err = %v", round, logoutErr)
			}
			if rotErr != nil && !errors.Is(rotErr, store.ErrNotFound) {
				t.Fatalf("round %d rotate err = %v", round, rotErr)
			}
			if (logoutErr == nil) == (rotErr == nil) {
				t.Fatalf("round %d expected mutual exclusion between logout (%v) and rotate (%v)", round, logoutErr, rotErr)
			}
			if logoutErr == nil {
				if _, _, err := st.LookupActiveAccessSession(ctx, s2Access, now+2); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("round %d s2 active after logout succeeded: err = %v", round, err)
				}
			}
		}
	})
}

func TestConcurrentCreateSessionVsDisableUser(t *testing.T) {
	forEachStore(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		now := time.Now().UTC().UnixMilli()

		for round := 0; round < 30; round++ {
			username := fmt.Sprintf("race_disable_%d", round)
			u, err := st.CreateUser(ctx, username, "$argon2id$v=19$m=8192,t=1,p=1$salt$key", now)
			if err != nil {
				t.Fatalf("round %d create user: %v", round, err)
			}

			const creators = 4
			var (
				wg         sync.WaitGroup
				disableErr error
				accesses   = make([]string, creators)
			)
			start := make(chan struct{})
			wg.Add(creators + 1)
			go func() {
				defer wg.Done()
				<-start
				_, disableErr = st.DisableUserAndRevoke(ctx, username, now+1)
			}()
			for i := 0; i < creators; i++ {
				i := i
				accesses[i] = testHash(fmt.Sprintf("c%d-a%d", round, i))
				go func() {
					defer wg.Done()
					<-start
					_, err := st.CreateSessionForActiveUser(
						ctx, u.ID, u.AuthVersion,
						accesses[i],
						testHash(fmt.Sprintf("c%d-r%d", round, i)),
						now+1, now+60001, now+120001,
					)
					if err != nil && !errors.Is(err, store.ErrUserInactive) {
						t.Errorf("round %d creator %d unexpected err = %v", round, i, err)
					}
				}()
			}
			close(start)
			wg.Wait()

			if disableErr != nil {
				t.Fatalf("round %d disable err = %v", round, disableErr)
			}
			var unrevoked int
			if err := st.DB().QueryRowContext(ctx,
				"SELECT COUNT(*) FROM auth_sessions WHERE user_id = $1 AND revoked_at_ms IS NULL",
				u.ID,
			).Scan(&unrevoked); err != nil {
				t.Fatalf("round %d count unrevoked: %v", round, err)
			}
			if unrevoked != 0 {
				t.Fatalf("round %d disabled user still has %d unrevoked sessions", round, unrevoked)
			}
			for _, a := range accesses {
				if _, _, err := st.LookupActiveAccessSession(ctx, a, now+1); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("round %d session active after disable: err = %v", round, err)
				}
			}
		}
	})
}

func TestRotatedAncestorPruningBoundedAndReplayPreserved(t *testing.T) {
	forEachStore(t, func(t *testing.T, st *store.Store) {
		ctx := context.Background()
		now := time.Now().UTC().UnixMilli()
		u, err := st.CreateUser(ctx, "rot_bound", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", now)
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		s0, err := st.CreateSessionForActiveUser(
			ctx, u.ID, u.AuthVersion,
			testHash("rb-a0"), testHash("rb-r0"),
			now, now+60000, now+30*24*3600*1000,
		)
		if err != nil {
			t.Fatalf("create s0: %v", err)
		}
		curRefresh := s0.RefreshHash
		refreshHistory := []string{curRefresh}
		for i := 1; i <= 40; i++ {
			rot, err := st.RotateRefreshToken(
				ctx, curRefresh,
				testHash(fmt.Sprintf("rb-a%d", i)),
				testHash(fmt.Sprintf("rb-r%d", i)),
				now+int64(i), now+int64(i)+60000,
			)
			if err != nil {
				t.Fatalf("rotate %d: %v", i, err)
			}
			curRefresh = rot.Session.RefreshHash
			refreshHistory = append(refreshHistory, curRefresh)
		}

		if _, err := st.PruneExpiredSessions(ctx, now+100); err != nil {
			t.Fatalf("PruneExpiredSessions: %v", err)
		}

		var total int
		if err := st.DB().QueryRowContext(ctx,
			"SELECT COUNT(*) FROM auth_sessions WHERE family_id = $1",
			s0.FamilyID,
		).Scan(&total); err != nil {
			t.Fatalf("count family sessions: %v", err)
		}
		if total > 17 {
			t.Fatalf("family retained %d rows (want <= 17: 1 active + 16 rotated ancestors)", total)
		}

		// Replaying a recent rotated ancestor (latest 16) must still trigger ErrTokenReplayed and revoke family.
		recentRotated := refreshHistory[len(refreshHistory)-2]
		if _, err := st.RotateRefreshToken(ctx, recentRotated, testHash("rb-rep-a"), testHash("rb-rep-r"), now+200, now+60200); !errors.Is(err, store.ErrTokenReplayed) {
			t.Fatalf("replay recent rotated err = %v, want ErrTokenReplayed", err)
		}
	})
}

func TestSQLiteBareFilenamePermissions0600(t *testing.T) {
	dir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	st, err := store.Open(context.Background(), store.Config{Driver: store.DriverSQLite, Path: "lighthop.db"})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	info, err := os.Stat("lighthop.db")
	if err != nil {
		t.Fatalf("stat lighthop.db: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("lighthop.db permissions = %04o, want 0600", perm)
	}
}

func TestOpenReadOnlyRejectsWrites(t *testing.T) {
	for _, drv := range []string{store.DriverSQLite, store.DriverPostgres} {
		drv := drv
		t.Run(drv, func(t *testing.T) {
			ctx := context.Background()
			var cfg store.Config
			if drv == store.DriverSQLite {
				cfg = store.Config{Driver: store.DriverSQLite, Path: filepath.Join(t.TempDir(), "ro.db")}
			} else {
				cfg = store.Config{Driver: store.DriverPostgres, DSN: testPG.NewSchemaDSN(t)}
			}
			rw, err := store.Open(ctx, cfg)
			if err != nil {
				t.Fatalf("open rw: %v", err)
			}
			if err := rw.Migrate(ctx); err != nil {
				_ = rw.Close()
				t.Fatalf("migrate: %v", err)
			}
			if drv == store.DriverSQLite && rw.DB().Stats().MaxOpenConnections != 1 {
				_ = rw.Close()
				t.Fatalf("sqlite writer MaxOpenConnections = %d, want 1", rw.DB().Stats().MaxOpenConnections)
			}
			if _, err := rw.CreateUser(ctx, "reader_ok", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", time.Now().UTC().UnixMilli()); err != nil {
				_ = rw.Close()
				t.Fatalf("seed user: %v", err)
			}
			if err := rw.Close(); err != nil {
				t.Fatalf("close rw: %v", err)
			}

			ro, err := store.OpenReadOnly(ctx, cfg)
			if err != nil {
				t.Fatalf("open ro: %v", err)
			}
			defer func() { _ = ro.Close() }()

			users, err := ro.ListUsers(ctx)
			if err != nil || len(users) != 1 || users[0].Username != "reader_ok" {
				t.Fatalf("ListUsers on ro store = (%+v, %v), want [reader_ok]", users, err)
			}
			if _, err := ro.CreateUser(ctx, "should_fail", "$argon2id$v=19$m=8192,t=1,p=1$salt$key", time.Now().UTC().UnixMilli()); err == nil {
				t.Fatal("expected write on read-only store to fail")
			}
		})
	}
}

