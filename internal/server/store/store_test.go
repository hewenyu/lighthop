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

	specialPath := filepath.Join(t.TempDir(), "db#1?%test.db")
	st, err := store.Open(context.Background(), store.Config{Driver: store.DriverSQLite, Path: specialPath})
	if err != nil {
		t.Fatalf("open sqlite with special characters in filename: %v", err)
	}
	defer func() { _ = st.Close() }()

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
