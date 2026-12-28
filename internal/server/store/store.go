// Package store implements the dual-driver (SQLite and PostgreSQL) persistence layer for lighthop-server.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

const (
	DriverSQLite   = "sqlite"
	DriverPostgres = "postgres"
)

type Config struct {
	Driver string `json:"driver"`
	Path   string `json:"path,omitempty"`
	DSN    string `json:"dsn,omitempty"`
}

func DefaultConfig() Config {
	return Config{
		Driver: DriverSQLite,
		Path:   "lighthop.db",
	}
}

func (c Config) Validate() error {
	switch c.Driver {
	case DriverSQLite:
		trimmed := strings.TrimSpace(c.Path)
		if trimmed == "" {
			return errors.New("database.path is required when driver is sqlite")
		}
		lower := strings.ToLower(trimmed)
		if lower == ":memory:" || strings.HasPrefix(lower, "file:") {
			return fmt.Errorf("database.path %q must be a filesystem path, not a URI or :memory:", c.Path)
		}
		return nil
	case DriverPostgres:
		if strings.TrimSpace(c.DSN) == "" {
			return errors.New("database.dsn is required when driver is postgres")
		}
		return nil
	default:
		return fmt.Errorf("database.driver %q must be %q or %q", c.Driver, DriverSQLite, DriverPostgres)
	}
}

func escapeSQLitePath(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", errors.New("sqlite path is required")
	}
	lower := strings.ToLower(trimmed)
	if lower == ":memory:" || strings.HasPrefix(lower, "file:") {
		return "", fmt.Errorf("sqlite path %q must be a filesystem path", path)
	}
	slashed := filepath.ToSlash(trimmed)
	if len(slashed) >= 3 && ((slashed[0] >= 'a' && slashed[0] <= 'z') || (slashed[0] >= 'A' && slashed[0] <= 'Z')) && slashed[1] == ':' && slashed[2] == '\\' {
		slashed = strings.ReplaceAll(slashed, "\\", "/")
	}
	escaped := strings.NewReplacer(
		"%", "%25",
		"?", "%3F",
		"#", "%23",
	).Replace(slashed)
	return escaped, nil
}

func BuildSQLiteURI(path string) (string, error) {
	escaped, err := escapeSQLitePath(path)
	if err != nil {
		return "", err
	}
	return "file:" + escaped + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_txlock=immediate", nil
}

func BuildSQLiteReadOnlyURI(path string) (string, error) {
	escaped, err := escapeSQLitePath(path)
	if err != nil {
		return "", err
	}
	return "file:" + escaped + "?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(ON)&_pragma=foreign_keys(ON)", nil
}

type Store struct {
	driver   string
	db       *sql.DB
	readerDB *sql.DB
}

func Open(ctx context.Context, cfg Config) (*Store, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	switch cfg.Driver {
	case DriverSQLite:
		return openSQLite(ctx, cfg.Path)
	case DriverPostgres:
		return openPostgres(ctx, cfg.DSN, false)
	default:
		return nil, fmt.Errorf("unsupported database driver %q", cfg.Driver)
	}
}

func OpenReadOnly(ctx context.Context, cfg Config) (*Store, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	switch cfg.Driver {
	case DriverSQLite:
		return openSQLiteReadOnly(ctx, cfg.Path)
	case DriverPostgres:
		return openPostgres(ctx, cfg.DSN, true)
	default:
		return nil, fmt.Errorf("unsupported database driver %q", cfg.Driver)
	}
}

func ensureSQLiteFileMode(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open sqlite file %s: %w", path, err)
	}
	chmodErr := f.Chmod(0o600)
	closeErr := f.Close()
	if chmodErr != nil {
		return fmt.Errorf("chmod sqlite file %s: %w", path, chmodErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close sqlite file %s: %w", path, closeErr)
	}
	return nil
}

func openSQLite(ctx context.Context, path string) (*Store, error) {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create sqlite directory %s: %w", dir, err)
		}
	}
	// Create or tighten the DB file before sqlite opens it so bare CWD paths and sidecars stay 0600.
	if err := ensureSQLiteFileMode(path); err != nil {
		return nil, err
	}
	uri, err := BuildSQLiteURI(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	if err := verifySQLitePragmas(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}

	roURI, err := BuildSQLiteReadOnlyURI(path)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	readerDB, err := sql.Open("sqlite", roURI)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open sqlite reader pool: %w", err)
	}
	readerDB.SetMaxOpenConns(8)
	readerDB.SetMaxIdleConns(4)
	readerDB.SetConnMaxLifetime(0)
	if err := readerDB.PingContext(ctx); err != nil {
		_ = readerDB.Close()
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite reader pool: %w", err)
	}
	return &Store{driver: DriverSQLite, db: db, readerDB: readerDB}, nil
}

func openSQLiteReadOnly(ctx context.Context, path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("stat sqlite file %s: %w", path, err)
	}
	roURI, err := BuildSQLiteReadOnlyURI(path)
	if err != nil {
		return nil, err
	}
	openWithURI := func(uri string) (*sql.DB, error) {
		db, err := sql.Open("sqlite", uri)
		if err != nil {
			return nil, fmt.Errorf("open sqlite read-only: %w", err)
		}
		db.SetMaxOpenConns(4)
		db.SetMaxIdleConns(4)
		db.SetConnMaxLifetime(0)
		if err := db.PingContext(ctx); err != nil {
			_ = db.Close()
			return nil, err
		}
		return db, nil
	}
	db, err := openWithURI(roURI)
	if err != nil {
		// Checkpointed WAL databases on read-only mounts lack -wal/-shm sidecars, so SQLite cannot create -shm without immutable=1.
		_, walErr := os.Stat(path + "-wal")
		_, shmErr := os.Stat(path + "-shm")
		if errors.Is(walErr, os.ErrNotExist) && errors.Is(shmErr, os.ErrNotExist) {
			if immDB, immErr := openWithURI(roURI + "&immutable=1"); immErr == nil {
				return &Store{driver: DriverSQLite, db: immDB, readerDB: immDB}, nil
			}
		}
		return nil, fmt.Errorf("ping sqlite read-only: %w", err)
	}
	return &Store{driver: DriverSQLite, db: db, readerDB: db}, nil
}

func verifySQLitePragmas(ctx context.Context, db *sql.DB) error {
	var fk int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		return fmt.Errorf("read sqlite PRAGMA foreign_keys: %w", err)
	}
	if fk != 1 {
		return fmt.Errorf("sqlite PRAGMA foreign_keys = %d, want 1", fk)
	}
	var busyTimeout int
	if err := db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		return fmt.Errorf("read sqlite PRAGMA busy_timeout: %w", err)
	}
	if busyTimeout < 5000 {
		return fmt.Errorf("sqlite PRAGMA busy_timeout = %d, want >= 5000", busyTimeout)
	}
	var journalMode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		return fmt.Errorf("read sqlite PRAGMA journal_mode: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(journalMode), "wal") {
		return fmt.Errorf("sqlite PRAGMA journal_mode = %q, want wal", journalMode)
	}
	return nil
}

func openPostgres(ctx context.Context, dsn string, readOnly bool) (*Store, error) {
	var (
		db  *sql.DB
		err error
	)
	if readOnly {
		pgCfg, parseErr := pgx.ParseConfig(dsn)
		if parseErr != nil {
			return nil, fmt.Errorf("parse postgres dsn: %w", parseErr)
		}
		if pgCfg.RuntimeParams == nil {
			pgCfg.RuntimeParams = make(map[string]string)
		}
		pgCfg.RuntimeParams["default_transaction_read_only"] = "on"
		db = stdlib.OpenDB(*pgCfg)
	} else {
		db, err = sql.Open("pgx", dsn)
		if err != nil {
			return nil, fmt.Errorf("open postgres: %w", err)
		}
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{driver: DriverPostgres, db: db, readerDB: db}, nil
}

func (s *Store) readDB() *sql.DB {
	if s.readerDB != nil {
		return s.readerDB
	}
	return s.db
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.readerDB != nil && s.readerDB != s.db {
		if err := s.readerDB.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Store) Driver() string {
	return s.driver
}

func (s *Store) DB() *sql.DB {
	return s.db
}
