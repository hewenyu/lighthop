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

	_ "github.com/jackc/pgx/v5/stdlib"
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

func BuildSQLiteURI(path string) (string, error) {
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
	return "file:" + escaped + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_txlock=immediate", nil
}

type Store struct {
	driver string
	db     *sql.DB
}

func Open(ctx context.Context, cfg Config) (*Store, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	switch cfg.Driver {
	case DriverSQLite:
		return openSQLite(ctx, cfg.Path)
	case DriverPostgres:
		return openPostgres(ctx, cfg.DSN)
	default:
		return nil, fmt.Errorf("unsupported database driver %q", cfg.Driver)
	}
}

func openSQLite(ctx context.Context, path string) (*Store, error) {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create sqlite directory %s: %w", dir, err)
		}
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
	return &Store{driver: DriverSQLite, db: db}, nil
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

func openPostgres(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{driver: DriverPostgres, db: db}, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) Driver() string {
	return s.driver
}

func (s *Store) DB() *sql.DB {
	return s.db
}
