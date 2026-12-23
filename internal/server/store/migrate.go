package store

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type migration struct {
	version  int64
	name     string
	sql      string
	checksum string
}

func loadMigrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations: %w", err)
	}
	migrations := make([]migration, 0, len(entries))
	seen := make(map[int64]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(entry.Name(), "_")
		if !ok {
			return nil, fmt.Errorf("migration %q must be named <version>_<name>.sql", entry.Name())
		}
		version, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("migration %q has invalid version %q", entry.Name(), prefix)
		}
		if prev, dup := seen[version]; dup {
			return nil, fmt.Errorf("duplicate migration version %d (%s and %s)", version, prev, entry.Name())
		}
		seen[version] = entry.Name()
		raw, err := fs.ReadFile(migrationsFS, "migrations/"+entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %s: %w", entry.Name(), err)
		}
		normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
		sum := sha256.Sum256([]byte(normalized))
		migrations = append(migrations, migration{
			version:  version,
			name:     entry.Name(),
			sql:      normalized,
			checksum: hex.EncodeToString(sum[:]),
		})
	}
	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].version < migrations[j].version
	})
	return migrations, nil
}

func splitSQLStatements(script string) []string {
	parts := strings.Split(script, ";")
	stmts := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			stmts = append(stmts, trimmed)
		}
	}
	return stmts
}

func (s *Store) Migrate(ctx context.Context) error {
	migrations, err := loadMigrations()
	if err != nil {
		return err
	}
	byVersion := make(map[int64]migration, len(migrations))
	var maxVersion int64
	for _, m := range migrations {
		byVersion[m.version] = m
		if m.version > maxVersion {
			maxVersion = m.version
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return MapError(err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if s.driver == DriverPostgres {
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtext('lighthop_schema_migrations'), hashtext(current_schema()))"); err != nil {
			return fmt.Errorf("acquire postgres migration lock: %w", MapError(err))
		}
	}

	const createTableSQL = `CREATE TABLE IF NOT EXISTS schema_migrations (
		version BIGINT PRIMARY KEY,
		checksum TEXT NOT NULL,
		applied_at_ms BIGINT NOT NULL
	)`
	if _, err := tx.ExecContext(ctx, createTableSQL); err != nil {
		return fmt.Errorf("create schema_migrations: %w", MapError(err))
	}

	rows, err := tx.QueryContext(ctx, "SELECT version, checksum FROM schema_migrations ORDER BY version ASC")
	if err != nil {
		return fmt.Errorf("query schema_migrations: %w", MapError(err))
	}
	applied := make(map[int64]string)
	for rows.Next() {
		var version int64
		var checksum string
		if err := rows.Scan(&version, &checksum); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan schema_migrations: %w", err)
		}
		applied[version] = checksum
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate schema_migrations: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close schema_migrations rows: %w", err)
	}

	for version, checksum := range applied {
		m, known := byVersion[version]
		if !known {
			return fmt.Errorf("database contains unknown schema migration version %d (binary max %d)", version, maxVersion)
		}
		if checksum != m.checksum {
			return fmt.Errorf("schema migration %d (%s) checksum mismatch: database has %s, binary expects %s", version, m.name, checksum, m.checksum)
		}
	}

	nowMs := time.Now().UTC().UnixMilli()
	for _, m := range migrations {
		if _, alreadyApplied := applied[m.version]; alreadyApplied {
			continue
		}
		for _, stmt := range splitSQLStatements(m.sql) {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("apply migration %d (%s): %w", m.version, m.name, MapError(err))
			}
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO schema_migrations (version, checksum, applied_at_ms) VALUES ($1, $2, $3)",
			m.version, m.checksum, nowMs,
		); err != nil {
			return fmt.Errorf("record migration %d (%s): %w", m.version, m.name, MapError(err))
		}
	}

	if err := tx.Commit(); err != nil {
		return MapError(err)
	}
	return nil
}
