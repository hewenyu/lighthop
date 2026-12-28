package store

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	ErrNotFound      = errors.New("store: not found")
	ErrConflict      = errors.New("store: conflict")
	ErrForeignKey    = errors.New("store: foreign key violation")
	ErrConstraint    = errors.New("store: constraint violation")
	ErrBusy          = errors.New("store: database busy")
	ErrTokenReplayed     = errors.New("store: refresh token replayed")
	ErrUserInactive      = errors.New("store: user inactive or credentials changed")
	ErrDeviceKeyConflict = errors.New("store: device public key immutable")
	ErrDeviceRevoked     = errors.New("store: revoked device key cannot be reused")
	ErrForbidden         = errors.New("store: forbidden")
)

func MapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	var sqErr *sqlite.Error
	if errors.As(err, &sqErr) {
		code := sqErr.Code()
		switch code {
		case sqlite3.SQLITE_CONSTRAINT_UNIQUE, sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY:
			return fmt.Errorf("%w: %w", ErrConflict, err)
		case sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
			return fmt.Errorf("%w: %w", ErrForeignKey, err)
		case sqlite3.SQLITE_CONSTRAINT_CHECK, sqlite3.SQLITE_CONSTRAINT_NOTNULL:
			return fmt.Errorf("%w: %w", ErrConstraint, err)
		}
		switch code & 0xff {
		case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
			return fmt.Errorf("%w: %w", ErrBusy, err)
		}
		return err
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return fmt.Errorf("%w: %w", ErrConflict, err)
		case "23503":
			return fmt.Errorf("%w: %w", ErrForeignKey, err)
		case "23514", "23502":
			return fmt.Errorf("%w: %w", ErrConstraint, err)
		case "40001", "40P01", "55P03":
			return fmt.Errorf("%w: %w", ErrBusy, err)
		}
		return err
	}
	return err
}
