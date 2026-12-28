package store

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/google/uuid"
)

type User struct {
	ID           string
	Username     string
	PasswordPHC  string
	AuthVersion  int64
	CreatedAtMs  int64
	UpdatedAtMs  int64
	DisabledAtMs *int64
}

func (u User) Disabled() bool {
	return u.DisabledAtMs != nil
}

func newUUIDv7() (string, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("generate uuid v7: %w", err)
	}
	return id.String(), nil
}

func scanUser(scanner interface{ Scan(...any) error }) (User, error) {
	var u User
	var disabled sql.NullInt64
	err := scanner.Scan(
		&u.ID,
		&u.Username,
		&u.PasswordPHC,
		&u.AuthVersion,
		&u.CreatedAtMs,
		&u.UpdatedAtMs,
		&disabled,
	)
	if err != nil {
		return User{}, MapError(err)
	}
	if disabled.Valid {
		v := disabled.Int64
		u.DisabledAtMs = &v
	}
	return u, nil
}

func (s *Store) CreateUser(ctx context.Context, username, passwordPHC string, nowMs int64) (User, error) {
	id, err := newUUIDv7()
	if err != nil {
		return User{}, err
	}
	const q = `INSERT INTO users (id, username, password_phc, auth_version, created_at_ms, updated_at_ms, disabled_at_ms)
		VALUES ($1, $2, $3, 1, $4, $5, NULL)
		RETURNING id, username, password_phc, auth_version, created_at_ms, updated_at_ms, disabled_at_ms`
	return scanUser(s.db.QueryRowContext(ctx, q, id, username, passwordPHC, nowMs, nowMs))
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (User, error) {
	const q = `SELECT id, username, password_phc, auth_version, created_at_ms, updated_at_ms, disabled_at_ms
		FROM users WHERE username = $1`
	return scanUser(s.readDB().QueryRowContext(ctx, q, username))
}

func (s *Store) GetUserByID(ctx context.Context, id string) (User, error) {
	const q = `SELECT id, username, password_phc, auth_version, created_at_ms, updated_at_ms, disabled_at_ms
		FROM users WHERE id = $1`
	return scanUser(s.readDB().QueryRowContext(ctx, q, id))
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	const q = `SELECT id, username, password_phc, auth_version, created_at_ms, updated_at_ms, disabled_at_ms
		FROM users ORDER BY created_at_ms ASC, username ASC`
	rows, err := s.readDB().QueryContext(ctx, q)
	if err != nil {
		return nil, MapError(err)
	}
	defer func() {
		_ = rows.Close()
	}()
	users := make([]User, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, MapError(err)
	}
	return users, nil
}

func (s *Store) UpdateUserPasswordAndRevoke(ctx context.Context, username, newPasswordPHC string, nowMs int64) (User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, MapError(err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	const updateUser = `UPDATE users
		SET password_phc = $1, auth_version = auth_version + 1, updated_at_ms = $2
		WHERE username = $3
		RETURNING id, username, password_phc, auth_version, created_at_ms, updated_at_ms, disabled_at_ms`
	user, err := scanUser(tx.QueryRowContext(ctx, updateUser, newPasswordPHC, nowMs, username))
	if err != nil {
		return User{}, err
	}
	if _, err := tx.ExecContext(ctx,
		"UPDATE auth_sessions SET revoked_at_ms = $1 WHERE user_id = $2 AND revoked_at_ms IS NULL",
		nowMs, user.ID,
	); err != nil {
		return User{}, MapError(err)
	}
	if err := tx.Commit(); err != nil {
		return User{}, MapError(err)
	}
	return user, nil
}

func (s *Store) DisableUserAndRevoke(ctx context.Context, username string, nowMs int64) (User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, MapError(err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	const updateUser = `UPDATE users
		SET disabled_at_ms = COALESCE(disabled_at_ms, $1), auth_version = auth_version + 1, updated_at_ms = $2
		WHERE username = $3
		RETURNING id, username, password_phc, auth_version, created_at_ms, updated_at_ms, disabled_at_ms`
	user, err := scanUser(tx.QueryRowContext(ctx, updateUser, nowMs, nowMs, username))
	if err != nil {
		return User{}, err
	}
	if _, err := tx.ExecContext(ctx,
		"UPDATE auth_sessions SET revoked_at_ms = $1 WHERE user_id = $2 AND revoked_at_ms IS NULL",
		nowMs, user.ID,
	); err != nil {
		return User{}, MapError(err)
	}
	if err := tx.Commit(); err != nil {
		return User{}, MapError(err)
	}
	return user, nil
}

func (s *Store) EnableUser(ctx context.Context, username string, nowMs int64) (User, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, MapError(err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	const updateUser = `UPDATE users
		SET disabled_at_ms = NULL, auth_version = auth_version + 1, updated_at_ms = $1
		WHERE username = $2
		RETURNING id, username, password_phc, auth_version, created_at_ms, updated_at_ms, disabled_at_ms`
	user, err := scanUser(tx.QueryRowContext(ctx, updateUser, nowMs, username))
	if err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, MapError(err)
	}
	return user, nil
}
