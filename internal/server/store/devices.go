package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

type Device struct {
	ID                string
	UserID            string
	Name              string
	Platform          string
	CanHost           bool
	IdentityPubKeyHex string
	CreatedAtMs       int64
	LastSeenAtMs      int64
	RevokedAtMs       *int64
}

func (d Device) Revoked() bool {
	return d.RevokedAtMs != nil
}

type DeviceRegistration struct {
	ID                string
	UserID            string
	Name              string
	Platform          string
	CanHost           bool
	IdentityPubKeyHex string
	NowMs             int64
}

func IsValidPlatform(platform string) bool {
	switch platform {
	case "windows", "macos", "linux", "ios", "android":
		return true
	default:
		return false
	}
}

func CanPlatformHost(platform string) bool {
	return platform == "windows" || platform == "macos" || platform == "linux"
}

func scanDevice(scanner interface{ Scan(...any) error }) (Device, error) {
	var d Device
	var canHost int
	var revoked sql.NullInt64
	err := scanner.Scan(
		&d.ID,
		&d.UserID,
		&d.Name,
		&d.Platform,
		&canHost,
		&d.IdentityPubKeyHex,
		&d.CreatedAtMs,
		&d.LastSeenAtMs,
		&revoked,
	)
	if err != nil {
		return Device{}, MapError(err)
	}
	d.CanHost = canHost != 0
	if revoked.Valid {
		v := revoked.Int64
		d.RevokedAtMs = &v
	}
	return d, nil
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (s *Store) RegisterDevice(ctx context.Context, reg DeviceRegistration) (Device, bool, error) {
	pubHex := strings.ToLower(strings.TrimSpace(reg.IdentityPubKeyHex))
	if !IsValidPlatform(reg.Platform) {
		return Device{}, false, fmt.Errorf("%w: invalid platform %q", ErrConstraint, reg.Platform)
	}
	if reg.CanHost && !CanPlatformHost(reg.Platform) {
		return Device{}, false, fmt.Errorf("%w: platform %q cannot host", ErrConstraint, reg.Platform)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Device{}, false, MapError(err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	selectQuery := `SELECT id, user_id, name, platform, can_host, identity_pubkey_hex, created_at_ms, last_seen_at_ms, revoked_at_ms
		FROM devices WHERE id = $1`
	if s.driver == DriverPostgres {
		selectQuery += " FOR UPDATE"
	}

	existing, err := scanDevice(tx.QueryRowContext(ctx, selectQuery, reg.ID))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Device{}, false, err
	}

	if errors.Is(err, ErrNotFound) {
		const insertSQL = `INSERT INTO devices (
			id, user_id, name, platform, can_host, identity_pubkey_hex, created_at_ms, last_seen_at_ms, revoked_at_ms
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL)
		RETURNING id, user_id, name, platform, can_host, identity_pubkey_hex, created_at_ms, last_seen_at_ms, revoked_at_ms`
		created, insertErr := scanDevice(tx.QueryRowContext(ctx, insertSQL,
			reg.ID, reg.UserID, reg.Name, reg.Platform, boolToInt(reg.CanHost), pubHex, reg.NowMs, reg.NowMs,
		))
		if insertErr != nil {
			if errors.Is(insertErr, ErrConflict) {
				return Device{}, false, fmt.Errorf("%w: %w", ErrDeviceKeyConflict, insertErr)
			}
			return Device{}, false, insertErr
		}
		if err := tx.Commit(); err != nil {
			return Device{}, false, MapError(err)
		}
		return created, true, nil
	}

	if existing.UserID != reg.UserID || existing.Platform != reg.Platform {
		return Device{}, false, ErrDeviceKeyConflict
	}
	sameKey := subtle.ConstantTimeCompare([]byte(existing.IdentityPubKeyHex), []byte(pubHex)) == 1
	if existing.Revoked() {
		if sameKey {
			return Device{}, false, ErrDeviceRevoked
		}
		const rebindSQL = `UPDATE devices
			SET identity_pubkey_hex = $1, name = $2, can_host = $3, last_seen_at_ms = $4, revoked_at_ms = NULL
			WHERE id = $5 AND user_id = $6 AND revoked_at_ms IS NOT NULL
			RETURNING id, user_id, name, platform, can_host, identity_pubkey_hex, created_at_ms, last_seen_at_ms, revoked_at_ms`
		updated, err := scanDevice(tx.QueryRowContext(ctx, rebindSQL,
			pubHex, reg.Name, boolToInt(reg.CanHost), reg.NowMs, reg.ID, reg.UserID,
		))
		if err != nil {
			if errors.Is(err, ErrConflict) {
				return Device{}, false, fmt.Errorf("%w: %w", ErrDeviceKeyConflict, err)
			}
			return Device{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return Device{}, false, MapError(err)
		}
		return updated, true, nil
	}
	if !sameKey {
		return Device{}, false, ErrDeviceKeyConflict
	}

	const updateSQL = `UPDATE devices
		SET name = $1, can_host = $2, last_seen_at_ms = $3
		WHERE id = $4 AND revoked_at_ms IS NULL
		RETURNING id, user_id, name, platform, can_host, identity_pubkey_hex, created_at_ms, last_seen_at_ms, revoked_at_ms`
	updated, err := scanDevice(tx.QueryRowContext(ctx, updateSQL,
		reg.Name, boolToInt(reg.CanHost), reg.NowMs, reg.ID,
	))
	if err != nil {
		return Device{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return Device{}, false, MapError(err)
	}
	return updated, false, nil
}

func (s *Store) GetDevice(ctx context.Context, deviceID string) (Device, error) {
	const q = `SELECT id, user_id, name, platform, can_host, identity_pubkey_hex, created_at_ms, last_seen_at_ms, revoked_at_ms
		FROM devices WHERE id = $1`
	return scanDevice(s.readDB().QueryRowContext(ctx, q, deviceID))
}

func (s *Store) ListUserDevices(ctx context.Context, userID string) ([]Device, error) {
	const q = `SELECT id, user_id, name, platform, can_host, identity_pubkey_hex, created_at_ms, last_seen_at_ms, revoked_at_ms
		FROM devices WHERE user_id = $1 AND revoked_at_ms IS NULL
		ORDER BY created_at_ms ASC, id ASC`
	rows, err := s.readDB().QueryContext(ctx, q, userID)
	if err != nil {
		return nil, MapError(err)
	}
	defer func() {
		_ = rows.Close()
	}()
	devices := make([]Device, 0)
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return nil, MapError(err)
	}
	return devices, nil
}

func (s *Store) RevokeDevice(ctx context.Context, userID, deviceID string, nowMs int64) (Device, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Device{}, MapError(err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	selectQuery := `SELECT id, user_id, name, platform, can_host, identity_pubkey_hex, created_at_ms, last_seen_at_ms, revoked_at_ms
		FROM devices WHERE id = $1`
	if s.driver == DriverPostgres {
		selectQuery += " FOR UPDATE"
	}
	d, err := scanDevice(tx.QueryRowContext(ctx, selectQuery, deviceID))
	if err != nil {
		return Device{}, err
	}
	if d.UserID != userID {
		return Device{}, ErrForbidden
	}
	const updateSQL = `UPDATE devices
		SET revoked_at_ms = COALESCE(revoked_at_ms, $1), last_seen_at_ms = $2
		WHERE id = $3
		RETURNING id, user_id, name, platform, can_host, identity_pubkey_hex, created_at_ms, last_seen_at_ms, revoked_at_ms`
	revoked, err := scanDevice(tx.QueryRowContext(ctx, updateSQL, nowMs, nowMs, deviceID))
	if err != nil {
		return Device{}, err
	}
	if err := tx.Commit(); err != nil {
		return Device{}, MapError(err)
	}
	return revoked, nil
}

func (s *Store) TouchDeviceLastSeen(ctx context.Context, deviceID string, nowMs int64) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE devices SET last_seen_at_ms = $1 WHERE id = $2 AND revoked_at_ms IS NULL",
		nowMs, deviceID,
	)
	return MapError(err)
}
