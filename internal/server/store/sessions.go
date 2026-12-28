package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const (
	maxRetainedRotatedAncestors = 16
	presenceBatchChunkSize      = 200
)

type PresenceSessionKey struct {
	UserID          string
	FamilyID        string
	DeviceID        string
	UserAuthVersion int64
}

type AuthSession struct {
	ID                 string
	UserID             string
	FamilyID           string
	UserAuthVersion    int64
	AccessHash         string
	RefreshHash        string
	CreatedAtMs        int64
	AccessExpiresAtMs  int64
	RefreshExpiresAtMs int64
	RotatedAtMs        *int64
	RevokedAtMs        *int64
}

type RotateResult struct {
	Session     AuthSession
	User        User
	Replayed    bool
	FamilyID    string
	UserID      string
	AuthVersion int64
}

func (s *Store) CreateSessionForActiveUser(
	ctx context.Context,
	userID string,
	expectedAuthVersion int64,
	accessHash string,
	refreshHash string,
	nowMs int64,
	accessExpiresAtMs int64,
	refreshExpiresAtMs int64,
) (AuthSession, error) {
	sessionID, err := newUUIDv7()
	if err != nil {
		return AuthSession{}, err
	}
	familyID, err := newUUIDv7()
	if err != nil {
		return AuthSession{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AuthSession{}, MapError(err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	checkQuery := "SELECT auth_version, disabled_at_ms FROM users WHERE id = $1"
	if s.driver == DriverPostgres {
		checkQuery += " FOR SHARE"
	}
	var currentAuthVersion int64
	var disabledAt sql.NullInt64
	if err := tx.QueryRowContext(ctx, checkQuery, userID).Scan(&currentAuthVersion, &disabledAt); err != nil {
		mapped := MapError(err)
		if errors.Is(mapped, ErrNotFound) {
			return AuthSession{}, ErrUserInactive
		}
		return AuthSession{}, mapped
	}
	if disabledAt.Valid || currentAuthVersion != expectedAuthVersion {
		return AuthSession{}, ErrUserInactive
	}

	const insertSQL = `INSERT INTO auth_sessions (
		id, user_id, family_id, user_auth_version,
		access_hash, refresh_hash,
		created_at_ms, access_expires_at_ms, refresh_expires_at_ms,
		rotated_at_ms, revoked_at_ms
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, NULL)`
	if _, err := tx.ExecContext(ctx, insertSQL,
		sessionID, userID, familyID, expectedAuthVersion,
		accessHash, refreshHash,
		nowMs, accessExpiresAtMs, refreshExpiresAtMs,
	); err != nil {
		return AuthSession{}, MapError(err)
	}
	if err := tx.Commit(); err != nil {
		return AuthSession{}, MapError(err)
	}
	return AuthSession{
		ID:                 sessionID,
		UserID:             userID,
		FamilyID:           familyID,
		UserAuthVersion:    expectedAuthVersion,
		AccessHash:         accessHash,
		RefreshHash:        refreshHash,
		CreatedAtMs:        nowMs,
		AccessExpiresAtMs:  accessExpiresAtMs,
		RefreshExpiresAtMs: refreshExpiresAtMs,
	}, nil
}

func (s *Store) LookupActiveAccessSession(ctx context.Context, accessHash string, nowMs int64) (AuthSession, User, error) {
	const q = `SELECT
		s.id, s.user_id, s.family_id, s.user_auth_version,
		s.access_hash, s.refresh_hash,
		s.created_at_ms, s.access_expires_at_ms, s.refresh_expires_at_ms,
		u.id, u.username, u.password_phc, u.auth_version, u.created_at_ms, u.updated_at_ms
	FROM auth_sessions s
	JOIN users u ON u.id = s.user_id
	WHERE s.access_hash = $1
	  AND s.rotated_at_ms IS NULL
	  AND s.revoked_at_ms IS NULL
	  AND s.access_expires_at_ms > $2
	  AND u.disabled_at_ms IS NULL
	  AND s.user_auth_version = u.auth_version`

	var sess AuthSession
	var user User
	err := s.readDB().QueryRowContext(ctx, q, accessHash, nowMs).Scan(
		&sess.ID, &sess.UserID, &sess.FamilyID, &sess.UserAuthVersion,
		&sess.AccessHash, &sess.RefreshHash,
		&sess.CreatedAtMs, &sess.AccessExpiresAtMs, &sess.RefreshExpiresAtMs,
		&user.ID, &user.Username, &user.PasswordPHC, &user.AuthVersion, &user.CreatedAtMs, &user.UpdatedAtMs,
	)
	if err != nil {
		return AuthSession{}, User{}, MapError(err)
	}
	return sess, user, nil
}

func (s *Store) RevokeSessionFamilyByAccessHash(ctx context.Context, accessHash string, nowMs int64) (familyID, userID string, authVersion int64, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", 0, MapError(err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	if err := tx.QueryRowContext(ctx,
		"SELECT user_id, family_id FROM auth_sessions WHERE access_hash = $1",
		accessHash,
	).Scan(&userID, &familyID); err != nil {
		return "", "", 0, MapError(err)
	}

	userQuery := "SELECT auth_version, disabled_at_ms FROM users WHERE id = $1"
	if s.driver == DriverPostgres {
		userQuery += " FOR SHARE"
	}
	var disabledAt sql.NullInt64
	if err := tx.QueryRowContext(ctx, userQuery, userID).Scan(&authVersion, &disabledAt); err != nil {
		return "", "", 0, MapError(err)
	}

	if s.driver == DriverPostgres {
		if _, err := tx.ExecContext(ctx,
			"SELECT pg_advisory_xact_lock(hashtext('lighthop_session_family'), hashtext($1))",
			familyID,
		); err != nil {
			return "", "", 0, MapError(err)
		}
	}

	var (
		sessionAuthVersion int64
		accessExpiresAtMs  int64
		rotatedAt          sql.NullInt64
		revokedAt          sql.NullInt64
	)
	if err := tx.QueryRowContext(ctx,
		`SELECT user_auth_version, access_expires_at_ms, rotated_at_ms, revoked_at_ms
		FROM auth_sessions
		WHERE access_hash = $1`,
		accessHash,
	).Scan(&sessionAuthVersion, &accessExpiresAtMs, &rotatedAt, &revokedAt); err != nil {
		return "", "", 0, MapError(err)
	}

	if disabledAt.Valid || rotatedAt.Valid || revokedAt.Valid || accessExpiresAtMs <= nowMs || sessionAuthVersion != authVersion {
		return "", "", 0, ErrNotFound
	}

	if _, err := tx.ExecContext(ctx,
		"UPDATE auth_sessions SET revoked_at_ms = $1 WHERE family_id = $2 AND revoked_at_ms IS NULL",
		nowMs, familyID,
	); err != nil {
		return "", "", 0, MapError(err)
	}
	if err := tx.Commit(); err != nil {
		return "", "", 0, MapError(err)
	}
	return familyID, userID, authVersion, nil
}

func (s *Store) RotateRefreshToken(
	ctx context.Context,
	oldRefreshHash string,
	newAccessHash string,
	newRefreshHash string,
	nowMs int64,
	newAccessExpiresAtMs int64,
) (RotateResult, error) {
	newSessionID, err := newUUIDv7()
	if err != nil {
		return RotateResult{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RotateResult{}, MapError(err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	var (
		userID   string
		familyID string
	)
	if err := tx.QueryRowContext(ctx,
		"SELECT user_id, family_id FROM auth_sessions WHERE refresh_hash = $1",
		oldRefreshHash,
	).Scan(&userID, &familyID); err != nil {
		return RotateResult{}, MapError(err)
	}

	userQuery := `SELECT id, username, password_phc, auth_version, created_at_ms, updated_at_ms, disabled_at_ms
		FROM users WHERE id = $1`
	if s.driver == DriverPostgres {
		userQuery += " FOR SHARE"
	}
	var (
		user       User
		disabledAt sql.NullInt64
	)
	if err := tx.QueryRowContext(ctx, userQuery, userID).Scan(
		&user.ID, &user.Username, &user.PasswordPHC, &user.AuthVersion, &user.CreatedAtMs, &user.UpdatedAtMs, &disabledAt,
	); err != nil {
		return RotateResult{}, MapError(err)
	}
	if disabledAt.Valid {
		v := disabledAt.Int64
		user.DisabledAtMs = &v
	}

	if s.driver == DriverPostgres {
		if _, err := tx.ExecContext(ctx,
			"SELECT pg_advisory_xact_lock(hashtext('lighthop_session_family'), hashtext($1))",
			familyID,
		); err != nil {
			return RotateResult{}, MapError(err)
		}
	}

	var (
		sessionID          string
		sessionAuthVersion int64
		refreshExpiresAtMs int64
		rotatedAt          sql.NullInt64
		revokedAt          sql.NullInt64
	)
	if err := tx.QueryRowContext(ctx,
		`SELECT id, user_auth_version, refresh_expires_at_ms, rotated_at_ms, revoked_at_ms
		FROM auth_sessions
		WHERE refresh_hash = $1`,
		oldRefreshHash,
	).Scan(&sessionID, &sessionAuthVersion, &refreshExpiresAtMs, &rotatedAt, &revokedAt); err != nil {
		return RotateResult{}, MapError(err)
	}

	if revokedAt.Valid || disabledAt.Valid || sessionAuthVersion != user.AuthVersion {
		return RotateResult{}, ErrNotFound
	}

	if rotatedAt.Valid {
		if _, err := tx.ExecContext(ctx,
			"UPDATE auth_sessions SET revoked_at_ms = $1 WHERE family_id = $2 AND revoked_at_ms IS NULL",
			nowMs, familyID,
		); err != nil {
			return RotateResult{}, MapError(err)
		}
		if err := tx.Commit(); err != nil {
			return RotateResult{}, MapError(err)
		}
		return RotateResult{
			Replayed:    true,
			FamilyID:    familyID,
			UserID:      userID,
			AuthVersion: user.AuthVersion,
		}, ErrTokenReplayed
	}

	if refreshExpiresAtMs <= nowMs {
		return RotateResult{}, ErrNotFound
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE auth_sessions
		SET rotated_at_ms = $1
		WHERE id = $2 AND rotated_at_ms IS NULL AND revoked_at_ms IS NULL AND refresh_expires_at_ms > $3`,
		nowMs, sessionID, nowMs,
	)
	if err != nil {
		return RotateResult{}, MapError(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return RotateResult{}, MapError(err)
	}
	if affected != 1 {
		return RotateResult{}, ErrNotFound
	}

	if newAccessExpiresAtMs > refreshExpiresAtMs {
		newAccessExpiresAtMs = refreshExpiresAtMs
	}

	const insertSQL = `INSERT INTO auth_sessions (
		id, user_id, family_id, user_auth_version,
		access_hash, refresh_hash,
		created_at_ms, access_expires_at_ms, refresh_expires_at_ms,
		rotated_at_ms, revoked_at_ms
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, NULL)`
	if _, err := tx.ExecContext(ctx, insertSQL,
		newSessionID, userID, familyID, user.AuthVersion,
		newAccessHash, newRefreshHash,
		nowMs, newAccessExpiresAtMs, refreshExpiresAtMs,
	); err != nil {
		return RotateResult{}, MapError(err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM auth_sessions
		WHERE family_id = $1
		  AND rotated_at_ms IS NOT NULL
		  AND revoked_at_ms IS NULL
		  AND id NOT IN (
			SELECT id FROM auth_sessions
			WHERE family_id = $1
			  AND rotated_at_ms IS NOT NULL
			  AND revoked_at_ms IS NULL
			ORDER BY rotated_at_ms DESC, id DESC
			LIMIT $2
		  )`,
		familyID, maxRetainedRotatedAncestors,
	); err != nil {
		return RotateResult{}, MapError(err)
	}

	if err := tx.Commit(); err != nil {
		return RotateResult{}, MapError(err)
	}
	return RotateResult{
		Session: AuthSession{
			ID:                 newSessionID,
			UserID:             userID,
			FamilyID:           familyID,
			UserAuthVersion:    user.AuthVersion,
			AccessHash:         newAccessHash,
			RefreshHash:        newRefreshHash,
			CreatedAtMs:        nowMs,
			AccessExpiresAtMs:  newAccessExpiresAtMs,
			RefreshExpiresAtMs: refreshExpiresAtMs,
		},
		User:        user,
		FamilyID:    familyID,
		UserID:      userID,
		AuthVersion: user.AuthVersion,
	}, nil
}

func (s *Store) GetRefreshTokenFamily(ctx context.Context, refreshHash string) (string, error) {
	var familyID string
	err := s.readDB().QueryRowContext(ctx,
		"SELECT family_id FROM auth_sessions WHERE refresh_hash = $1",
		refreshHash,
	).Scan(&familyID)
	if err != nil {
		return "", MapError(err)
	}
	return familyID, nil
}

func (s *Store) PruneExpiredSessions(ctx context.Context, cutoffMs int64) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM auth_sessions
		WHERE refresh_expires_at_ms <= $1
		   OR (revoked_at_ms IS NOT NULL AND revoked_at_ms <= $1)`,
		cutoffMs,
	)
	if err != nil {
		return 0, MapError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, MapError(err)
	}

	// Cap retained rotated ancestors even for rows predating rotation-time pruning.
	ancRes, err := s.db.ExecContext(ctx,
		`DELETE FROM auth_sessions
		WHERE rotated_at_ms IS NOT NULL
		  AND revoked_at_ms IS NULL
		  AND id IN (
			SELECT id FROM (
				SELECT id,
				       ROW_NUMBER() OVER (
				           PARTITION BY family_id
				           ORDER BY rotated_at_ms DESC, id DESC
				       ) AS rn
				FROM auth_sessions
				WHERE rotated_at_ms IS NOT NULL
				  AND revoked_at_ms IS NULL
			) ranked
			WHERE ranked.rn > $1
		  )`,
		maxRetainedRotatedAncestors,
	)
	if err != nil {
		return n, MapError(err)
	}
	ancN, err := ancRes.RowsAffected()
	if err != nil {
		return n, MapError(err)
	}
	return n + ancN, nil
}

func (s *Store) IsPresenceSessionActive(
	ctx context.Context,
	userID string,
	familyID string,
	deviceID string,
	expectedAuthVersion int64,
	nowMs int64,
) (bool, error) {
	const q = `SELECT 1
		FROM auth_sessions s
		JOIN users u ON u.id = s.user_id
		JOIN devices d ON d.user_id = u.id
		WHERE s.user_id = $1
		  AND s.family_id = $2
		  AND s.rotated_at_ms IS NULL
		  AND s.revoked_at_ms IS NULL
		  AND s.refresh_expires_at_ms > $3
		  AND u.disabled_at_ms IS NULL
		  AND u.auth_version = $4
		  AND s.user_auth_version = u.auth_version
		  AND d.id = $5
		  AND d.revoked_at_ms IS NULL
		LIMIT 1`
	var one int
	err := s.readDB().QueryRowContext(ctx, q, userID, familyID, nowMs, expectedAuthVersion, deviceID).Scan(&one)
	if err != nil {
		mapped := MapError(err)
		if errors.Is(mapped, ErrNotFound) {
			return false, nil
		}
		return false, mapped
	}
	return true, nil
}

func (s *Store) FilterActivePresenceSessions(ctx context.Context, keys []PresenceSessionKey, nowMs int64) (map[PresenceSessionKey]struct{}, error) {
	active := make(map[PresenceSessionKey]struct{}, len(keys))
	if len(keys) == 0 {
		return active, nil
	}
	seen := make(map[string]struct{}, len(keys))
	deviceIDs := make([]string, 0, len(keys))
	for _, k := range keys {
		if _, ok := seen[k.DeviceID]; !ok {
			seen[k.DeviceID] = struct{}{}
			deviceIDs = append(deviceIDs, k.DeviceID)
		}
	}
	for start := 0; start < len(deviceIDs); start += presenceBatchChunkSize {
		end := start + presenceBatchChunkSize
		if end > len(deviceIDs) {
			end = len(deviceIDs)
		}
		chunk := deviceIDs[start:end]
		args := make([]any, 0, len(chunk)+1)
		args = append(args, nowMs)
		placeholders := make([]string, len(chunk))
		for i, id := range chunk {
			args = append(args, id)
			placeholders[i] = fmt.Sprintf("$%d", i+2)
		}
		q := `SELECT s.user_id, s.family_id, d.id, u.auth_version
			FROM auth_sessions s
			JOIN users u ON u.id = s.user_id
			JOIN devices d ON d.user_id = u.id
			WHERE s.rotated_at_ms IS NULL
			  AND s.revoked_at_ms IS NULL
			  AND s.refresh_expires_at_ms > $1
			  AND u.disabled_at_ms IS NULL
			  AND s.user_auth_version = u.auth_version
			  AND d.revoked_at_ms IS NULL
			  AND d.id IN (` + strings.Join(placeholders, ",") + `)`
		rows, err := s.readDB().QueryContext(ctx, q, args...)
		if err != nil {
			return nil, MapError(err)
		}
		for rows.Next() {
			var k PresenceSessionKey
			if err := rows.Scan(&k.UserID, &k.FamilyID, &k.DeviceID, &k.UserAuthVersion); err != nil {
				_ = rows.Close()
				return nil, MapError(err)
			}
			active[k] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, MapError(err)
		}
		if err := rows.Close(); err != nil {
			return nil, MapError(err)
		}
	}
	return active, nil
}
