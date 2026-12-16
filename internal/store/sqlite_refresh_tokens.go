package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrRefreshTokenInvalid = errors.New("refresh token is invalid or expired")
	ErrRefreshTokenReuse   = errors.New("refresh token reuse detected; token family revoked")
)

func (s *SQLite) ensureRefreshTokenSchema(ctx context.Context) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
			token_hash BLOB PRIMARY KEY NOT NULL CHECK(length(token_hash) = 32),
			family_id TEXT NOT NULL CHECK(length(family_id) BETWEEN 1 AND 128),
			user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 256),
			client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
			scope TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			family_expires_at INTEGER NOT NULL,
			consumed_at INTEGER NULL
		)`,
		`CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_family_idx ON oauth_refresh_tokens(family_id)`,
		`CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_expiry_idx ON oauth_refresh_tokens(expires_at)`,
		`CREATE TABLE IF NOT EXISTS oauth_access_token_families (
			access_token_hash BLOB PRIMARY KEY NOT NULL REFERENCES oauth_access_tokens(token_hash) ON DELETE CASCADE,
			family_id TEXT NOT NULL CHECK(length(family_id) BETWEEN 1 AND 128)
		)`,
		`CREATE INDEX IF NOT EXISTS oauth_access_token_families_family_idx ON oauth_access_token_families(family_id)`,
	}
	for _, statement := range statements {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize OAuth refresh-token schema: %w", err)
		}
	}
	return nil
}

func validateRefreshToken(token RefreshToken) error {
	if len(token.TokenHash) != 32 || strings.TrimSpace(token.FamilyID) == "" ||
		len(token.FamilyID) > 128 || strings.TrimSpace(token.UserID) == "" ||
		len(token.UserID) > 256 || strings.TrimSpace(token.ClientID) == "" ||
		token.CreatedAt.IsZero() || token.ExpiresAt.IsZero() ||
		token.FamilyExpiresAt.IsZero() || token.ExpiresAt.After(token.FamilyExpiresAt) {
		return errors.New("invalid OAuth refresh token")
	}
	return nil
}

func insertAccessToken(ctx context.Context, tx *sql.Tx, token AccessToken) error {
	if len(token.TokenHash) != 32 || strings.TrimSpace(token.UserID) == "" ||
		len(token.UserID) > 256 || strings.TrimSpace(token.ClientID) == "" ||
		token.ExpiresAt.IsZero() {
		return errors.New("invalid OAuth access token")
	}
	created := token.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO oauth_access_tokens
		(token_hash, user_id, client_id, scope, created_at, expires_at)
		VALUES(?, ?, ?, ?, ?, ?)`,
		append([]byte(nil), token.TokenHash...), token.UserID, token.ClientID,
		token.Scope, created.UTC().Unix(), token.ExpiresAt.UTC().Unix())
	if err != nil {
		return fmt.Errorf("insert OAuth access token: %w", err)
	}
	return nil
}

func insertRefreshToken(ctx context.Context, tx *sql.Tx, token RefreshToken) error {
	if err := validateRefreshToken(token); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO oauth_refresh_tokens
		(token_hash, family_id, user_id, client_id, scope, created_at, expires_at, family_expires_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		append([]byte(nil), token.TokenHash...), token.FamilyID, token.UserID,
		token.ClientID, token.Scope, token.CreatedAt.UTC().Unix(),
		token.ExpiresAt.UTC().Unix(), token.FamilyExpiresAt.UTC().Unix())
	if err != nil {
		return fmt.Errorf("insert OAuth refresh token: %w", err)
	}
	return nil
}

// LookupRefreshToken loads only non-secret metadata by the supplied digest.
// Consumed tokens are returned too: the subsequent atomic rotate operation must
// see them and revoke the family rather than hiding a replay as an unknown token.
func (s *SQLite) LookupRefreshToken(ctx context.Context, tokenHash []byte) (RefreshToken, error) {
	if len(tokenHash) != 32 {
		return RefreshToken{}, ErrRefreshTokenInvalid
	}
	var token RefreshToken
	var createdAt, expiresAt, familyExpiresAt int64
	var consumedAt sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT token_hash, family_id, user_id, client_id, scope,
		created_at, expires_at, family_expires_at, consumed_at
		FROM oauth_refresh_tokens WHERE token_hash = ?`, tokenHash).Scan(
		&token.TokenHash, &token.FamilyID, &token.UserID, &token.ClientID,
		&token.Scope, &createdAt, &expiresAt, &familyExpiresAt, &consumedAt)
	if err != nil {
		return RefreshToken{}, ErrRefreshTokenInvalid
	}
	token.CreatedAt = time.Unix(createdAt, 0).UTC()
	token.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	token.FamilyExpiresAt = time.Unix(familyExpiresAt, 0).UTC()
	if consumedAt.Valid {
		consumed := time.Unix(consumedAt.Int64, 0).UTC()
		token.ConsumedAt = &consumed
	}
	token.TokenHash = append([]byte(nil), token.TokenHash...)
	return token, nil
}

// CreateTokenPair commits the initial access token and refresh-token family
// together. Neither raw token is stored.
func (s *SQLite) CreateTokenPair(ctx context.Context, access AccessToken, refresh RefreshToken) error {
	if err := validateRefreshToken(refresh); err != nil {
		return err
	}
	if access.UserID != refresh.UserID || access.ClientID != refresh.ClientID ||
		access.Scope != refresh.Scope || len(access.TokenHash) != 32 {
		return errors.New("access and refresh token bindings do not match")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin OAuth token-pair transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertAccessToken(ctx, tx, access); err != nil {
		return err
	}
	if err := insertRefreshToken(ctx, tx, refresh); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO oauth_access_token_families(access_token_hash, family_id) VALUES(?, ?)",
		access.TokenHash, refresh.FamilyID); err != nil {
		return fmt.Errorf("bind access token to refresh family: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit OAuth token-pair transaction: %w", err)
	}
	return nil
}

// RotateRefreshToken consumes exactly one live refresh token and inserts its
// replacement plus a new access token in the same SQLite transaction.
// Replaying a consumed token commits revocation of its whole family before
// returning ErrRefreshTokenReuse.
func (s *SQLite) RotateRefreshToken(ctx context.Context, oldHash []byte, access AccessToken, replacement RefreshToken, now time.Time) error {
	if len(oldHash) != 32 {
		return ErrRefreshTokenInvalid
	}
	if err := validateRefreshToken(replacement); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin refresh-token rotation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var current RefreshToken
	var createdAt, expiresAt, familyExpiresAt int64
	var consumedAt sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT token_hash, family_id, user_id, client_id, scope,
		created_at, expires_at, family_expires_at, consumed_at
		FROM oauth_refresh_tokens WHERE token_hash = ?`, oldHash).Scan(
		&current.TokenHash, &current.FamilyID, &current.UserID, &current.ClientID,
		&current.Scope, &createdAt, &expiresAt, &familyExpiresAt, &consumedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRefreshTokenInvalid
	}
	if err != nil {
		return fmt.Errorf("read refresh token: %w", err)
	}
	current.CreatedAt = time.Unix(createdAt, 0).UTC()
	current.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	current.FamilyExpiresAt = time.Unix(familyExpiresAt, 0).UTC()

	if consumedAt.Valid {
		if err := revokeRefreshFamily(ctx, tx, current.FamilyID); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit refresh-token replay revocation: %w", err)
		}
		return ErrRefreshTokenReuse
	}
	if !now.UTC().Before(current.ExpiresAt) || !now.UTC().Before(current.FamilyExpiresAt) {
		if err := revokeRefreshFamily(ctx, tx, current.FamilyID); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit expired refresh-token cleanup: %w", err)
		}
		return ErrRefreshTokenInvalid
	}
	if replacement.FamilyID != current.FamilyID || replacement.UserID != current.UserID ||
		replacement.ClientID != current.ClientID || replacement.Scope != current.Scope ||
		!replacement.FamilyExpiresAt.Equal(current.FamilyExpiresAt) ||
		access.UserID != current.UserID || access.ClientID != current.ClientID ||
		access.Scope != current.Scope {
		return errors.New("refresh-token rotation binding mismatch")
	}

	result, err := tx.ExecContext(ctx,
		"UPDATE oauth_refresh_tokens SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL",
		now.UTC().Unix(), oldHash)
	if err != nil {
		return fmt.Errorf("consume old refresh token: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("confirm refresh-token consumption: %w", err)
	}
	if affected != 1 {
		if err := revokeRefreshFamily(ctx, tx, current.FamilyID); err != nil { return err }
		if err := tx.Commit(); err != nil { return fmt.Errorf("commit concurrent refresh replay revocation: %w", err) }
		return ErrRefreshTokenReuse
	}
	if err := insertRefreshToken(ctx, tx, replacement); err != nil {
		return err
	}
	if err := insertAccessToken(ctx, tx, access); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO oauth_access_token_families(access_token_hash, family_id) VALUES(?, ?)",
		access.TokenHash, current.FamilyID); err != nil {
		return fmt.Errorf("bind rotated access token to refresh family: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit refresh-token rotation: %w", err)
	}
	return nil
}

// DeleteExpiredRefreshTokenFamilies removes expired families and their
// associated access tokens while retaining consumed token hashes until the
// absolute family expiry has passed.
func (s *SQLite) DeleteExpiredRefreshTokenFamilies(ctx context.Context, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return fmt.Errorf("begin expired refresh-family cleanup: %w", err) }
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx,
		"SELECT DISTINCT family_id FROM oauth_refresh_tokens WHERE family_expires_at <= ?", now.UTC().Unix())
	if err != nil { return fmt.Errorf("query expired refresh-token families: %w", err) }
	var families []string
	for rows.Next() {
		var familyID string
		if err := rows.Scan(&familyID); err != nil { _ = rows.Close(); return fmt.Errorf("read expired refresh-token family: %w", err) }
		families = append(families, familyID)
	}
	if err := rows.Err(); err != nil { _ = rows.Close(); return fmt.Errorf("iterate expired refresh-token families: %w", err) }
	if err := rows.Close(); err != nil { return fmt.Errorf("close expired refresh-token family rows: %w", err) }
	for _, familyID := range families {
		if err := revokeRefreshFamily(ctx, tx, familyID); err != nil { return err }
	}
	if err := tx.Commit(); err != nil { return fmt.Errorf("commit expired refresh-family cleanup: %w", err) }
	return nil
}

func revokeRefreshFamily(ctx context.Context, tx *sql.Tx, familyID string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM oauth_access_tokens
		WHERE token_hash IN (SELECT access_token_hash FROM oauth_access_token_families WHERE family_id = ?)`, familyID); err != nil {
		return fmt.Errorf("revoke refresh-family access tokens: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM oauth_access_token_families WHERE family_id = ?", familyID); err != nil {
		return fmt.Errorf("delete refresh-family access-token bindings: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM oauth_refresh_tokens WHERE family_id = ?", familyID); err != nil {
		return fmt.Errorf("revoke refresh-token family: %w", err)
	}
	return nil
}
