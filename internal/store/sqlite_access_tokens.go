package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"
)

func (s *SQLite) ensureAccessTokenSchema(ctx context.Context) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS oauth_access_tokens (
			token_hash BLOB PRIMARY KEY NOT NULL CHECK(length(token_hash) = 32),
			user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 256),
			client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
			scope TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS oauth_access_tokens_expiry_idx ON oauth_access_tokens(expires_at)`,
		`CREATE INDEX IF NOT EXISTS oauth_access_tokens_user_idx ON oauth_access_tokens(user_id)`,
	}
	for _, statement := range statements {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize OAuth access-token schema: %w", err)
		}
	}
	return nil
}

// CreateAccessToken stores only a SHA-256 digest; the bearer value is returned once.
func (s *SQLite) CreateAccessToken(ctx context.Context, token AccessToken) error {
	if err := s.ensureAccessTokenSchema(ctx); err != nil { return err }
	if len(token.TokenHash) != 32 || strings.TrimSpace(token.UserID) == "" ||
		len(token.UserID) > 256 || strings.TrimSpace(token.ClientID) == "" ||
		token.ExpiresAt.IsZero() {
		return errors.New("invalid OAuth access token")
	}
	created := token.CreatedAt
	if created.IsZero() { created = time.Now().UTC() }
	_, err := s.db.ExecContext(ctx, `INSERT INTO oauth_access_tokens
		(token_hash, user_id, client_id, scope, created_at, expires_at)
		VALUES(?, ?, ?, ?, ?, ?)`,
		append([]byte(nil), token.TokenHash...), token.UserID, token.ClientID,
		token.Scope, created.UTC().Unix(), token.ExpiresAt.UTC().Unix())
	if err != nil { return fmt.Errorf("create OAuth access token: %w", err) }
	return nil
}

// GetAccessToken validates a token digest and expiry without exposing bearer material.
func (s *SQLite) GetAccessToken(ctx context.Context, tokenHash []byte, now time.Time) (AccessToken, error) {
	if err := s.ensureAccessTokenSchema(ctx); err != nil { return AccessToken{}, err }
	if len(tokenHash) != 32 { return AccessToken{}, errors.New("valid access-token digest is required") }
	var token AccessToken
	var createdAt, expiresAt int64
	err := s.db.QueryRowContext(ctx, `SELECT token_hash, user_id, client_id, scope, created_at, expires_at
		FROM oauth_access_tokens WHERE token_hash = ?`, tokenHash).Scan(
		&token.TokenHash, &token.UserID, &token.ClientID, &token.Scope, &createdAt, &expiresAt)
	if err != nil { return AccessToken{}, errors.New("access token is invalid") }
	token.CreatedAt = time.Unix(createdAt, 0).UTC()
	token.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	if !now.UTC().Before(token.ExpiresAt) {
		_, _ = s.db.ExecContext(ctx, "DELETE FROM oauth_access_tokens WHERE token_hash = ?", tokenHash)
		return AccessToken{}, errors.New("access token is expired")
	}
	if subtle.ConstantTimeCompare(token.TokenHash, tokenHash) != 1 {
		return AccessToken{}, errors.New("access token is invalid")
	}
	token.TokenHash = append([]byte(nil), token.TokenHash...)
	return token, nil
}

func (s *SQLite) DeleteExpiredAccessTokens(ctx context.Context, now time.Time) error {
	if err := s.ensureAccessTokenSchema(ctx); err != nil { return err }
	if _, err := s.db.ExecContext(ctx, "DELETE FROM oauth_access_tokens WHERE expires_at <= ?", now.UTC().Unix()); err != nil {
		return fmt.Errorf("delete expired OAuth access tokens: %w", err)
	}
	return nil
}
