package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
)

// RevokeAccessToken is idempotent and scoped to the OAuth client that owns the token.
func (s *SQLite) RevokeAccessToken(ctx context.Context, tokenHash []byte, clientID string) error {
	if len(tokenHash) != 32 || strings.TrimSpace(clientID) == "" {
		return errors.New("valid token digest and client ID are required")
	}
	result, err := s.db.ExecContext(ctx,
		"DELETE FROM oauth_access_tokens WHERE token_hash = ? AND client_id = ?", tokenHash, clientID)
	if err != nil { return fmt.Errorf("revoke OAuth access token: %w", err) }
	if _, err := result.RowsAffected(); err != nil { return fmt.Errorf("confirm OAuth token revocation: %w", err) }
	return nil
}

// DeletePrincipalData atomically disconnects the Coolify identity and invalidates
// every browser session, pending authorization, code, and access token for it.
func (s *SQLite) DeletePrincipalData(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" || len(userID) > 256 {
		return errors.New("valid principal ID is required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return errors.New("begin principal disconnect transaction") }
	defer func() { _ = tx.Rollback() }()
	for _, statement := range []string{
		"DELETE FROM oauth_access_tokens WHERE user_id = ?",
		"DELETE FROM authorization_codes WHERE user_id = ?",
		"DELETE FROM pending_authorizations WHERE user_id = ?",
		"DELETE FROM browser_sessions WHERE user_id = ?",
		"DELETE FROM user_coolify_credentials WHERE user_id = ?",
	} {
		if _, err := tx.ExecContext(ctx, statement, userID); err != nil {
			return fmt.Errorf("invalidate principal data: %w", err)
		}
	}
	if err := tx.Commit(); err != nil { return fmt.Errorf("commit principal disconnect: %w", err) }
	return nil
}

// ConstantTimeDigestEqual is kept package-local for future storage verification.
func constantTimeDigestEqual(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}
