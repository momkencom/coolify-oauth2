package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// RevokeAccessToken is idempotent and scoped to the OAuth client that owns the token.
func (s *SQLite) RevokeAccessToken(ctx context.Context, tokenHash []byte, clientID string) error {
	if len(tokenHash) != 32 || strings.TrimSpace(clientID) == "" {
		return errors.New("valid token digest and client ID are required")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return fmt.Errorf("begin OAuth token revocation: %w", err) }
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		"DELETE FROM oauth_access_tokens WHERE token_hash = ? AND client_id = ?", tokenHash, clientID); err != nil {
		return fmt.Errorf("revoke OAuth access token: %w", err)
	}
	var familyID string
	err = tx.QueryRowContext(ctx,
		"SELECT family_id FROM oauth_refresh_tokens WHERE token_hash = ? AND client_id = ?", tokenHash, clientID).Scan(&familyID)
	if err == nil {
		if err := revokeRefreshFamily(ctx, tx, familyID); err != nil { return err }
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("look up refresh-token family for revocation: %w", err)
	}
	if err := tx.Commit(); err != nil { return fmt.Errorf("commit OAuth token revocation: %w", err) }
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
		"DELETE FROM oauth_refresh_tokens WHERE user_id = ?",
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

