package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

func initializeOAuthSchema(ctx context.Context, db *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS oauth_clients (
			client_id TEXT PRIMARY KEY NOT NULL CHECK(length(client_id) BETWEEN 1 AND 512),
			name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 256),
			redirect_uris TEXT NOT NULL,
			scopes TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS pending_authorizations (
			request_hash BLOB PRIMARY KEY NOT NULL CHECK(length(request_hash) = 32),
			user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 256),
			client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
			redirect_uri TEXT NOT NULL,
			state TEXT NOT NULL,
			pkce_challenge TEXT NOT NULL CHECK(length(pkce_challenge) = 43),
			scope TEXT NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS pending_authorizations_expiry_idx ON pending_authorizations(expires_at)`,
		`CREATE INDEX IF NOT EXISTS pending_authorizations_user_idx ON pending_authorizations(user_id)`,
		`CREATE TABLE IF NOT EXISTS authorization_codes (
			code_hash BLOB PRIMARY KEY NOT NULL CHECK(length(code_hash) = 32),
			user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 256),
			client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
			redirect_uri TEXT NOT NULL,
			pkce_challenge TEXT NOT NULL CHECK(length(pkce_challenge) = 43),
			scope TEXT NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS authorization_codes_expiry_idx ON authorization_codes(expires_at)`,
	}
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize OAuth persistence schema: %w", err)
		}
	}
	return nil
}

func (s *SQLite) SaveOAuthClient(ctx context.Context, client OAuthClient) error {
	if strings.TrimSpace(client.ClientID) == "" || len(client.ClientID) > 512 ||
		strings.TrimSpace(client.Name) == "" || len(client.Name) > 256 ||
		len(client.RedirectURIs) == 0 {
		return errors.New("valid OAuth client identity, name, and redirect URIs are required")
	}
	redirects, err := json.Marshal(client.RedirectURIs)
	if err != nil { return errors.New("encode OAuth client redirect URIs") }
	scopes, err := json.Marshal(client.Scopes)
	if err != nil { return errors.New("encode OAuth client scopes") }
	created := client.CreatedAt
	if created.IsZero() { created = time.Now().UTC() }
	_, err = s.db.ExecContext(ctx, `INSERT INTO oauth_clients(client_id, name, redirect_uris, scopes, created_at)
		VALUES(?, ?, ?, ?, ?) ON CONFLICT(client_id) DO UPDATE SET
		name=excluded.name, redirect_uris=excluded.redirect_uris, scopes=excluded.scopes`,
		client.ClientID, client.Name, string(redirects), string(scopes), created.UTC().Unix())
	if err != nil { return fmt.Errorf("save OAuth client: %w", err) }
	return nil
}

func (s *SQLite) GetOAuthClient(ctx context.Context, clientID string) (OAuthClient, error) {
	if strings.TrimSpace(clientID) == "" { return OAuthClient{}, errors.New("OAuth client ID is required") }
	var client OAuthClient
	var redirects, scopes string
	var createdAt int64
	err := s.db.QueryRowContext(ctx, `SELECT client_id, name, redirect_uris, scopes, created_at
		FROM oauth_clients WHERE client_id = ?`, clientID).Scan(
		&client.ClientID, &client.Name, &redirects, &scopes, &createdAt)
	if err != nil { return OAuthClient{}, err }
	if err := json.Unmarshal([]byte(redirects), &client.RedirectURIs); err != nil {
		return OAuthClient{}, errors.New("stored OAuth client redirect URIs are invalid")
	}
	if err := json.Unmarshal([]byte(scopes), &client.Scopes); err != nil {
		return OAuthClient{}, errors.New("stored OAuth client scopes are invalid")
	}
	client.CreatedAt = time.Unix(createdAt, 0).UTC()
	return client, nil
}

func (s *SQLite) CreatePendingAuthorization(ctx context.Context, pending PendingAuthorization) error {
	if len(pending.RequestHash) != 32 || strings.TrimSpace(pending.UserID) == "" ||
		len(pending.UserID) > 256 || strings.TrimSpace(pending.ClientID) == "" ||
		pending.RedirectURI == "" || pending.State == "" ||
		len(pending.PKCEChallenge) != 43 || pending.ExpiresAt.IsZero() {
		return errors.New("invalid pending OAuth authorization")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO pending_authorizations
		(request_hash, user_id, client_id, redirect_uri, state, pkce_challenge, scope, expires_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		append([]byte(nil), pending.RequestHash...), pending.UserID, pending.ClientID,
		pending.RedirectURI, pending.State, pending.PKCEChallenge, pending.Scope,
		pending.ExpiresAt.UTC().Unix())
	if err != nil { return fmt.Errorf("create pending OAuth authorization: %w", err) }
	return nil
}

// ConsumePendingAuthorization is atomic: a request can be consumed at most once,
// and only by the principal to which it was originally bound.
func (s *SQLite) ConsumePendingAuthorization(ctx context.Context, requestHash []byte, userID string, now time.Time) (PendingAuthorization, error) {
	if len(requestHash) != 32 || strings.TrimSpace(userID) == "" {
		return PendingAuthorization{}, errors.New("invalid pending authorization lookup")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return PendingAuthorization{}, errors.New("begin pending authorization transaction") }
	defer func() { _ = tx.Rollback() }()

	var pending PendingAuthorization
	var expiresAt int64
	err = tx.QueryRowContext(ctx, `SELECT request_hash, user_id, client_id, redirect_uri, state,
		pkce_challenge, scope, expires_at FROM pending_authorizations WHERE request_hash = ?`,
		requestHash).Scan(&pending.RequestHash, &pending.UserID, &pending.ClientID,
		&pending.RedirectURI, &pending.State, &pending.PKCEChallenge, &pending.Scope, &expiresAt)
	if err != nil { return PendingAuthorization{}, errors.New("pending authorization not found") }
	pending.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	if pending.UserID != userID || !now.UTC().Before(pending.ExpiresAt) {
		return PendingAuthorization{}, errors.New("pending authorization expired or belongs to another principal")
	}
	result, err := tx.ExecContext(ctx, "DELETE FROM pending_authorizations WHERE request_hash = ? AND user_id = ?", requestHash, userID)
	if err != nil { return PendingAuthorization{}, errors.New("consume pending authorization") }
	affected, err := result.RowsAffected()
	if err != nil || affected != 1 { return PendingAuthorization{}, errors.New("pending authorization already consumed") }
	if err := tx.Commit(); err != nil { return PendingAuthorization{}, errors.New("commit pending authorization consumption") }
	pending.RequestHash = append([]byte(nil), pending.RequestHash...)
	return pending, nil
}

func (s *SQLite) DeleteExpiredAuthorizations(ctx context.Context, now time.Time) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM pending_authorizations WHERE expires_at <= ?", now.UTC().Unix()); err != nil {
		return fmt.Errorf("delete expired pending authorizations: %w", err)
	}
	return nil
}


// CreateAuthorizationCode persists only the digest of the opaque authorization code.
func (s *SQLite) CreateAuthorizationCode(ctx context.Context, code AuthorizationCode) error {
	if len(code.CodeHash) != 32 || strings.TrimSpace(code.UserID) == "" ||
		len(code.UserID) > 256 || strings.TrimSpace(code.ClientID) == "" ||
		code.RedirectURI == "" || len(code.PKCEChallenge) != 43 || code.ExpiresAt.IsZero() {
		return errors.New("invalid OAuth authorization code")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO authorization_codes
		(code_hash, user_id, client_id, redirect_uri, pkce_challenge, scope, expires_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)`,
		append([]byte(nil), code.CodeHash...), code.UserID, code.ClientID,
		code.RedirectURI, code.PKCEChallenge, code.Scope, code.ExpiresAt.UTC().Unix())
	if err != nil { return fmt.Errorf("create OAuth authorization code: %w", err) }
	return nil
}

// ConsumeAuthorizationCode atomically checks client/redirect binding and deletes the code.
func (s *SQLite) ConsumeAuthorizationCode(ctx context.Context, codeHash []byte, clientID, redirectURI, pkceChallenge string, now time.Time) (AuthorizationCode, error) {
	if len(codeHash) != 32 || strings.TrimSpace(clientID) == "" || redirectURI == "" || len(pkceChallenge) != 43 {
		return AuthorizationCode{}, errors.New("invalid authorization code lookup")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil { return AuthorizationCode{}, errors.New("begin authorization code transaction") }
	defer func() { _ = tx.Rollback() }()
	var code AuthorizationCode
	var expiresAt int64
	err = tx.QueryRowContext(ctx, `SELECT code_hash, user_id, client_id, redirect_uri, pkce_challenge, scope, expires_at
		FROM authorization_codes WHERE code_hash = ?`, codeHash).Scan(
		&code.CodeHash, &code.UserID, &code.ClientID, &code.RedirectURI,
		&code.PKCEChallenge, &code.Scope, &expiresAt)
	if err != nil { return AuthorizationCode{}, errors.New("authorization code is invalid or already used") }
	code.ExpiresAt = time.Unix(expiresAt, 0).UTC()
	if code.ClientID != clientID || code.RedirectURI != redirectURI || !now.UTC().Before(code.ExpiresAt) ||
		 subtle.ConstantTimeCompare([]byte(code.PKCEChallenge), []byte(pkceChallenge)) != 1 {
		return AuthorizationCode{}, errors.New("authorization code is expired or binding does not match")
	}
	result, err := tx.ExecContext(ctx, "DELETE FROM authorization_codes WHERE code_hash = ?", codeHash)
	if err != nil { return AuthorizationCode{}, errors.New("consume authorization code") }
	affected, err := result.RowsAffected()
	if err != nil || affected != 1 { return AuthorizationCode{}, errors.New("authorization code already consumed") }
	if err := tx.Commit(); err != nil { return AuthorizationCode{}, errors.New("commit authorization code consumption") }
	code.CodeHash = append([]byte(nil), code.CodeHash...)
	return code, nil
}

func (s *SQLite) DeleteExpiredAuthorizationCodes(ctx context.Context, now time.Time) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM authorization_codes WHERE expires_at <= ?", now.UTC().Unix()); err != nil {
		return fmt.Errorf("delete expired authorization codes: %w", err)
	}
	return nil
}
