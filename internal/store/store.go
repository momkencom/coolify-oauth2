package store

import (
	"context"
	"time"
)

// BrowserSession contains only digests of opaque browser secrets.
type BrowserSession struct {
	SessionHash []byte
	UserID      string
	CSRFHash    []byte
	ExpiresAt   time.Time
}

// OAuthClient is a registered OAuth client. Redirect URIs and scopes are
// persisted as JSON arrays and compared exactly during authorization.
type OAuthClient struct {
	ClientID     string
	Name         string
	RedirectURIs []string
	Scopes       []string
	CreatedAt    time.Time
}

// PendingAuthorization is a validated request bound to one authenticated
// principal. RequestHash is a SHA-256 digest of an opaque random ID.
type PendingAuthorization struct {
	RequestHash   []byte
	UserID        string
	ClientID      string
	RedirectURI   string
	State         string
	PKCEChallenge string
	Scope         string
	ExpiresAt     time.Time
}

// AuthorizationCode stores only a digest of a short-lived one-time code.
type AuthorizationCode struct {
	CodeHash      []byte
	UserID        string
	ClientID      string
	RedirectURI   string
	PKCEChallenge string
	Scope         string
	ExpiresAt     time.Time
}

// AccessToken stores only a digest of an opaque bearer token.
type AccessToken struct {
	TokenHash []byte
	UserID    string
	ClientID  string
	Scope     string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// RefreshToken stores only a digest. Consumed rows remain until family expiry
// so replay can be detected and the entire token family revoked.
type RefreshToken struct {
	TokenHash       []byte
	FamilyID        string
	UserID          string
	ClientID        string
	Scope           string
	CreatedAt       time.Time
	ExpiresAt       time.Time
	FamilyExpiresAt time.Time
	ConsumedAt      *time.Time
}


// Store persists encrypted upstream credentials, sessions, and OAuth state.
type Store interface {
	Ping(ctx context.Context) error
	SaveCredential(ctx context.Context, userID string, ciphertext []byte) error
	GetCredential(ctx context.Context, userID string) ([]byte, error)
	DeleteCredential(ctx context.Context, userID string) error
	CreateSession(ctx context.Context, session BrowserSession) error
	GetSession(ctx context.Context, sessionHash []byte) (BrowserSession, error)
	DeleteSession(ctx context.Context, sessionHash []byte) error
	DeleteExpiredSessions(ctx context.Context, now time.Time) error
	SaveOAuthClient(ctx context.Context, client OAuthClient) error
	GetOAuthClient(ctx context.Context, clientID string) (OAuthClient, error)
	CreatePendingAuthorization(ctx context.Context, pending PendingAuthorization) error
	ConsumePendingAuthorization(ctx context.Context, requestHash []byte, userID string, now time.Time) (PendingAuthorization, error)
	DeleteExpiredAuthorizations(ctx context.Context, now time.Time) error
	CreateAuthorizationCode(ctx context.Context, code AuthorizationCode) error
	ConsumeAuthorizationCode(ctx context.Context, codeHash []byte, clientID, redirectURI, pkceChallenge string, now time.Time) (AuthorizationCode, error)
	DeleteExpiredAuthorizationCodes(ctx context.Context, now time.Time) error
	CreateAccessToken(ctx context.Context, token AccessToken) error
	GetAccessToken(ctx context.Context, tokenHash []byte, now time.Time) (AccessToken, error)
	DeleteExpiredAccessTokens(ctx context.Context, now time.Time) error
	RevokeAccessToken(ctx context.Context, tokenHash []byte, clientID string) error
	DeletePrincipalData(ctx context.Context, userID string) error
	Close() error
}
