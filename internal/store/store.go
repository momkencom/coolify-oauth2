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

// Store persists encrypted upstream credentials and server-side browser sessions.
type Store interface {
	Ping(ctx context.Context) error
	SaveCredential(ctx context.Context, userID string, ciphertext []byte) error
	GetCredential(ctx context.Context, userID string) ([]byte, error)
	DeleteCredential(ctx context.Context, userID string) error
	CreateSession(ctx context.Context, session BrowserSession) error
	GetSession(ctx context.Context, sessionHash []byte) (BrowserSession, error)
	DeleteSession(ctx context.Context, sessionHash []byte) error
	DeleteExpiredSessions(ctx context.Context, now time.Time) error
	Close() error
}
