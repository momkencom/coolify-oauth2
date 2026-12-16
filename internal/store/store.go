package store

import "context"

// Store persists encrypted upstream credentials keyed by the authenticated gateway user.
// Implementations must never return one user's credential for another user's identifier.
type Store interface {
	Ping(ctx context.Context) error
	SaveCredential(ctx context.Context, userID string, ciphertext []byte) error
	GetCredential(ctx context.Context, userID string) ([]byte, error)
	DeleteCredential(ctx context.Context, userID string) error
	Close() error
}
