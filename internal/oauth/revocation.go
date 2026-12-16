package oauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

// RevokeAccessToken applies RFC 7009-style idempotent revocation for a public
// client. The raw bearer token is never persisted or logged.
func (r *Registry) RevokeAccessToken(ctx context.Context, plainToken, clientID string) error {
	if plainToken == "" || len(plainToken) > 256 || strings.ContainsAny(plainToken, "\r\n ") ||
		strings.TrimSpace(clientID) == "" {
		return errors.New("invalid token revocation request")
	}
	if _, err := r.store.GetOAuthClient(ctx, clientID); err != nil {
		return errors.New("OAuth client is not registered")
	}
	revoker, ok := r.store.(interface {
		RevokeAccessToken(context.Context, []byte, string) error
	})
	if !ok { return errors.New("OAuth token revocation is unavailable") }
	digest := sha256.Sum256([]byte(plainToken))
	return revoker.RevokeAccessToken(ctx, digest[:], clientID)
}

// RevokePrincipal invalidates all gateway credentials associated with a
// connected Coolify principal in one storage transaction.
func (r *Registry) RevokePrincipal(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" || len(userID) > 256 {
		return errors.New("valid principal ID is required")
	}
	revoker, ok := r.store.(interface {
		DeletePrincipalData(context.Context, string) error
	})
	if !ok { return errors.New("principal revocation is unavailable") }
	return revoker.DeletePrincipalData(ctx, userID)
}

var _ = store.AccessToken{}
