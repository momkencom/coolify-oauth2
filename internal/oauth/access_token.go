package oauth

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

const AccessTokenTTL = time.Hour

type IssuedAccessToken struct {
	Token     string
	ExpiresAt time.Time
}

// IssueAccessToken creates an opaque public-client bearer token. Only its
// SHA-256 digest is persisted; callers receive the raw value exactly once.
func (r *Registry) IssueAccessToken(ctx context.Context, authorization store.AuthorizationCode) (IssuedAccessToken, error) {
	if strings.TrimSpace(authorization.UserID) == "" ||
		strings.TrimSpace(authorization.ClientID) == "" ||
		!r.now().Before(authorization.ExpiresAt) {
		return IssuedAccessToken{}, errors.New("a valid exchanged authorization code is required")
	}
	tokenStore, ok := r.store.(interface {
		CreateAccessToken(context.Context, store.AccessToken) error
	})
	if !ok { return IssuedAccessToken{}, errors.New("OAuth access-token persistence is unavailable") }
	plain, hash, err := GenerateToken()
	if err != nil { return IssuedAccessToken{}, errors.New("generate access token") }
	expires := r.now().UTC().Add(AccessTokenTTL)
	record := store.AccessToken{
		TokenHash: hash, UserID: authorization.UserID, ClientID: authorization.ClientID,
		Scope: authorization.Scope, CreatedAt: r.now().UTC(), ExpiresAt: expires,
	}
	if err := tokenStore.CreateAccessToken(ctx, record); err != nil {
		return IssuedAccessToken{}, errors.New("persist OAuth access token")
	}
	return IssuedAccessToken{Token: plain, ExpiresAt: expires}, nil
}
