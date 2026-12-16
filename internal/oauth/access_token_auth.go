package oauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

// AuthenticateAccessToken resolves an opaque bearer token by digest and
// requires the MCP scope before returning its principal binding.
func (r *Registry) AuthenticateAccessToken(ctx context.Context, plain string) (store.AccessToken, error) {
	if plain == "" || len(plain) > 256 || strings.ContainsAny(plain, "\r\n ") {
		return store.AccessToken{}, errors.New("invalid bearer token")
	}
	tokenStore, ok := r.store.(interface {
		GetAccessToken(context.Context, []byte, time.Time) (store.AccessToken, error)
	})
	if !ok { return store.AccessToken{}, errors.New("access-token storage is unavailable") }
	digest := sha256.Sum256([]byte(plain))
	token, err := tokenStore.GetAccessToken(ctx, digest[:], r.now())
	if err != nil { return store.AccessToken{}, errors.New("invalid or expired bearer token") }
	if !hasScope(token.Scope, "mcp") {
		return store.AccessToken{}, errors.New("bearer token does not include the MCP scope")
	}
	return token, nil
}

func hasScope(scope, required string) bool {
	for _, value := range strings.Fields(scope) {
		if value == required { return true }
	}
	return false
}
