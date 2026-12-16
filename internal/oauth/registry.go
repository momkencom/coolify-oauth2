package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

const (
	PendingAuthorizationTTL = 10 * time.Minute
	AuthorizationCodeTTL = 5 * time.Minute
)

type ClientStore interface {
	SaveOAuthClient(context.Context, store.OAuthClient) error
	GetOAuthClient(context.Context, string) (store.OAuthClient, error)
	CreatePendingAuthorization(context.Context, store.PendingAuthorization) error
	ConsumePendingAuthorization(context.Context, []byte, string, time.Time) (store.PendingAuthorization, error)
	DeleteExpiredAuthorizations(context.Context, time.Time) error
	CreateAuthorizationCode(context.Context, store.AuthorizationCode) error
	ConsumeAuthorizationCode(context.Context, []byte, string, string, string, time.Time) (store.AuthorizationCode, error)
	DeleteExpiredAuthorizationCodes(context.Context, time.Time) error
}

type Registry struct {
	store ClientStore
	now func() time.Time
}

type PendingRequest struct {
	ID        string
	ExpiresAt time.Time
}

func NewRegistry(storage ClientStore) (*Registry, error) {
	if storage == nil { return nil, errors.New("OAuth client store is required") }
	return &Registry{store: storage, now: time.Now}, nil
}

// Register provisions a server-side OAuth client record. This milestone supports
// public clients and requires PKCE for every authorization request.
func (r *Registry) Register(ctx context.Context, client store.OAuthClient) error {
	if strings.TrimSpace(client.ClientID) == "" || strings.TrimSpace(client.Name) == "" ||
		len(client.RedirectURIs) == 0 || len(client.RedirectURIs) > 32 || len(client.Scopes) > 64 {
		return errors.New("invalid OAuth client registration")
	}
	seenRedirects := make(map[string]struct{}, len(client.RedirectURIs))
	for _, redirect := range client.RedirectURIs {
		if !validRedirectURI(redirect) { return errors.New("OAuth redirect URI must be HTTPS or a loopback HTTP URI") }
		if _, exists := seenRedirects[redirect]; exists { return errors.New("duplicate OAuth redirect URI") }
		seenRedirects[redirect] = struct{}{}
	}
	seenScopes := make(map[string]struct{}, len(client.Scopes))
	for _, scope := range client.Scopes {
		if !validScopeToken(scope) { return errors.New("invalid registered OAuth scope") }
		if _, exists := seenScopes[scope]; exists { return errors.New("duplicate registered OAuth scope") }
		seenScopes[scope] = struct{}{}
	}
	client.CreatedAt = r.now().UTC()
	return r.store.SaveOAuthClient(ctx, client)
}

func (r *Registry) Begin(ctx context.Context, userID string, values url.Values) (PendingRequest, error) {
	if strings.TrimSpace(userID) == "" || len(userID) > 256 {
		return PendingRequest{}, errors.New("authenticated principal is required")
	}
	clientID := values.Get("client_id")
	client, err := r.store.GetOAuthClient(ctx, clientID)
	if err != nil { return PendingRequest{}, errors.New("OAuth client is not registered") }
	request, err := ValidateAuthorizationRequest(values, client.RedirectURIs)
	if err != nil { return PendingRequest{}, err }
	if !requestedScopesAllowed(request.Scope, client.Scopes) {
		return PendingRequest{}, errors.New("requested OAuth scope is not registered for this client")
	}
	plainID, hash, err := GenerateToken()
	if err != nil { return PendingRequest{}, err }
	expires := r.now().UTC().Add(PendingAuthorizationTTL)
	pending := store.PendingAuthorization{
		RequestHash: hash, UserID: userID, ClientID: request.ClientID,
		RedirectURI: request.RedirectURI, State: request.State,
		PKCEChallenge: request.CodeChallenge, Scope: request.Scope, ExpiresAt: expires,
	}
	if err := r.store.CreatePendingAuthorization(ctx, pending); err != nil {
		return PendingRequest{}, errors.New("persist pending OAuth authorization")
	}
	return PendingRequest{ID: plainID, ExpiresAt: expires}, nil
}

// Consume removes the pending request atomically before a consent decision is
// processed. Callers must not issue an authorization code until explicit consent.
func (r *Registry) Consume(ctx context.Context, requestID, userID string) (store.PendingAuthorization, error) {
	if requestID == "" || len(requestID) > 128 { return store.PendingAuthorization{}, errors.New("invalid pending request ID") }
	sum := sha256.Sum256([]byte(requestID))
	hash := sum[:]
	return r.store.ConsumePendingAuthorization(ctx, hash, userID, r.now())
}


type IssuedCode struct {
	Code string
	ExpiresAt time.Time
}

// IssueCode creates a short-lived code only from a previously validated and
// explicitly consented pending authorization.
func (r *Registry) IssueCode(ctx context.Context, pending store.PendingAuthorization) (IssuedCode, error) {
	if strings.TrimSpace(pending.UserID) == "" || strings.TrimSpace(pending.ClientID) == "" ||
		pending.RedirectURI == "" || len(pending.PKCEChallenge) != 43 ||
		!r.now().Before(pending.ExpiresAt) {
		return IssuedCode{}, errors.New("valid unexpired consented authorization is required")
	}
	plain, hash, err := GenerateToken()
	if err != nil { return IssuedCode{}, err }
	expires := r.now().UTC().Add(AuthorizationCodeTTL)
	code := store.AuthorizationCode{
		CodeHash: hash, UserID: pending.UserID, ClientID: pending.ClientID,
		RedirectURI: pending.RedirectURI, PKCEChallenge: pending.PKCEChallenge,
		Scope: pending.Scope, ExpiresAt: expires,
	}
	if err := r.store.CreateAuthorizationCode(ctx, code); err != nil {
		return IssuedCode{}, errors.New("persist OAuth authorization code")
	}
	return IssuedCode{Code: plain, ExpiresAt: expires}, nil
}

// ExchangeCode validates the PKCE S256 proof and consumes the code atomically.
// The caller must authenticate/identify the OAuth client according to its client type.
func (r *Registry) ExchangeCode(ctx context.Context, plainCode, clientID, redirectURI, verifier string) (store.AuthorizationCode, error) {
	if plainCode == "" || len(plainCode) > 128 || strings.TrimSpace(clientID) == "" ||
		!validPKCEVerifier(verifier) {
		return store.AuthorizationCode{}, errors.New("invalid authorization code exchange")
	}
	hash := sha256.Sum256([]byte(plainCode))
	challenge := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(challenge[:])
	code, err := r.store.ConsumeAuthorizationCode(ctx, hash[:], clientID, redirectURI, got, r.now())
	if err != nil { return store.AuthorizationCode{}, errors.New("authorization code is invalid, expired, already used, or PKCE verification failed") }
	return code, nil
}

func validPKCEVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 { return false }
	for _, r := range verifier {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' ||
			r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_' || r == '~') {
			return false
		}
	}
	return true
}

func (r *Registry) Cleanup(ctx context.Context) error {
	now := r.now()
	if err := r.store.DeleteExpiredAuthorizations(ctx, now); err != nil { return err }
	if err := r.store.DeleteExpiredAuthorizationCodes(ctx, now); err != nil { return err }
	if cleanup, ok := r.store.(interface {
		DeleteExpiredRefreshTokenFamilies(context.Context, time.Time) error
	}); ok {
		if err := cleanup.DeleteExpiredRefreshTokenFamilies(ctx, now); err != nil { return err }
	}
	return nil
}

func requestedScopesAllowed(requested string, registered []string) bool {
	allowed := make(map[string]struct{}, len(registered))
	for _, scope := range registered { allowed[scope] = struct{}{} }
	if strings.TrimSpace(requested) == "" { return true }
	seen := map[string]struct{}{}
	for _, scope := range strings.Fields(requested) {
		if !validScopeToken(scope) { return false }
		if _, duplicate := seen[scope]; duplicate { return false }
		seen[scope] = struct{}{}
		if _, ok := allowed[scope]; !ok { return false }
	}
	return true
}

func validScopeToken(scope string) bool {
	if scope == "" || len(scope) > 128 { return false }
	for _, r := range scope {
		if r < 0x21 || r > 0x7e || r == '"' || r == '\\' { return false }
	}
	return true
}
