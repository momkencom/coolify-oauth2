package oauth

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"unicode"
)

var (
	ErrInvalidAuthorizationRequest = errors.New("invalid OAuth authorization request")
	ErrUnregisteredRedirectURI      = errors.New("redirect URI is not registered for this client")
)

// AuthorizationRequest is a validated Authorization Code + PKCE request.
// RedirectURI is safe to use for OAuth error responses only after ValidateAuthorizationRequest succeeds.
type AuthorizationRequest struct {
	ClientID            string
	RedirectURI         string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Scope               string
}

// ValidateAuthorizationRequest validates a request against the exact redirect URIs
// registered for the identified client. It deliberately rejects duplicate,
// unknown protocol parameters and all PKCE methods except S256.
func ValidateAuthorizationRequest(values url.Values, registeredRedirectURIs []string) (AuthorizationRequest, error) {
	var out AuthorizationRequest
	if values == nil || len(registeredRedirectURIs) == 0 {
		return out, ErrInvalidAuthorizationRequest
	}

	allowed := map[string]bool{
		"response_type": true, "client_id": true, "redirect_uri": true,
		"state": true, "code_challenge": true, "code_challenge_method": true,
		"scope": true,
	}
	for key, entries := range values {
		if !allowed[key] || len(entries) != 1 {
			return out, ErrInvalidAuthorizationRequest
		}
	}
	get := func(key string) (string, bool) {
		v, ok := values[key]
		if !ok || len(v) != 1 || strings.TrimSpace(v[0]) == "" {
			return "", false
		}
		return v[0], true
	}

	responseType, ok := get("response_type")
	if !ok || responseType != "code" {
		return out, ErrInvalidAuthorizationRequest
	}
	out.ClientID, ok = get("client_id")
	if !ok || len(out.ClientID) > 512 || strings.IndexFunc(out.ClientID, unicode.IsControl) >= 0 {
		return AuthorizationRequest{}, ErrInvalidAuthorizationRequest
	}
	out.RedirectURI, ok = get("redirect_uri")
	if !ok || !validRedirectURI(out.RedirectURI) {
		return AuthorizationRequest{}, ErrInvalidAuthorizationRequest
	}
	registered := false
	for _, candidate := range registeredRedirectURIs {
		if candidate == out.RedirectURI {
			registered = true
			break
		}
	}
	if !registered {
		return AuthorizationRequest{}, ErrUnregisteredRedirectURI
	}

	out.State, ok = get("state")
	if !ok || len(out.State) > 512 || strings.IndexFunc(out.State, unicode.IsControl) >= 0 {
		return AuthorizationRequest{}, ErrInvalidAuthorizationRequest
	}
	out.CodeChallenge, ok = get("code_challenge")
	if !ok || len(out.CodeChallenge) != 43 {
		return AuthorizationRequest{}, ErrInvalidAuthorizationRequest
	}
	decoded, err := base64.RawURLEncoding.DecodeString(out.CodeChallenge)
	if err != nil || len(decoded) != 32 {
		return AuthorizationRequest{}, ErrInvalidAuthorizationRequest
	}
	out.CodeChallengeMethod, ok = get("code_challenge_method")
	if !ok || out.CodeChallengeMethod != "S256" {
		return AuthorizationRequest{}, ErrInvalidAuthorizationRequest
	}
	if scope, exists := values["scope"]; exists {
		if len(scope) != 1 || len(scope[0]) > 2048 || strings.ContainsAny(scope[0], "\r\n") {
			return AuthorizationRequest{}, ErrInvalidAuthorizationRequest
		}
		out.Scope = scope[0]
	}
	return out, nil
}

func validRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	// Native-app loopback redirects are permitted by OAuth native-app guidance.
	// The exact URI must still match the client's registered URI above.
	if u.Scheme != "http" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
