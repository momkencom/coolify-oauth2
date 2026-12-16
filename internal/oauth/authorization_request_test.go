package oauth

import (
	"encoding/base64"
	"errors"
	"net/url"
	"testing"
)

func validAuthValues() url.Values {
	challenge := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	return url.Values{
		"response_type": {"code"},
		"client_id": {"client-123"},
		"redirect_uri": {"https://client.example/callback"},
		"state": {"state-value-123456"},
		"code_challenge": {challenge},
		"code_challenge_method": {"S256"},
		"scope": {"mcp"},
	}
}

func TestValidateAuthorizationRequest(t *testing.T) {
	got, err := ValidateAuthorizationRequest(validAuthValues(), []string{"https://client.example/callback"})
	if err != nil { t.Fatal(err) }
	if got.ClientID != "client-123" || got.CodeChallengeMethod != "S256" || got.Scope != "mcp" {
		t.Fatalf("unexpected parsed request: %#v", got)
	}
}

func TestValidateAuthorizationRequestRejectsInvalidRequests(t *testing.T) {
	tests := map[string]func(url.Values){
		"implicit response": func(v url.Values) { v.Set("response_type", "token") },
		"missing state": func(v url.Values) { v.Del("state") },
		"control character in state": func(v url.Values) { v.Set("state", "valid\x00state") },
		"control character in client id": func(v url.Values) { v.Set("client_id", "client\nforged") },
		"missing PKCE": func(v url.Values) { v.Del("code_challenge") },
		"plain PKCE": func(v url.Values) { v.Set("code_challenge_method", "plain") },
		"bad challenge": func(v url.Values) { v.Set("code_challenge", "not-a-challenge") },
		"duplicate client": func(v url.Values) { v.Add("client_id", "attacker") },
		"unknown parameter": func(v url.Values) { v.Set("request_uri", "https://attacker.example/request") },
		"redirect fragment": func(v url.Values) { v.Set("redirect_uri", "https://client.example/callback#fragment") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			values := validAuthValues()
			mutate(values)
			if _, err := ValidateAuthorizationRequest(values, []string{"https://client.example/callback"}); !errors.Is(err, ErrInvalidAuthorizationRequest) {
				t.Fatalf("expected invalid request, got %v", err)
			}
		})
	}
}

func TestValidateAuthorizationRequestRequiresExactRegisteredRedirect(t *testing.T) {
	values := validAuthValues()
	values.Set("redirect_uri", "https://client.example/callback/")
	if _, err := ValidateAuthorizationRequest(values, []string{"https://client.example/callback"}); !errors.Is(err, ErrUnregisteredRedirectURI) {
		t.Fatalf("expected unregistered redirect error, got %v", err)
	}
}

func TestValidateAuthorizationRequestAllowsRegisteredLoopback(t *testing.T) {
	values := validAuthValues()
	values.Set("redirect_uri", "http://127.0.0.1:4567/callback")
	if _, err := ValidateAuthorizationRequest(values, []string{"http://127.0.0.1:4567/callback"}); err != nil {
		t.Fatal(err)
	}
}
