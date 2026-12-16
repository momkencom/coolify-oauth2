package httpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/config"
	"github.com/momkencom/coolify-oauth2/internal/oauth"
	"github.com/momkencom/coolify-oauth2/internal/store"
)

func TestOAuthTokenEndpointExchangesPKCECodeAndPersistsDigest(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	registry, err := oauth.NewRegistry(db)
	if err != nil { t.Fatal(err) }
	if err := registry.Register(ctx, store.OAuthClient{
		ClientID: "public-client", Name: "Public client",
		RedirectURIs: []string{"https://client.example/callback"},
		Scopes: []string{"mcp"},
	}); err != nil { t.Fatal(err) }

	verifier := strings.Repeat("v", 43)
	challenge := sha256.Sum256([]byte(verifier))
	values := url.Values{
		"response_type": {"code"},
		"client_id": {"public-client"},
		"redirect_uri": {"https://client.example/callback"},
		"state": {"state-1"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
		"scope": {"mcp"},
	}
	handle, err := registry.Begin(ctx, "principal-1", values)
	if err != nil { t.Fatal(err) }
	pending, err := registry.Consume(ctx, handle.ID, "principal-1")
	if err != nil { t.Fatal(err) }
	issuedCode, err := registry.IssueCode(ctx, pending)
	if err != nil { t.Fatal(err) }

	form := url.Values{
		"grant_type": {"authorization_code"},
		"code": {issuedCode.Code},
		"client_id": {"public-client"},
		"redirect_uri": {"https://client.example/callback"},
		"code_verifier": {verifier},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", bytes.NewBufferString(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	server := New(config.Config{}, Dependencies{Store: db, OAuth: registry})
	server.Handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK { t.Fatalf("POST /oauth/token status = %d, want 200: %s", response.Code, response.Body.String()) }
	if response.Header().Get("Cache-Control") != "no-store" { t.Fatal("token response must be no-store") }

	var body struct {
		AccessToken string `json:"access_token"`
		TokenType string `json:"token_type"`
		ExpiresIn int64 `json:"expires_in"`
		Scope string `json:"scope"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil { t.Fatal(err) }
	if body.AccessToken == "" || body.TokenType != "Bearer" || body.ExpiresIn < 1 || body.Scope != "mcp" {
		t.Fatalf("unexpected token response: %#v", body)
	}
	digest := sha256.Sum256([]byte(body.AccessToken))
	stored, err := db.GetAccessToken(ctx, digest[:], time.Now().UTC())
	if err != nil { t.Fatalf("access token digest was not persisted: %v", err) }
	if stored.UserID != "principal-1" || stored.ClientID != "public-client" || stored.Scope != "mcp" {
		t.Fatalf("access token binding mismatch: %#v", stored)
	}
	if _, err := registry.ExchangeCode(ctx, issuedCode.Code, "public-client", "https://client.example/callback", verifier); err == nil {
		t.Fatal("authorization code was not consumed by token endpoint")
	}
}

func TestOAuthTokenEndpointRejectsDuplicateParameters(t *testing.T) {
	db, err := store.OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	registry, err := oauth.NewRegistry(db)
	if err != nil { t.Fatal(err) }
	form := "grant_type=authorization_code&grant_type=client_credentials&code=x&client_id=x&redirect_uri=https%3A%2F%2Fclient.example%2Fcb&code_verifier=" + strings.Repeat("v", 43)
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	New(config.Config{}, Dependencies{OAuth: registry}).Handler.ServeHTTP(response, req)
	if response.Code != http.StatusBadRequest { t.Fatalf("duplicate parameters status = %d, want 400", response.Code) }
}
