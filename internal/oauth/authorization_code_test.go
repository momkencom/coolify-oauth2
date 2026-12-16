package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"path/filepath"
	"testing"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

func TestAuthorizationCodeRequiresClientRedirectAndPKCEAndIsSingleUse(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "authorization-code.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	registry, err := NewRegistry(db)
	if err != nil { t.Fatal(err) }

	const verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012"
	challenge := sha256.Sum256([]byte(verifier))
	challengeText := base64.RawURLEncoding.EncodeToString(challenge[:])
	if err := registry.Register(ctx, store.OAuthClient{
		ClientID: "client-123", Name: "Test Client",
		RedirectURIs: []string{"https://client.example/callback"},
		Scopes: []string{"mcp"},
	}); err != nil { t.Fatal(err) }

	values := validAuthValues()
	values.Set("code_challenge", challengeText)
	pendingHandle, err := registry.Begin(ctx, "principal-A", values)
	if err != nil { t.Fatal(err) }
	pending, err := registry.Consume(ctx, pendingHandle.ID, "principal-A")
	if err != nil { t.Fatal(err) }
	issued, err := registry.IssueCode(ctx, pending)
	if err != nil { t.Fatal(err) }
	if issued.Code == "" || issued.ExpiresAt.IsZero() { t.Fatalf("invalid issued code: %#v", issued) }

	if _, err := registry.ExchangeCode(ctx, issued.Code, "other-client", "https://client.example/callback", verifier); err == nil {
		t.Fatal("authorization code accepted for another client")
	}
	if _, err := registry.ExchangeCode(ctx, issued.Code, "client-123", "https://client.example/other", verifier); err == nil {
		t.Fatal("authorization code accepted for another redirect URI")
	}
	got, err := registry.ExchangeCode(ctx, issued.Code, "client-123", "https://client.example/callback", verifier)
	if err != nil { t.Fatal(err) }
	if got.UserID != "principal-A" || got.ClientID != "client-123" || got.Scope != "mcp" {
		t.Fatalf("unexpected exchanged authorization: %#v", got)
	}
	if _, err := registry.ExchangeCode(ctx, issued.Code, "client-123", "https://client.example/callback", verifier); err == nil {
		t.Fatal("authorization code was exchanged more than once")
	}
}

func TestAuthorizationCodeRejectsWrongPKCEVerifier(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "authorization-code-pkce.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	registry, err := NewRegistry(db)
	if err != nil { t.Fatal(err) }

	const verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ012"
	challenge := sha256.Sum256([]byte(verifier))
	values := validAuthValues()
	values.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	if err := registry.Register(ctx, store.OAuthClient{
		ClientID: "client-123", Name: "Test Client",
		RedirectURIs: []string{"https://client.example/callback"}, Scopes: []string{"mcp"},
	}); err != nil { t.Fatal(err) }
	handle, err := registry.Begin(ctx, "principal-A", values)
	if err != nil { t.Fatal(err) }
	pending, err := registry.Consume(ctx, handle.ID, "principal-A")
	if err != nil { t.Fatal(err) }
	issued, err := registry.IssueCode(ctx, pending)
	if err != nil { t.Fatal(err) }
	if _, err := registry.ExchangeCode(ctx, issued.Code, "client-123", "https://client.example/callback", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); err == nil {
		t.Fatal("wrong PKCE verifier was accepted")
	}
	if _, err := registry.ExchangeCode(ctx, issued.Code, "client-123", "https://client.example/callback", verifier); err != nil {
		t.Fatalf("correct PKCE verifier should still exchange code after a failed attempt: %v", err)
	}
}
