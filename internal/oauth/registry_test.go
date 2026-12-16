package oauth

import (
	"context"
	"encoding/base64"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

func TestRegistryPendingAuthorizationIsBoundAndSingleUse(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "oauth.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	registry, err := NewRegistry(db)
	if err != nil { t.Fatal(err) }
	err = registry.Register(ctx, store.OAuthClient{
		ClientID: "client-123", Name: "Test Client",
		RedirectURIs: []string{"https://client.example/callback"},
		Scopes: []string{"mcp", "profile"},
	})
	if err != nil { t.Fatal(err) }

	values := validAuthValues()
	pending, err := registry.Begin(ctx, "principal-A", values)
	if err != nil { t.Fatal(err) }
	if pending.ID == "" || pending.ExpiresAt.IsZero() { t.Fatalf("invalid pending handle: %#v", pending) }

	if _, err := registry.Consume(ctx, pending.ID, "principal-B"); err == nil {
		t.Fatal("another principal consumed pending authorization")
	}
	consumed, err := registry.Consume(ctx, pending.ID, "principal-A")
	if err != nil { t.Fatal(err) }
	if consumed.ClientID != "client-123" || consumed.UserID != "principal-A" ||
		consumed.RedirectURI != "https://client.example/callback" ||
		consumed.State != values.Get("state") || consumed.Scope != "mcp" {
		t.Fatalf("unexpected consumed authorization: %#v", consumed)
	}
	if _, err := registry.Consume(ctx, pending.ID, "principal-A"); err == nil {
		t.Fatal("pending authorization was consumed more than once")
	}
}

func TestRegistryRejectsUnregisteredScope(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "oauth.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	registry, err := NewRegistry(db)
	if err != nil { t.Fatal(err) }
	if err := registry.Register(ctx, store.OAuthClient{
		ClientID: "client-123", Name: "Test Client",
		RedirectURIs: []string{"https://client.example/callback"},
		Scopes: []string{"profile"},
	}); err != nil { t.Fatal(err) }
	values := validAuthValues()
	if _, err := registry.Begin(ctx, "principal-A", values); err == nil {
		t.Fatal("unregistered scope was accepted")
	}
}

func TestRegistryRequiresPKCEAndExactRedirect(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "oauth.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	registry, err := NewRegistry(db)
	if err != nil { t.Fatal(err) }
	if err := registry.Register(ctx, store.OAuthClient{
		ClientID: "client-123", Name: "Test Client",
		RedirectURIs: []string{"https://client.example/callback"},
		Scopes: []string{"mcp"},
	}); err != nil { t.Fatal(err) }
	values := validAuthValues()
	values.Set("code_challenge", base64.RawURLEncoding.EncodeToString(make([]byte, 31)))
	if _, err := registry.Begin(ctx, "principal-A", values); err == nil {
		t.Fatal("invalid PKCE challenge was accepted")
	}
	values = validAuthValues()
	values.Set("redirect_uri", "https://client.example/callback?next=https://attacker.example")
	if _, err := registry.Begin(ctx, "principal-A", values); err == nil {
		t.Fatal("unregistered redirect URI was accepted")
	}
	_ = url.Values{}
}
