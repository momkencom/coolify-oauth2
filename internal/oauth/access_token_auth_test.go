package oauth

import (
	"context"
	"testing"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

func TestAuthenticateAccessTokenRequiresMCPScope(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	registry, err := NewRegistry(db)
	if err != nil { t.Fatal(err) }
	if err := registry.Register(ctx, store.OAuthClient{
		ClientID: "mcp-client", Name: "MCP client",
		RedirectURIs: []string{"https://client.example/callback"},
		Scopes: []string{"mcp", "profile"},
	}); err != nil { t.Fatal(err) }

	for _, test := range []struct {
		name string
		scope string
		wantErr bool
	}{
		{name: "mcp scope", scope: "mcp"},
		{name: "additional scopes", scope: "profile mcp"},
		{name: "missing mcp scope", scope: "profile", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			issued, err := registry.IssueAccessToken(ctx, store.AuthorizationCode{
				UserID: "principal-1", ClientID: "mcp-client", Scope: test.scope,
				ExpiresAt: time.Now().UTC().Add(time.Minute),
			})
			if err != nil { t.Fatal(err) }
			token, err := registry.AuthenticateAccessToken(ctx, issued.Token)
			if test.wantErr {
				if err == nil { t.Fatal("AuthenticateAccessToken() accepted a token without MCP scope") }
				return
			}
			if err != nil { t.Fatalf("AuthenticateAccessToken() error = %v", err) }
			if token.UserID != "principal-1" || token.ClientID != "mcp-client" {
				t.Fatalf("token binding = %#v", token)
			}
		})
	}
}

func TestAuthenticateAccessTokenRejectsUnknownToken(t *testing.T) {
	db, err := store.OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	registry, err := NewRegistry(db)
	if err != nil { t.Fatal(err) }
	if _, err := registry.AuthenticateAccessToken(context.Background(), "not-issued"); err == nil {
		t.Fatal("AuthenticateAccessToken() accepted an unknown token")
	}
}
