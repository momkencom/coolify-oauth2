package store

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"
)

func TestRevokeAccessTokenIsClientBoundAndIdempotent(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	if err := db.SaveOAuthClient(ctx, OAuthClient{
		ClientID: "client-a", Name: "Client A",
		RedirectURIs: []string{"https://client.example/callback"},
		Scopes: []string{"mcp"},
	}); err != nil { t.Fatal(err) }
	sum := sha256.Sum256([]byte("opaque-access-token"))
	record := AccessToken{
		TokenHash: sum[:], UserID: "principal-a", ClientID: "client-a",
		Scope: "mcp", CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	if err := db.CreateAccessToken(ctx, record); err != nil { t.Fatal(err) }
	if err := db.RevokeAccessToken(ctx, sum[:], "another-client"); err != nil { t.Fatal(err) }
	if _, err := db.GetAccessToken(ctx, sum[:], time.Now().UTC()); err != nil {
		t.Fatalf("wrong client revoked token: %v", err)
	}
	if err := db.RevokeAccessToken(ctx, sum[:], "client-a"); err != nil { t.Fatal(err) }
	if err := db.RevokeAccessToken(ctx, sum[:], "client-a"); err != nil { t.Fatalf("second revoke should be idempotent: %v", err) }
	if _, err := db.GetAccessToken(ctx, sum[:], time.Now().UTC()); err == nil {
		t.Fatal("revoked token remained usable")
	}
}

func TestDeletePrincipalDataAtomicallyDisconnectsPrincipal(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	if err := db.SaveOAuthClient(ctx, OAuthClient{
		ClientID: "client-a", Name: "Client A",
		RedirectURIs: []string{"https://client.example/callback"},
		Scopes: []string{"mcp"},
	}); err != nil { t.Fatal(err) }
	if err := db.SaveCredential(ctx, "principal-a", []byte("encrypted")); err != nil { t.Fatal(err) }
	if err := db.CreateSession(ctx, BrowserSession{
		SessionHash: sha256Bytes("session"), UserID: "principal-a",
		CSRFHash: sha256Bytes("csrf"), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil { t.Fatal(err) }
	tokenHash := sha256Bytes("access")
	if err := db.CreateAccessToken(ctx, AccessToken{
		TokenHash: tokenHash, UserID: "principal-a", ClientID: "client-a",
		Scope: "mcp", CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil { t.Fatal(err) }
	if err := db.DeletePrincipalData(ctx, "principal-a"); err != nil { t.Fatal(err) }
	if _, err := db.GetCredential(ctx, "principal-a"); err == nil { t.Fatal("credential survived disconnect") }
	if _, err := db.GetSession(ctx, sha256Bytes("session")); err == nil { t.Fatal("browser session survived disconnect") }
	if _, err := db.GetAccessToken(ctx, tokenHash, time.Now().UTC()); err == nil { t.Fatal("access token survived disconnect") }
}

func sha256Bytes(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}
