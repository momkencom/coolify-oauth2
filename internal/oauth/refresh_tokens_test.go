package oauth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

func TestRefreshTokenRotationAndReplayRevokesAccessFamily(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	registry, err := NewRegistry(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(ctx, store.OAuthClient{
		ClientID: "refresh-client", Name: "Refresh Client",
		RedirectURIs: []string{"https://client.example/callback"}, Scopes: []string{"mcp"},
	}); err != nil {
		t.Fatal(err)
	}

	authorization := store.AuthorizationCode{
		UserID: "principal-refresh", ClientID: "refresh-client", Scope: "mcp",
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	}
	first, err := registry.IssueTokenPair(ctx, authorization)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.AuthenticateAccessToken(ctx, first.AccessToken); err != nil {
		t.Fatalf("initial access token rejected: %v", err)
	}

	second, err := registry.RotateRefreshToken(ctx, first.RefreshToken, "refresh-client")
	if err != nil {
		t.Fatalf("rotate first refresh token: %v", err)
	}
	if _, err := registry.AuthenticateAccessToken(ctx, second.AccessToken); err != nil {
		t.Fatalf("rotated access token rejected: %v", err)
	}
	if _, err := registry.RotateRefreshToken(ctx, first.RefreshToken, "refresh-client"); !errors.Is(err, store.ErrRefreshTokenReuse) {
		t.Fatalf("replay error = %v, want ErrRefreshTokenReuse", err)
	}
	if _, err := registry.AuthenticateAccessToken(ctx, first.AccessToken); err == nil {
		t.Fatal("initial access token survived family replay revocation")
	}
	if _, err := registry.AuthenticateAccessToken(ctx, second.AccessToken); err == nil {
		t.Fatal("rotated access token survived family replay revocation")
	}
}

func TestRefreshTokenCannotBeUsedByDifferentClient(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	registry, err := NewRegistry(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"client-a", "client-b"} {
		if err := registry.Register(ctx, store.OAuthClient{
			ClientID: id, Name: id, RedirectURIs: []string{"https://client.example/callback"},
			Scopes: []string{"mcp"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	pair, err := registry.IssueTokenPair(ctx, store.AuthorizationCode{
		UserID: "principal-refresh", ClientID: "client-a", Scope: "mcp",
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RotateRefreshToken(ctx, pair.RefreshToken, "client-b"); !errors.Is(err, store.ErrRefreshTokenInvalid) {
		t.Fatalf("wrong client refresh error = %v, want invalid token", err)
	}
	if _, err := registry.RotateRefreshToken(ctx, pair.RefreshToken, "client-a"); err != nil {
		t.Fatalf("wrong-client attempt should not consume token: %v", err)
	}
}

func TestExpiredConsumedRefreshTokenReplayRevokesFamily(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	registry, err := NewRegistry(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(ctx, store.OAuthClient{
		ClientID: "expired-replay-client", Name: "Expired Replay Client",
		RedirectURIs: []string{"https://client.example/callback"}, Scopes: []string{"mcp"},
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	registry.now = func() time.Time { return now }
	first, err := registry.IssueTokenPair(ctx, store.AuthorizationCode{
		UserID: "principal-expired-replay", ClientID: "expired-replay-client", Scope: "mcp",
		ExpiresAt: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Consume the original token near its 30-day expiry, then rotate its
	// successor once more so an access token is still live when the original
	// token is replayed after its own expiry but before the 90-day family expiry.
	now = now.Add(29 * 24 * time.Hour)
	second, err := registry.RotateRefreshToken(ctx, first.RefreshToken, "expired-replay-client")
	if err != nil {
		t.Fatalf("first rotation: %v", err)
	}
	now = now.Add(24*time.Hour + 30*time.Minute)
	third, err := registry.RotateRefreshToken(ctx, second.RefreshToken, "expired-replay-client")
	if err != nil {
		t.Fatalf("second rotation: %v", err)
	}
	now = now.Add(15 * time.Minute)
	if _, err := registry.AuthenticateAccessToken(ctx, third.AccessToken); err != nil {
		t.Fatalf("latest access token should still be live before replay: %v", err)
	}

	if _, err := registry.RotateRefreshToken(ctx, first.RefreshToken, "expired-replay-client"); !errors.Is(err, store.ErrRefreshTokenReuse) {
		t.Fatalf("expired consumed token replay error = %v, want ErrRefreshTokenReuse", err)
	}
	if _, err := registry.AuthenticateAccessToken(ctx, third.AccessToken); err == nil {
		t.Fatal("access token survived replay of an expired consumed refresh token")
	}
}
