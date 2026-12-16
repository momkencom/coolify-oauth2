package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"
)

func digest(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

func seedRefreshPair(t *testing.T, db *SQLite) (AccessToken, RefreshToken) {
	t.Helper()
	ctx := context.Background()
	if err := db.SaveOAuthClient(ctx, OAuthClient{
		ClientID: "refresh-client", Name: "Refresh test client",
		RedirectURIs: []string{"https://client.example/callback"}, Scopes: []string{"mcp"},
	}); err != nil { t.Fatal(err) }
	now := time.Now().UTC().Truncate(time.Second)
	familyExpiry := now.Add(90 * 24 * time.Hour)
	access := AccessToken{TokenHash: digest("access-1"), UserID: "principal-1",
		ClientID: "refresh-client", Scope: "mcp", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	refresh := RefreshToken{TokenHash: digest("refresh-1"), FamilyID: "family-1",
		UserID: "principal-1", ClientID: "refresh-client", Scope: "mcp",
		CreatedAt: now, ExpiresAt: now.Add(30 * 24 * time.Hour), FamilyExpiresAt: familyExpiry}
	if err := db.CreateTokenPair(ctx, access, refresh); err != nil { t.Fatal(err) }
	return access, refresh
}

func rotatedPair(old RefreshToken, accessName, refreshName string, now time.Time) (AccessToken, RefreshToken) {
	access := AccessToken{TokenHash: digest(accessName), UserID: old.UserID,
		ClientID: old.ClientID, Scope: old.Scope, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	refresh := RefreshToken{TokenHash: digest(refreshName), FamilyID: old.FamilyID,
		UserID: old.UserID, ClientID: old.ClientID, Scope: old.Scope,
		CreatedAt: now, ExpiresAt: now.Add(30 * 24 * time.Hour), FamilyExpiresAt: old.FamilyExpiresAt}
	return access, refresh
}

func TestRotateRefreshTokenConsumesOldAndCreatesReplacement(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	_, original := seedRefreshPair(t, db)
	now := time.Now().UTC().Truncate(time.Second)
	access, replacement := rotatedPair(original, "access-2", "refresh-2", now)
	if err := db.RotateRefreshToken(ctx, original.TokenHash, access, replacement, now); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	old, err := db.LookupRefreshToken(ctx, original.TokenHash)
	if err != nil || old.ConsumedAt == nil { t.Fatalf("old token should remain as consumed replay marker: %+v, %v", old, err) }
	if _, err := db.GetAccessToken(ctx, digest("access-1"), now); err != nil {
		t.Fatalf("previous access token should remain valid until its own expiry or family replay: %v", err)
	}
	if _, err := db.LookupRefreshToken(ctx, replacement.TokenHash); err != nil {
		t.Fatalf("replacement refresh token missing: %v", err)
	}
}

func TestRefreshTokenReplayRevokesEntireFamily(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	_, original := seedRefreshPair(t, db)
	now := time.Now().UTC().Truncate(time.Second)
	access, replacement := rotatedPair(original, "access-2", "refresh-2", now)
	if err := db.RotateRefreshToken(ctx, original.TokenHash, access, replacement, now); err != nil { t.Fatal(err) }
	access3, refresh3 := rotatedPair(replacement, "access-3", "refresh-3", now.Add(time.Second))
	err = db.RotateRefreshToken(ctx, original.TokenHash, access3, refresh3, now.Add(time.Second))
	if !errors.Is(err, ErrRefreshTokenReuse) { t.Fatalf("replay error = %v, want ErrRefreshTokenReuse", err) }
	for _, hash := range [][]byte{digest("access-1"), digest("access-2")} {
		if _, err := db.GetAccessToken(ctx, hash, now.Add(2*time.Second)); err == nil {
			t.Fatal("access token from replayed family remained active")
		}
	}
	if _, err := db.LookupRefreshToken(ctx, replacement.TokenHash); !errors.Is(err, ErrRefreshTokenInvalid) {
		t.Fatalf("replacement token survived family revocation: %v", err)
	}
}

func TestConcurrentRefreshRotationReplayRevokesFamily(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	_, original := seedRefreshPair(t, db)
	now := time.Now().UTC().Truncate(time.Second)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			access, refresh := rotatedPair(original, "concurrent-access-"+string(rune('a'+i)),
				"concurrent-refresh-"+string(rune('a'+i)), now)
			errs[i] = db.RotateRefreshToken(ctx, original.TokenHash, access, refresh, now)
		}(i)
	}
	wg.Wait()
	successes, replays := 0, 0
	for _, err := range errs {
		if err == nil { successes++ }
		if errors.Is(err, ErrRefreshTokenReuse) { replays++ }
	}
	if successes != 1 || replays != 1 {
		t.Fatalf("rotation outcomes = %v, want one success and one replay", errs)
	}
}

func TestRevokingRefreshTokenRevokesItsFamily(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	_, original := seedRefreshPair(t, db)
	if err := db.RevokeAccessToken(ctx, original.TokenHash, original.ClientID); err != nil { t.Fatal(err) }
	if _, err := db.LookupRefreshToken(ctx, original.TokenHash); !errors.Is(err, ErrRefreshTokenInvalid) {
		t.Fatalf("revoked refresh token remains: %v", err)
	}
	if _, err := db.GetAccessToken(ctx, digest("access-1"), time.Now().UTC()); err == nil {
		t.Fatal("refresh-family access token survived revocation")
	}
}

func TestExpiredRefreshFamilyCleanupRevokesAccessTokens(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	access, refresh := seedRefreshPair(t, db)
	expiredAt := time.Now().UTC().Add(time.Second)
	if _, err := db.db.ExecContext(ctx,
		"UPDATE oauth_refresh_tokens SET family_expires_at = ?, expires_at = ? WHERE family_id = ?",
		expiredAt.Add(-time.Second).Unix(), expiredAt.Add(-time.Second).Unix(), refresh.FamilyID); err != nil { t.Fatal(err) }
	if err := db.DeleteExpiredRefreshTokenFamilies(ctx, expiredAt); err != nil { t.Fatal(err) }
	if _, err := db.GetAccessToken(ctx, access.TokenHash, expiredAt); err == nil {
		t.Fatal("expired refresh-family access token survived cleanup")
	}
	if _, err := db.LookupRefreshToken(ctx, refresh.TokenHash); !errors.Is(err, ErrRefreshTokenInvalid) {
		t.Fatalf("expired refresh family remains: %v", err)
	}
}
