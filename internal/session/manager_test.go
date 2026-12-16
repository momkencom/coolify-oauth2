package session

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

func newTestManager(t *testing.T) (*Manager, *store.SQLite) {
	t.Helper()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "sessions.db"))
	if err != nil { t.Fatal(err) }
	t.Cleanup(func() { _ = db.Close() })
	manager, err := New(db, 30*time.Minute)
	if err != nil { t.Fatal(err) }
	return manager, db
}

func TestManagerCreatesOpaqueSessionAndVerifiesCSRF(t *testing.T) {
	ctx := context.Background()
	manager, db := newTestManager(t)
	created, err := manager.Create(ctx, "principal-1")
	if err != nil { t.Fatal(err) }
	if created.ID == "" || created.CSRFToken == "" { t.Fatal("session secrets are empty") }
	if created.ID == created.CSRFToken { t.Fatal("session and CSRF secrets must be distinct") }

	principal, err := manager.Get(ctx, created.ID)
	if err != nil { t.Fatal(err) }
	if principal.UserID != "principal-1" { t.Fatalf("UserID = %q", principal.UserID) }
	if !manager.VerifyCSRF(principal, created.CSRFToken) { t.Fatal("valid CSRF token rejected") }
	if manager.VerifyCSRF(principal, "attacker-token") { t.Fatal("invalid CSRF token accepted") }

	record, err := db.GetSession(ctx, digest(created.ID))
	if err != nil { t.Fatal(err) }
	if string(record.SessionHash) == created.ID || string(record.CSRFHash) == created.CSRFToken {
		t.Fatal("raw browser secret was persisted")
	}
}

func TestManagerExpiresAndDeletesSessions(t *testing.T) {
	ctx := context.Background()
	manager, db := newTestManager(t)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { return now }
	created, err := manager.Create(ctx, "principal-1")
	if err != nil { t.Fatal(err) }
	now = created.ExpiresAt
	if _, err := manager.Get(ctx, created.ID); err == nil { t.Fatal("expired session accepted") }
	if _, err := db.GetSession(ctx, digest(created.ID)); err == nil { t.Fatal("expired session was not deleted") }
}

func TestManagerDeleteAndCleanup(t *testing.T) {
	ctx := context.Background()
	manager, db := newTestManager(t)
	first, err := manager.Create(ctx, "principal-1")
	if err != nil { t.Fatal(err) }
	if err := manager.Delete(ctx, first.ID); err != nil { t.Fatal(err) }
	if _, err := manager.Get(ctx, first.ID); err == nil { t.Fatal("deleted session accepted") }

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { return now }
	second, err := manager.Create(ctx, "principal-2")
	if err != nil { t.Fatal(err) }
	now = second.ExpiresAt
	if err := manager.Cleanup(ctx); err != nil { t.Fatal(err) }
	if _, err := db.GetSession(ctx, digest(second.ID)); err == nil { t.Fatal("cleanup retained expired session") }
}

func TestManagerRejectsInvalidInputs(t *testing.T) {
	db, err := store.OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	if _, err := New(db, time.Second); err == nil { t.Fatal("accepted too-short TTL") }
	manager, err := New(db, 30*time.Minute)
	if err != nil { t.Fatal(err) }
	if _, err := manager.Create(context.Background(), " "); err == nil { t.Fatal("accepted blank principal") }
	if _, err := manager.Get(context.Background(), "bad"); err == nil { t.Fatal("accepted malformed session ID") }
}
