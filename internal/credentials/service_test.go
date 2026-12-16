package credentials

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"errors"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

type testValidator struct { err error; calls int }
func (v *testValidator) ValidateToken(context.Context, string) error { v.calls++; return v.err }

func TestServiceEncryptsAndIsolatesUserTokens(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "credentials.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	key := bytes.Repeat([]byte{0x5a}, 32)
	svc, err := New(db, key, &testValidator{})
	if err != nil { t.Fatal(err) }
	ctx := context.Background()
	if err := svc.Connect(ctx, "user-a", "coolify-token-a"); err != nil { t.Fatal(err) }
	if err := svc.Connect(ctx, "user-b", "coolify-token-b"); err != nil { t.Fatal(err) }
	a, err := svc.Token(ctx, "user-a"); if err != nil { t.Fatal(err) }
	b, err := svc.Token(ctx, "user-b"); if err != nil { t.Fatal(err) }
	if a != "coolify-token-a" || b != "coolify-token-b" { t.Fatalf("tokens crossed users: a=%q b=%q", a, b) }
	rawA, err := db.GetCredential(ctx, "user-a"); if err != nil { t.Fatal(err) }
	if bytes.Contains(rawA, []byte("coolify-token-a")) { t.Fatal("plaintext token persisted in SQLite") }
}

func TestServiceDisconnectDeletesCredential(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "credentials.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	svc, err := New(db, bytes.Repeat([]byte{0x33}, 32), &testValidator{}); if err != nil { t.Fatal(err) }
	ctx := context.Background()
	if err := svc.Connect(ctx, "user-a", "token"); err != nil { t.Fatal(err) }
	if err := svc.Disconnect(ctx, "user-a"); err != nil { t.Fatal(err) }
	if _, err := svc.Token(ctx, "user-a"); err == nil { t.Fatal("Token() returned a disconnected credential") }
}

func TestServiceRejectsEmptyIdentityAndToken(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "credentials.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	svc, err := New(db, bytes.Repeat([]byte{0x33}, 32), &testValidator{}); if err != nil { t.Fatal(err) }
	if err := svc.Connect(context.Background(), "", "token"); err == nil { t.Fatal("Connect accepted empty user ID") }
	if err := svc.Connect(context.Background(), "user-a", ""); err == nil { t.Fatal("Connect accepted empty token") }
}

func TestServiceDoesNotPersistInvalidToken(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "credentials.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	validator := &testValidator{err: errors.New("unauthorized")}
	svc, err := New(db, bytes.Repeat([]byte{0x33}, 32), validator)
	if err != nil { t.Fatal(err) }
	if err := svc.Connect(context.Background(), "user-a", "bad-token"); err == nil { t.Fatal("Connect accepted invalid token") }
	if _, err := db.GetCredential(context.Background(), "user-a"); err == nil { t.Fatal("invalid token was persisted") }
	if validator.calls != 1 { t.Fatalf("validator calls = %d, want 1", validator.calls) }
}
