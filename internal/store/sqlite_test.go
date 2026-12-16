package store

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"testing"
)

func TestSQLiteCredentialLifecycle(t *testing.T) {
	ctx := context.Background()
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil { t.Fatalf("OpenSQLite() error = %v", err) }
	defer db.Close()
	if err := db.SaveCredential(ctx, "user-1", []byte("ciphertext-one")); err != nil { t.Fatalf("SaveCredential() error = %v", err) }
	got, err := db.GetCredential(ctx, "user-1")
	if err != nil { t.Fatalf("GetCredential() error = %v", err) }
	if !bytes.Equal(got, []byte("ciphertext-one")) { t.Fatalf("GetCredential() = %q", got) }
	if err := db.SaveCredential(ctx, "user-1", []byte("ciphertext-two")); err != nil { t.Fatalf("upsert: %v", err) }
	got, err = db.GetCredential(ctx, "user-1")
	if err != nil || !bytes.Equal(got, []byte("ciphertext-two")) { t.Fatalf("updated credential = %q, err=%v", got, err) }
	if err := db.DeleteCredential(ctx, "user-1"); err != nil { t.Fatalf("DeleteCredential() error = %v", err) }
	if _, err := db.GetCredential(ctx, "user-1"); err == nil { t.Fatal("GetCredential() found deleted credential") }
}

func TestSQLiteCredentialsAreIsolatedByUser(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	ctx := context.Background()
	if err := db.SaveCredential(ctx, "alice", []byte("alice-token")); err != nil { t.Fatal(err) }
	if err := db.SaveCredential(ctx, "bob", []byte("bob-token")); err != nil { t.Fatal(err) }
	a, err := db.GetCredential(ctx, "alice"); if err != nil { t.Fatal(err) }
	b, err := db.GetCredential(ctx, "bob"); if err != nil { t.Fatal(err) }
	if bytes.Equal(a, b) || string(a) != "alice-token" || string(b) != "bob-token" { t.Fatalf("credentials crossed users: alice=%q bob=%q", a, b) }
}

func TestSQLiteConcurrentCredentialWrites(t *testing.T) {
	db, err := OpenSQLite(filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil { t.Fatal(err) }
	defer db.Close()
	ctx := context.Background()
	const users = 12
	errs := make(chan error, users)
	for i := 0; i < users; i++ {
		go func(i int) { errs <- db.SaveCredential(ctx, fmt.Sprintf("user-%d", i), []byte(fmt.Sprintf("token-%d", i))) }(i)
	}
	for i := 0; i < users; i++ { if err := <-errs; err != nil { t.Fatalf("concurrent save: %v", err) } }
}
