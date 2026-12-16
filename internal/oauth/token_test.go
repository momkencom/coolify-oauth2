package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func TestGenerateTokenReturnsRandomTokenAndMatchingHash(t *testing.T) {
	plain, hash, err := GenerateToken()
	if err != nil { t.Fatalf("GenerateToken() error = %v", err) }
	raw, err := base64.RawURLEncoding.DecodeString(plain)
	if err != nil { t.Fatalf("token is not base64url: %v", err) }
	if len(raw) != 32 { t.Fatalf("token entropy bytes = %d, want 32", len(raw)) }
	want := sha256.Sum256([]byte(plain))
	if string(hash) != string(want[:]) { t.Fatal("returned hash does not match token") }
	other, _, err := GenerateToken()
	if err != nil { t.Fatal(err) }
	if plain == other { t.Fatal("GenerateToken() returned duplicate tokens") }
}
