package secretbox

import (
	"bytes"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	plain := []byte("coolify-user-api-token")
	sealed, err := Seal(key, plain)
	if err != nil { t.Fatalf("Seal() error = %v", err) }
	if bytes.Contains(sealed, plain) { t.Fatal("ciphertext contains plaintext") }
	got, err := Open(key, sealed)
	if err != nil { t.Fatalf("Open() error = %v", err) }
	if !bytes.Equal(got, plain) { t.Fatalf("Open() = %q, want %q", got, plain) }
}

func TestSealUsesUniqueNonce(t *testing.T) {
	key := bytes.Repeat([]byte{0x24}, 32)
	a, err := Seal(key, []byte("same")); if err != nil { t.Fatal(err) }
	b, err := Seal(key, []byte("same")); if err != nil { t.Fatal(err) }
	if bytes.Equal(a, b) { t.Fatal("repeated encryption produced identical ciphertext") }
}

func TestOpenRejectsTamperingAndWrongKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	sealed, err := Seal(key, []byte("secret")); if err != nil { t.Fatal(err) }
	sealed[len(sealed)-1] ^= 0x80
	if _, err := Open(key, sealed); err == nil { t.Fatal("Open() accepted tampered ciphertext") }
	sealed, err = Seal(key, []byte("secret")); if err != nil { t.Fatal(err) }
	if _, err := Open(bytes.Repeat([]byte{0x12}, 32), sealed); err == nil { t.Fatal("Open() accepted wrong key") }
}

func TestSealRejectsInvalidKey(t *testing.T) {
	if _, err := Seal([]byte("short"), []byte("secret")); err == nil { t.Fatal("Seal() accepted invalid key") }
}
