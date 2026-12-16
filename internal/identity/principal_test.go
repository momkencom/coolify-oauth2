package identity

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrincipalIDIsStableAndPseudonymous(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	token := "coolify-secret-token"

	first, err := PrincipalID(key, token)
	if err != nil {
		t.Fatal(err)
	}
	second, err := PrincipalID(key, token)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("same validated token produced different principal IDs")
	}
	if strings.Contains(first, token) {
		t.Fatal("principal ID contains the raw Coolify token")
	}
}

func TestPrincipalIDSeparatesTokensAndKeys(t *testing.T) {
	keyA := bytes.Repeat([]byte{0x11}, 32)
	keyB := bytes.Repeat([]byte{0x22}, 32)

	a, err := PrincipalID(keyA, "token-a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := PrincipalID(keyA, "token-b")
	if err != nil {
		t.Fatal(err)
	}
	c, err := PrincipalID(keyB, "token-a")
	if err != nil {
		t.Fatal(err)
	}
	if a == b || a == c {
		t.Fatal("principal derivation failed to separate token or key")
	}
}

func TestPrincipalIDRejectsInvalidInput(t *testing.T) {
	if _, err := PrincipalID([]byte("short"), "token"); err == nil {
		t.Fatal("accepted short derivation key")
	}
	if _, err := PrincipalID(bytes.Repeat([]byte{1}, 32), "  "); err == nil {
		t.Fatal("accepted empty token")
	}
}
