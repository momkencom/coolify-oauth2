package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
)

// GenerateToken returns a 256-bit URL-safe bearer token and its SHA-256 digest.
// Persist only the digest; the plaintext is returned once to the issuing client.
func GenerateToken() (plain string, hash []byte, err error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", nil, errors.New("generate secure gateway token")
	}
	plain = base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256([]byte(plain))
	return plain, digest[:], nil
}
