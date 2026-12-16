package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

const principalDomain = "momken-coolify-oauth2/principal/v1\x00"

// PrincipalID derives a stable pseudonymous gateway subject from proof of
// possession of a validated Coolify API token. The key must be the gateway's
// 32-byte encryption key; domain separation prevents cross-purpose reuse.
// The raw token is never used as a database key or returned.
func PrincipalID(key []byte, coolifyToken string) (string, error) {
	if len(key) != 32 {
		return "", errors.New("identity derivation key must be 32 bytes")
	}
	if strings.TrimSpace(coolifyToken) == "" {
		return "", errors.New("validated Coolify token is required")
	}

	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(principalDomain))
	_, _ = mac.Write([]byte(coolifyToken))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}
