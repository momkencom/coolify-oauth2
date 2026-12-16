package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

const (
	RefreshTokenTTL       = 30 * 24 * time.Hour
	RefreshTokenFamilyTTL = 90 * 24 * time.Hour
)

type IssuedTokenPair struct {
	AccessToken      string
	RefreshToken     string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
	Scope            string
}

type refreshTokenStore interface {
	CreateTokenPair(context.Context, store.AccessToken, store.RefreshToken) error
	LookupRefreshToken(context.Context, []byte) (store.RefreshToken, error)
	RotateRefreshToken(context.Context, []byte, store.AccessToken, store.RefreshToken, time.Time) error
}

func (r *Registry) IssueTokenPair(ctx context.Context, authorization store.AuthorizationCode) (IssuedTokenPair, error) {
	if strings.TrimSpace(authorization.UserID) == "" ||
		strings.TrimSpace(authorization.ClientID) == "" ||
		!r.now().Before(authorization.ExpiresAt) {
		return IssuedTokenPair{}, errors.New("a valid exchanged authorization code is required")
	}
	storage, ok := r.store.(refreshTokenStore)
	if !ok {
		return IssuedTokenPair{}, errors.New("OAuth refresh-token persistence is unavailable")
	}
	now := r.now().UTC()
	_, familySeed, err := GenerateToken()
	if err != nil {
		return IssuedTokenPair{}, errors.New("generate refresh-token family ID")
	}
	familyID := hex.EncodeToString(familySeed)
	accessPlain, accessHash, err := GenerateToken()
	if err != nil {
		return IssuedTokenPair{}, errors.New("generate OAuth access token")
	}
	refreshPlain, refreshHash, err := GenerateToken()
	if err != nil {
		return IssuedTokenPair{}, errors.New("generate OAuth refresh token")
	}
	accessExpiry := now.Add(AccessTokenTTL)
	familyExpiry := now.Add(RefreshTokenFamilyTTL)
	refreshExpiry := now.Add(RefreshTokenTTL)
	if refreshExpiry.After(familyExpiry) {
		refreshExpiry = familyExpiry
	}
	access := store.AccessToken{TokenHash: accessHash, UserID: authorization.UserID,
		ClientID: authorization.ClientID, Scope: authorization.Scope, CreatedAt: now, ExpiresAt: accessExpiry}
	refresh := store.RefreshToken{TokenHash: refreshHash, FamilyID: familyID,
		UserID: authorization.UserID, ClientID: authorization.ClientID, Scope: authorization.Scope,
		CreatedAt: now, ExpiresAt: refreshExpiry, FamilyExpiresAt: familyExpiry}
	if err := storage.CreateTokenPair(ctx, access, refresh); err != nil {
		return IssuedTokenPair{}, errors.New("persist OAuth token pair")
	}
	return IssuedTokenPair{AccessToken: accessPlain, RefreshToken: refreshPlain,
		AccessExpiresAt: accessExpiry, RefreshExpiresAt: refreshExpiry, Scope: authorization.Scope}, nil
}

// RotateRefreshToken rotates one opaque refresh token. All expiry and replay
// decisions are finalized by the atomic storage operation: consumed-token
// replay must still revoke its family after that token's individual expiry.
func (r *Registry) RotateRefreshToken(ctx context.Context, plain, clientID string) (IssuedTokenPair, error) {
	if plain == "" || len(plain) > 256 || strings.ContainsAny(plain, "\r\n ") {
		return IssuedTokenPair{}, store.ErrRefreshTokenInvalid
	}
	storage, ok := r.store.(refreshTokenStore)
	if !ok {
		return IssuedTokenPair{}, errors.New("OAuth refresh-token persistence is unavailable")
	}
	oldHash := sha256.Sum256([]byte(plain))
	current, err := storage.LookupRefreshToken(ctx, oldHash[:])
	if err != nil {
		return IssuedTokenPair{}, err
	}
	if strings.TrimSpace(clientID) == "" || current.ClientID != clientID {
		return IssuedTokenPair{}, store.ErrRefreshTokenInvalid
	}
	now := r.now().UTC()
	// Do not reject expiry here. The store checks consumed state before expiry
	// in one transaction, so an expired consumed token is still recognized as
	// replay and revokes its family. An unconsumed expired token is rejected
	// and its expired family is cleaned up by that same storage operation.
	accessPlain, accessHash, err := GenerateToken()
	if err != nil {
		return IssuedTokenPair{}, errors.New("generate OAuth access token")
	}
	refreshPlain, refreshHash, err := GenerateToken()
	if err != nil {
		return IssuedTokenPair{}, errors.New("generate OAuth refresh token")
	}
	accessExpiry := now.Add(AccessTokenTTL)
	refreshExpiry := now.Add(RefreshTokenTTL)
	if refreshExpiry.After(current.FamilyExpiresAt) {
		refreshExpiry = current.FamilyExpiresAt
	}
	access := store.AccessToken{TokenHash: accessHash, UserID: current.UserID,
		ClientID: current.ClientID, Scope: current.Scope, CreatedAt: now, ExpiresAt: accessExpiry}
	replacement := store.RefreshToken{TokenHash: refreshHash, FamilyID: current.FamilyID,
		UserID: current.UserID, ClientID: current.ClientID, Scope: current.Scope,
		CreatedAt: now, ExpiresAt: refreshExpiry, FamilyExpiresAt: current.FamilyExpiresAt}
	if err := storage.RotateRefreshToken(ctx, oldHash[:], access, replacement, now); err != nil {
		return IssuedTokenPair{}, err
	}
	return IssuedTokenPair{AccessToken: accessPlain, RefreshToken: refreshPlain,
		AccessExpiresAt: accessExpiry, RefreshExpiresAt: refreshExpiry, Scope: current.Scope}, nil
}
