package credentials

import (
	"context"
	"errors"
	"strings"

	"github.com/momkencom/coolify-oauth2/internal/secretbox"
	"github.com/momkencom/coolify-oauth2/internal/store"
)

type TokenValidator interface {
	ValidateToken(context.Context, string) error
}

type Service struct {
	store     store.Store
	key       []byte
	validator TokenValidator
}

func New(storage store.Store, encryptionKey []byte, validator TokenValidator) (*Service, error) {
	if storage == nil { return nil, errors.New("credential store is required") }
	if len(encryptionKey) != 32 { return nil, errors.New("credential encryption key must be 32 bytes") }
	if validator == nil { return nil, errors.New("Coolify token validator is required") }
	return &Service{store: storage, key: append([]byte(nil), encryptionKey...), validator: validator}, nil
}

// Connect validates a user's token against Main Coolify before encrypting and persisting it.
func (s *Service) Connect(ctx context.Context, userID, token string) error {
	if strings.TrimSpace(userID) == "" || len(userID) > 256 { return errors.New("valid authenticated user ID is required") }
	if strings.TrimSpace(token) == "" { return errors.New("Coolify API token is required") }
	if err := s.validator.ValidateToken(ctx, token); err != nil { return errors.New("Coolify API token validation failed") }
	ciphertext, err := secretbox.Seal(s.key, []byte(token))
	if err != nil { return errors.New("encrypt Coolify credential") }
	if err := s.store.SaveCredential(ctx, userID, ciphertext); err != nil { return errors.New("save Coolify credential") }
	return nil
}

func (s *Service) Token(ctx context.Context, userID string) (string, error) {
	if strings.TrimSpace(userID) == "" { return "", errors.New("authenticated user ID is required") }
	ciphertext, err := s.store.GetCredential(ctx, userID)
	if err != nil { return "", errors.New("Coolify credential is not connected") }
	plain, err := secretbox.Open(s.key, ciphertext)
	if err != nil { return "", errors.New("Coolify credential cannot be decrypted") }
	return string(plain), nil
}

func (s *Service) Disconnect(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" { return errors.New("authenticated user ID is required") }
	if err := s.store.DeletePrincipalData(ctx, userID); err != nil { return errors.New("disconnect Coolify account and revoke principal data") }
	return nil
}
