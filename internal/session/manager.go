package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

const secretBytes = 32

type Manager struct {
	store store.Store
	ttl time.Duration
	now func() time.Time
}

type Created struct {
	ID string
	CSRFToken string
	ExpiresAt time.Time
}

type Principal struct {
	UserID string
	CSRFHash []byte
	ExpiresAt time.Time
}

func New(storage store.Store, ttl time.Duration) (*Manager, error) {
	if storage == nil { return nil, errors.New("session store is required") }
	if ttl < time.Minute || ttl > 24*time.Hour { return nil, errors.New("session TTL must be between one minute and 24 hours") }
	return &Manager{store: storage, ttl: ttl, now: time.Now}, nil
}

func (m *Manager) Create(ctx context.Context, userID string) (Created, error) {
	if strings.TrimSpace(userID) == "" || len(userID) > 256 { return Created{}, errors.New("valid authenticated user ID is required") }
	sessionID, err := randomSecret()
	if err != nil { return Created{}, errors.New("generate browser session") }
	csrfToken, err := randomSecret()
	if err != nil { return Created{}, errors.New("generate CSRF token") }
	expires := m.now().UTC().Add(m.ttl)
	record := store.BrowserSession{
		SessionHash: digest(sessionID), UserID: userID,
		CSRFHash: digest(csrfToken), ExpiresAt: expires,
	}
	if err := m.store.CreateSession(ctx, record); err != nil { return Created{}, errors.New("persist browser session") }
	return Created{ID: sessionID, CSRFToken: csrfToken, ExpiresAt: expires}, nil
}

func (m *Manager) Get(ctx context.Context, sessionID string) (Principal, error) {
	if sessionID == "" || len(sessionID) > 128 { return Principal{}, errors.New("invalid browser session") }
	hash := digest(sessionID)
	record, err := m.store.GetSession(ctx, hash)
	if err != nil { return Principal{}, errors.New("browser session not found") }
	if !m.now().Before(record.ExpiresAt) {
		_ = m.store.DeleteSession(ctx, hash)
		return Principal{}, errors.New("browser session expired")
	}
	return Principal{UserID: record.UserID, CSRFHash: append([]byte(nil), record.CSRFHash...), ExpiresAt: record.ExpiresAt}, nil
}

func (m *Manager) VerifyCSRF(principal Principal, token string) bool {
	if token == "" || len(token) > 128 { return false }
	got := digest(token)
	return len(principal.CSRFHash) == sha256.Size && subtle.ConstantTimeCompare(got, principal.CSRFHash) == 1
}

func (m *Manager) Delete(ctx context.Context, sessionID string) error {
	if sessionID == "" || len(sessionID) > 128 { return errors.New("invalid browser session") }
	if err := m.store.DeleteSession(ctx, digest(sessionID)); err != nil { return errors.New("delete browser session") }
	return nil
}

func (m *Manager) Cleanup(ctx context.Context) error {
	if err := m.store.DeleteExpiredSessions(ctx, m.now()); err != nil { return errors.New("clean expired browser sessions") }
	return nil
}

func randomSecret() (string, error) {
	raw := make([]byte, secretBytes)
	if _, err := rand.Read(raw); err != nil { return "", err }
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func digest(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}
