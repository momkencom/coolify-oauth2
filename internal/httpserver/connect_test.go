package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/config"
	"github.com/momkencom/coolify-oauth2/internal/credentials"
	"github.com/momkencom/coolify-oauth2/internal/session"
	"github.com/momkencom/coolify-oauth2/internal/store"
)

type acceptingValidator struct{}

func (acceptingValidator) ValidateToken(_ context.Context, _ string) error { return nil }

func connectTestServer(t *testing.T, issuer string) *http.Server {
	t.Helper()
	db, err := store.OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	t.Cleanup(func() { _ = db.Close() })
	key := make([]byte, 32)
	credentialService, err := credentials.New(db, key, acceptingValidator{})
	if err != nil { t.Fatal(err) }
	sessions, err := session.New(db, 12*time.Hour)
	if err != nil { t.Fatal(err) }
	return New(config.Config{Issuer: issuer, EncryptionKey: key}, Dependencies{
		Store: db, Credentials: credentialService, Sessions: sessions,
	})
}

func TestConnectGETSetsSecurePreAuthCookie(t *testing.T) {
	server := connectTestServer(t, "https://mcp.example.test")
	rec := httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/connect", nil))
	if rec.Code != http.StatusOK { t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK) }
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 { t.Fatalf("cookie count = %d, want 1", len(cookies)) }
	cookie := cookies[0]
	if cookie.Name != connectCookieSecure || !cookie.Secure || !cookie.HttpOnly ||
		cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatalf("unexpected pre-auth cookie attributes: %#v", cookie)
	}
	if !strings.Contains(rec.Body.String(), "name=\"csrf_token\"") {
		t.Fatal("connect form does not contain its CSRF token field")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("connect page must not be cacheable")
	}
}

func TestConnectPOSTRejectsMissingPreAuthCookie(t *testing.T) {
	server := connectTestServer(t, "https://mcp.example.test")
	req := httptest.NewRequest(http.MethodPost, "/connect", strings.NewReader("csrf_token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&coolify_token=not-a-real-token"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	server.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestValidDoubleSubmitRequiresExactNonce(t *testing.T) {
	nonce := strings.Repeat("a", 43)
	if !validDoubleSubmit(nonce, nonce) { t.Fatal("matching nonce rejected") }
	if validDoubleSubmit(nonce, strings.Repeat("b", 43)) { t.Fatal("mismatched nonce accepted") }
	if validDoubleSubmit(nonce, nonce+"x") { t.Fatal("oversized nonce accepted") }
}
