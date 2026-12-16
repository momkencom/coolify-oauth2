package httpserver

import (
	"net/url"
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

func TestConnectAndLogoutLifecycle(t *testing.T) {
	server := connectTestServer(t, "https://mcp.example.test")
	getRec := httptest.NewRecorder()
	server.Handler.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/connect", nil))
	preAuth := getRec.Result().Cookies()[0]
	body := getRec.Body.String()
	const marker = `name="csrf_token" value="`
	parts := strings.SplitN(body, marker, 2)
	if len(parts) != 2 { t.Fatal("connect form CSRF token missing") }
	csrf := strings.SplitN(parts[1], "\"", 2)[0]

	form := url.Values{"csrf_token": {csrf}, "coolify_token": {"test-personal-coolify-token"}}
	postReq := httptest.NewRequest(http.MethodPost, "/connect", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.AddCookie(preAuth)
	postRec := httptest.NewRecorder()
	server.Handler.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusSeeOther { t.Fatalf("connect status = %d, want %d: %s", postRec.Code, http.StatusSeeOther, postRec.Body.String()) }

	var sessionCookie, csrfCookie *http.Cookie
	for _, cookie := range postRec.Result().Cookies() {
		switch cookie.Name {
		case sessionCookieSecure: sessionCookie = cookie
		case csrfCookieSecure: csrfCookie = cookie
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || !sessionCookie.Secure { t.Fatal("secure HttpOnly session cookie was not issued") }
	if csrfCookie == nil || csrfCookie.HttpOnly || !csrfCookie.Secure { t.Fatal("readable secure CSRF cookie was not issued") }

	accountReq := httptest.NewRequest(http.MethodGet, "/connect", nil)
	accountReq.AddCookie(sessionCookie)
	accountReq.AddCookie(csrfCookie)
	accountRec := httptest.NewRecorder()
	server.Handler.ServeHTTP(accountRec, accountReq)
	if accountRec.Code != http.StatusOK || !strings.Contains(accountRec.Body.String(), "Coolify is connected") {
		t.Fatalf("connected page status/body unexpected: %d %s", accountRec.Code, accountRec.Body.String())
	}

	logoutForm := url.Values{"csrf_token": {csrfCookie.Value}}
	logoutReq := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(logoutForm.Encode()))
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.AddCookie(sessionCookie)
	logoutRec := httptest.NewRecorder()
	server.Handler.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusSeeOther { t.Fatalf("logout status = %d, want %d", logoutRec.Code, http.StatusSeeOther) }
}
