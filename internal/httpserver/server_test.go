package httpserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/config"
	"github.com/momkencom/coolify-oauth2/internal/store"
	"github.com/momkencom/coolify-oauth2/internal/session"
	"github.com/momkencom/coolify-oauth2/internal/oauth"
)

func TestHealthEndpoint(t *testing.T) {
	s := New(config.Config{}, Dependencies{})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	s.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Body.String(); got != "ok\n" {
		t.Fatalf("GET /healthz body = %q, want %q", got, "ok\n")
	}
}

func TestReadinessEndpoint(t *testing.T) {
	db, err := store.OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	s := New(config.Config{}, Dependencies{Store: db})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	s.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /readyz status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestServerShutdown(t *testing.T) {
	s := New(config.Config{HTTPAddr: "127.0.0.1:0"}, Dependencies{})
	listener, err := net.Listen("tcp", s.Addr)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.Serve(listener) }()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("Serve() error = %v, want http.ErrServerClosed", err)
	}
}

func TestReadinessFailsWithoutCredentialStore(t *testing.T) {
	s := New(config.Config{}, Dependencies{})
	rec := httptest.NewRecorder()
	s.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
}

func TestOAuthAuthorizationConsentIssuesBoundCode(t *testing.T) {
	ctx := context.Background()
	db, err := store.OpenSQLite(":memory:")
	if err != nil { t.Fatal(err) }
	defer db.Close()
	sessions, err := session.New(db, time.Hour)
	if err != nil { t.Fatal(err) }
	created, err := sessions.Create(ctx, "principal-test")
	if err != nil { t.Fatal(err) }
	registry, err := oauth.NewRegistry(db)
	if err != nil { t.Fatal(err) }
	if err := registry.Register(ctx, store.OAuthClient{
		ClientID: "client-test", Name: "Test application",
		RedirectURIs: []string{"https://client.example/callback"},
		Scopes: []string{"mcp"},
	}); err != nil { t.Fatal(err) }

	verifier := strings.Repeat("v", 43)
	challengeBytes := sha256.Sum256([]byte(verifier))
	query := url.Values{
		"response_type": {"code"},
		"client_id": {"client-test"},
		"redirect_uri": {"https://client.example/callback"},
		"state": {"state-123"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challengeBytes[:])},
		"code_challenge_method": {"S256"},
		"scope": {"mcp"},
	}
	server := New(config.Config{}, Dependencies{Store: db, Sessions: sessions, OAuth: registry})
	request := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+query.Encode(), nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieLocal, Value: created.ID})
	request.AddCookie(&http.Cookie{Name: csrfCookieLocal, Value: created.CSRFToken})
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK { t.Fatalf("GET /oauth/authorize status = %d, want %d: %s", response.Code, http.StatusOK, response.Body.String()) }
	match := regexp.MustCompile(`name="request_id" value="([^"]+)"`).FindStringSubmatch(response.Body.String())
	if len(match) != 2 { t.Fatal("consent page did not include pending request handle") }

	form := url.Values{"request_id": {match[1]}, "csrf_token": {created.CSRFToken}, "decision": {"approve"}}
	post := httptest.NewRequest(http.MethodPost, "/oauth/consent", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: sessionCookieLocal, Value: created.ID})
	post.AddCookie(&http.Cookie{Name: csrfCookieLocal, Value: created.CSRFToken})
	posted := httptest.NewRecorder()
	server.Handler.ServeHTTP(posted, post)
	if posted.Code != http.StatusSeeOther { t.Fatalf("POST /oauth/consent status = %d, want %d: %s", posted.Code, http.StatusSeeOther, posted.Body.String()) }
	location, err := url.Parse(posted.Header().Get("Location"))
	if err != nil { t.Fatal(err) }
	if location.Query().Get("state") != "state-123" || location.Query().Get("code") == "" {
		t.Fatalf("authorization redirect missing code/state: %s", location.String())
	}
	exchanged, err := registry.ExchangeCode(ctx, location.Query().Get("code"), "client-test", "https://client.example/callback", verifier)
	if err != nil { t.Fatal(err) }
	if exchanged.UserID != "principal-test" { t.Fatalf("authorization code principal = %q, want principal-test", exchanged.UserID) }
}
