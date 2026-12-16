package httpserver

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/config"
	"github.com/momkencom/coolify-oauth2/internal/credentials"
	"github.com/momkencom/coolify-oauth2/internal/identity"
	"github.com/momkencom/coolify-oauth2/internal/session"
	"github.com/momkencom/coolify-oauth2/internal/store"
)

const (
	sessionCookieSecure = "__Host-momken_session"
	sessionCookieLocal  = "momken_session"
	connectCookieSecure = "__Host-momken_connect_csrf"
	connectCookieLocal  = "momken_connect_csrf"
	csrfCookieSecure    = "__Host-momken_csrf"
	csrfCookieLocal     = "momken_csrf"
	sessionTTL          = 12 * time.Hour
	maxFormBytes        = 8 << 10
)

type Dependencies struct {
	Store       store.Store
	Credentials *credentials.Service
	Sessions    *session.Manager
}

func New(cfg config.Config, deps Dependencies) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if deps.Store == nil || deps.Store.Ping(r.Context()) != nil {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})

	secureCookies := issuerUsesHTTPS(cfg.Issuer)
	mux.HandleFunc("GET /connect", func(w http.ResponseWriter, r *http.Request) {
		if deps.Sessions == nil || deps.Credentials == nil {
			http.Error(w, "connect is unavailable", http.StatusServiceUnavailable)
			return
		}
		if principal, ok := currentPrincipal(r, deps.Sessions, sessionCookieName(secureCookies)); ok {
			csrfCookie, csrfErr := r.Cookie(csrfCookieName(secureCookies))
			if csrfErr == nil && deps.Sessions.VerifyCSRF(principal, csrfCookie.Value) {
				writeConnectedPage(w, principal, csrfCookie.Value)
				return
			}
			http.Error(w, "session CSRF cookie is missing; sign in again", http.StatusForbidden)
			return
		}
		nonce, err := randomNonce()
		if err != nil {
			http.Error(w, "unable to start connection", http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: connectCookieName(secureCookies), Value: nonce, Path: "/",
			HttpOnly: true, Secure: secureCookies, SameSite: http.SameSiteLaxMode,
			MaxAge: 10 * 60, Expires: time.Now().Add(10 * time.Minute),
		})
		setPageHeaders(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, connectPage(nonce))
	})
	mux.HandleFunc("POST /connect", func(w http.ResponseWriter, r *http.Request) {
		if deps.Sessions == nil || deps.Credentials == nil {
			http.Error(w, "connect is unavailable", http.StatusServiceUnavailable)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form submission", http.StatusBadRequest)
			return
		}
		cookie, err := r.Cookie(connectCookieName(secureCookies))
		if err != nil || !validDoubleSubmit(cookie.Value, r.FormValue("csrf_token")) {
			http.Error(w, "connection form expired; reload and try again", http.StatusForbidden)
			return
		}
		token := strings.TrimSpace(r.FormValue("coolify_token"))
		if token == "" || len(token) > 4096 || strings.ContainsAny(token, "\r\n") {
			http.Error(w, "a valid Coolify API token is required", http.StatusBadRequest)
			return
		}
		userID, err := identity.PrincipalID(cfg.EncryptionKey, token)
		if err != nil {
			http.Error(w, "unable to establish identity", http.StatusInternalServerError)
			return
		}
		// The session is not exposed to the browser until token validation and
		// encrypted credential persistence have both completed successfully.
		created, err := deps.Sessions.Create(r.Context(), userID)
		if err != nil {
			http.Error(w, "unable to create browser session", http.StatusInternalServerError)
			return
		}
		if err := deps.Credentials.Connect(r.Context(), userID, token); err != nil {
			_ = deps.Sessions.Delete(r.Context(), created.ID)
			http.Error(w, "Coolify rejected the API token or the credential could not be saved", http.StatusUnauthorized)
			return
		}
		maxAge := int(time.Until(created.ExpiresAt).Seconds())
		http.SetCookie(w, &http.Cookie{
			Name: sessionCookieName(secureCookies), Value: created.ID, Path: "/",
			HttpOnly: true, Secure: secureCookies, SameSite: http.SameSiteLaxMode,
			Expires: created.ExpiresAt, MaxAge: maxAge,
		})
		http.SetCookie(w, &http.Cookie{
			Name: csrfCookieName(secureCookies), Value: created.CSRFToken, Path: "/",
			Secure: secureCookies, SameSite: http.SameSiteLaxMode,
			Expires: created.ExpiresAt, MaxAge: maxAge,
		})
		clearCookie(w, connectCookieName(secureCookies), secureCookies)
		http.Redirect(w, r, "/connect", http.StatusSeeOther)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		if deps.Sessions == nil {
			http.Error(w, "logout is unavailable", http.StatusServiceUnavailable)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form submission", http.StatusBadRequest)
			return
		}
		cookie, err := r.Cookie(sessionCookieName(secureCookies))
		if err != nil {
			clearCookie(w, sessionCookieName(secureCookies), secureCookies)
			clearCookie(w, csrfCookieName(secureCookies), secureCookies)
			http.Redirect(w, r, "/connect", http.StatusSeeOther)
			return
		}
		principal, err := deps.Sessions.Get(r.Context(), cookie.Value)
		if err != nil || !deps.Sessions.VerifyCSRF(principal, r.FormValue("csrf_token")) {
			http.Error(w, "invalid session or CSRF token", http.StatusForbidden)
			return
		}
		if err := deps.Sessions.Delete(r.Context(), cookie.Value); err != nil {
			http.Error(w, "unable to end session", http.StatusInternalServerError)
			return
		}
		clearCookie(w, sessionCookieName(secureCookies), secureCookies)
		clearCookie(w, csrfCookieName(secureCookies), secureCookies)
		http.Redirect(w, r, "/connect", http.StatusSeeOther)
	})

	return &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

func issuerUsesHTTPS(issuer string) bool {
	u, err := url.Parse(issuer)
	return err == nil && u.Scheme == "https"
}

func sessionCookieName(secure bool) string {
	if secure { return sessionCookieSecure }
	return sessionCookieLocal
}

func connectCookieName(secure bool) string {
	if secure { return connectCookieSecure }
	return connectCookieLocal
}

func csrfCookieName(secure bool) string {
	if secure { return csrfCookieSecure }
	return csrfCookieLocal
}

func randomNonce() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil { return "", errors.New("generate CSRF nonce") }
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func validDoubleSubmit(cookieValue, formValue string) bool {
	if len(cookieValue) != 43 || len(formValue) != 43 { return false }
	return subtle.ConstantTimeCompare([]byte(cookieValue), []byte(formValue)) == 1
}

func currentPrincipal(r *http.Request, sessions *session.Manager, cookieName string) (session.Principal, bool) {
	cookie, err := r.Cookie(cookieName)
	if err != nil { return session.Principal{}, false }
	principal, err := sessions.Get(r.Context(), cookie.Value)
	return principal, err == nil
}

func writeConnectedPage(w http.ResponseWriter, principal session.Principal, csrfToken string) {
	setPageHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Coolify connected</title><body><main><h1>Coolify is connected</h1><p>Session expires at %s.</p><form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><button type=\"submit\">Sign out</button></form></main></body></html>", html.EscapeString(principal.ExpiresAt.UTC().Format(time.RFC3339)), html.EscapeString(csrfToken))
}

func connectPage(nonce string) string {
	return fmt.Sprintf("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Connect Coolify</title><body><main><h1>Connect your Coolify account</h1><p>Use a personal API token from your Coolify account. The token is validated against the configured Main Coolify MCP endpoint and stored encrypted.</p><form method=\"post\" action=\"/connect\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><label for=\"token\">Personal Coolify API token</label><input id=\"token\" name=\"coolify_token\" type=\"password\" autocomplete=\"off\" required maxlength=\"4096\"><button type=\"submit\">Connect</button></form></main></body></html>", html.EscapeString(nonce))
}

func setPageHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func clearCookie(w http.ResponseWriter, name string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/", HttpOnly: true, Secure: secure,
		SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0),
	})
}
