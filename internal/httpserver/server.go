package httpserver

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"mime"
	"net/url"
	"strings"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/config"
	"github.com/momkencom/coolify-oauth2/internal/credentials"
	"github.com/momkencom/coolify-oauth2/internal/identity"
	"github.com/momkencom/coolify-oauth2/internal/oauth"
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
	maxFormBytes        = 8 << 10
)

type Dependencies struct {
	Store       store.Store
	Credentials *credentials.Service
	Sessions    *session.Manager
	OAuth       *oauth.Registry
	MCPProxy    http.Handler
}

func New(cfg config.Config, deps Dependencies) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if deps.MCPProxy == nil {
			http.Error(w, "MCP proxy is unavailable", http.StatusServiceUnavailable)
			return
		}
		deps.MCPProxy.ServeHTTP(w, r)
	}))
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


	mux.HandleFunc("GET /oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		if deps.OAuth == nil || deps.Sessions == nil {
			http.Error(w, "OAuth authorization is unavailable", http.StatusServiceUnavailable)
			return
		}
		principal, ok := currentPrincipal(r, deps.Sessions, sessionCookieName(secureCookies))
		if !ok {
			setPageHeaders(w)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, "<!doctype html><html><meta charset=\"utf-8\"><title>Sign in required</title><body><main><h1>Sign in required</h1><p>Connect your Coolify account, then retry the authorization request.</p><a href=\"/connect\">Connect Coolify</a></main></body></html>")
			return
		}
		csrfCookie, err := r.Cookie(csrfCookieName(secureCookies))
		if err != nil || !deps.Sessions.VerifyCSRF(principal, csrfCookie.Value) {
			http.Error(w, "session CSRF cookie is missing; sign in again", http.StatusForbidden)
			return
		}
		pending, err := deps.OAuth.Begin(r.Context(), principal.UserID, r.URL.Query())
		if err != nil {
			http.Error(w, "invalid OAuth authorization request", http.StatusBadRequest)
			return
		}
		setPageHeaders(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, consentPage(r.URL.Query().Get("client_id"), r.URL.Query().Get("scope"), pending.ID, csrfCookie.Value))
	})
	mux.HandleFunc("POST /oauth/consent", func(w http.ResponseWriter, r *http.Request) {
		if deps.OAuth == nil || deps.Sessions == nil {
			http.Error(w, "OAuth authorization is unavailable", http.StatusServiceUnavailable)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid consent submission", http.StatusBadRequest)
			return
		}
		requestID, requestOK := singleFormValue(r.PostForm, "request_id")
		csrfToken, csrfOK := singleFormValue(r.PostForm, "csrf_token")
		decision, decisionOK := singleFormValue(r.PostForm, "decision")
		if !requestOK || !csrfOK || !decisionOK {
			http.Error(w, "invalid consent form parameters", http.StatusBadRequest)
			return
		}
		cookie, err := r.Cookie(sessionCookieName(secureCookies))
		if err != nil {
			http.Error(w, "sign in before approving access", http.StatusUnauthorized)
			return
		}
		principal, err := deps.Sessions.Get(r.Context(), cookie.Value)
		if err != nil || !deps.Sessions.VerifyCSRF(principal, csrfToken) {
			http.Error(w, "invalid session or CSRF token", http.StatusForbidden)
			return
		}
		if decision != "approve" && decision != "deny" {
			http.Error(w, "invalid consent decision", http.StatusBadRequest)
			return
		}
		pending, err := deps.OAuth.Consume(r.Context(), requestID, principal.UserID)
		if err != nil {
			http.Error(w, "authorization request expired or is invalid", http.StatusBadRequest)
			return
		}
		redirect, err := url.Parse(pending.RedirectURI)
		if err != nil {
			http.Error(w, "registered redirect URI is invalid", http.StatusInternalServerError)
			return
		}
		query := redirect.Query()
		query.Set("state", pending.State)
		if decision == "deny" {
			query.Set("error", "access_denied")
			query.Set("error_description", "The resource owner denied the request")
		} else {
			issued, issueErr := deps.OAuth.IssueCode(r.Context(), pending)
			if issueErr != nil {
				http.Error(w, "unable to issue authorization code", http.StatusInternalServerError)
				return
			}
			query.Set("code", issued.Code)
		}
		redirect.RawQuery = query.Encode()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
	})


	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if deps.OAuth == nil {
			writeOAuthTokenError(w, http.StatusServiceUnavailable, "server_error", "OAuth token endpoint is unavailable")
			return
		}
		mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mediaErr != nil || mediaType != "application/x-www-form-urlencoded" {
			writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "token requests must use application/x-www-form-urlencoded")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "invalid token request")
			return
		}
		grantType, grantOK := singleFormValue(r.PostForm, "grant_type")
		clientID, clientOK := singleFormValue(r.PostForm, "client_id")
		if r.Header.Get("Authorization") != "" {
			writeOAuthTokenError(w, http.StatusBadRequest, "invalid_client", "public clients must not use client authentication")
			return
		}
		if _, suppliedSecret := r.PostForm["client_secret"]; suppliedSecret {
			writeOAuthTokenError(w, http.StatusBadRequest, "invalid_client", "client_secret authentication is not supported")
			return
		}
		if !grantOK || !clientOK {
			writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "grant_type and client_id are required")
			return
		}

		var issued oauth.IssuedTokenPair
		var scope string
		var err error
		switch grantType {
		case "authorization_code":
			code, codeOK := singleFormValue(r.PostForm, "code")
			redirectURI, redirectOK := singleFormValue(r.PostForm, "redirect_uri")
			verifier, verifierOK := singleFormValue(r.PostForm, "code_verifier")
			if !codeOK || !redirectOK || !verifierOK {
				writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "code, redirect_uri and code_verifier are required")
				return
			}
			authorization, err := deps.OAuth.ExchangeCode(r.Context(), code, clientID, redirectURI, verifier)
			if err != nil {
				writeOAuthTokenError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid or expired")
				return
			}
			scope = authorization.Scope
			issued, err = deps.OAuth.IssueTokenPair(r.Context(), authorization)
			if err != nil {
				writeOAuthTokenError(w, http.StatusInternalServerError, "server_error", "unable to issue token pair")
				return
			}
		case "refresh_token":
			refreshToken, refreshOK := singleFormValue(r.PostForm, "refresh_token")
			if !refreshOK {
				writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
				return
			}
			issued, err = deps.OAuth.RotateRefreshToken(r.Context(), refreshToken, clientID)
			if err != nil {
				writeOAuthTokenError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid, expired, or has been reused")
				return
			}
			scope = issued.Scope
		default:
			writeOAuthTokenError(w, http.StatusBadRequest, "unsupported_grant_type", "grant type is not supported")
			return
		}

		accessExpiresIn := int64(time.Until(issued.AccessExpiresAt).Seconds())
		if accessExpiresIn < 1 { accessExpiresIn = 1 }
		refreshExpiresIn := int64(time.Until(issued.RefreshExpiresAt).Seconds())
		if refreshExpiresIn < 1 { refreshExpiresIn = 1 }
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(struct {
			AccessToken      string `json:"access_token"`
			TokenType        string `json:"token_type"`
			ExpiresIn        int64  `json:"expires_in"`
			RefreshToken     string `json:"refresh_token"`
			RefreshExpiresIn int64  `json:"refresh_expires_in"`
			Scope            string `json:"scope,omitempty"`
		}{AccessToken: issued.AccessToken, TokenType: "Bearer", ExpiresIn: accessExpiresIn,
			RefreshToken: issued.RefreshToken, RefreshExpiresIn: refreshExpiresIn, Scope: scope})
	})


	mux.HandleFunc("POST /oauth/revoke", func(w http.ResponseWriter, r *http.Request) {
		if deps.OAuth == nil {
			writeOAuthTokenError(w, http.StatusServiceUnavailable, "server_error", "OAuth revocation is unavailable")
			return
		}
		mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if mediaErr != nil || mediaType != "application/x-www-form-urlencoded" {
			writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "revocation requests must use application/x-www-form-urlencoded")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "invalid revocation request")
			return
		}
		token, tokenOK := singleFormValue(r.PostForm, "token")
		clientID, clientOK := singleFormValue(r.PostForm, "client_id")
		if !tokenOK || !clientOK {
			writeOAuthTokenError(w, http.StatusBadRequest, "invalid_request", "token and client_id are required")
			return
		}
		if err := deps.OAuth.RevokeAccessToken(r.Context(), token, clientID); err != nil {
			if strings.Contains(err.Error(), "not registered") {
				writeOAuthTokenError(w, http.StatusUnauthorized, "invalid_client", "OAuth client is not registered")
				return
			}
			writeOAuthTokenError(w, http.StatusInternalServerError, "server_error", "unable to revoke access token")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("POST /disconnect", func(w http.ResponseWriter, r *http.Request) {
		if deps.Sessions == nil || deps.Credentials == nil {
			http.Error(w, "disconnect is unavailable", http.StatusServiceUnavailable)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid disconnect request", http.StatusBadRequest)
			return
		}
		csrfToken, csrfOK := singleFormValue(r.PostForm, "csrf_token")
		if !csrfOK {
			http.Error(w, "invalid disconnect request", http.StatusBadRequest)
			return
		}
		cookie, err := r.Cookie(sessionCookieName(secureCookies))
		if err != nil {
			http.Error(w, "sign in before disconnecting", http.StatusUnauthorized)
			return
		}
		principal, err := deps.Sessions.Get(r.Context(), cookie.Value)
		if err != nil || !deps.Sessions.VerifyCSRF(principal, csrfToken) {
			http.Error(w, "invalid session or CSRF token", http.StatusForbidden)
			return
		}
		if err := deps.Credentials.Disconnect(r.Context(), principal.UserID); err != nil {
			http.Error(w, "unable to disconnect Coolify account", http.StatusInternalServerError)
			return
		}
		clearCookie(w, sessionCookieName(secureCookies), secureCookies)
		clearCookie(w, csrfCookieName(secureCookies), secureCookies)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/connect", http.StatusSeeOther)
	})

	return &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		// Bound long-running MCP SSE responses while allowing normal streaming.
		WriteTimeout:      2 * time.Minute,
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


func writeOAuthTokenError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
		Description string `json:"error_description"`
	}{Error: code, Description: description})
}
func singleFormValue(values url.Values, key string) (string, bool) {
	entries, ok := values[key]
	if !ok || len(entries) != 1 || entries[0] == "" {
		return "", false
	}
	return entries[0], true
}

func consentPage(clientID, scope, requestID, csrfToken string) string {
	return fmt.Sprintf(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Authorize application</title><body><main><h1>Authorize application</h1><p>Application: %s</p><p>Requested permissions: %s</p><form method="post" action="/oauth/consent"><input type="hidden" name="request_id" value="%s"><input type="hidden" name="csrf_token" value="%s"><button name="decision" value="approve" type="submit">Allow</button><button name="decision" value="deny" type="submit">Deny</button></form></main></body></html>`,
		html.EscapeString(clientID), html.EscapeString(scope), html.EscapeString(requestID), html.EscapeString(csrfToken))
}

func writeConnectedPage(w http.ResponseWriter, principal session.Principal, csrfToken string) {
	setPageHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Coolify connected</title><body><main><h1>Coolify is connected</h1><p>Session expires at %s.</p><form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><button type=\"submit\">Sign out</button></form><form method=\"post\" action=\"/disconnect\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><button type=\"submit\">Disconnect Coolify and revoke tokens</button></form></main></body></html>", html.EscapeString(principal.ExpiresAt.UTC().Format(time.RFC3339)), html.EscapeString(csrfToken), html.EscapeString(csrfToken))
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
