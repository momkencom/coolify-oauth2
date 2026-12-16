package coolify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidatorAcceptsSuccessfulMCPInitialize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { t.Errorf("method = %s", r.Method) }
		if r.URL.Path != "/mcp" { t.Errorf("path = %s", r.URL.Path) }
		if got := r.Header.Get("Authorization"); got != "Bearer user-secret-token" { t.Errorf("authorization = %q", got) }
		if !strings.Contains(r.Header.Get("Accept"), "application/json") { t.Errorf("Accept = %q", r.Header.Get("Accept")) }
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil { t.Errorf("decode request: %v", err) }
		if req["method"] != "initialize" { t.Errorf("method = %v", req["method"]) }
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"token-validation","result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"coolify","version":"test"}}}`))
	}))
	defer srv.Close()
	v := newValidator(srv.URL+"/mcp", srv.Client())
	if err := v.ValidateToken(context.Background(), "user-secret-token"); err != nil { t.Fatalf("ValidateToken() error = %v", err) }
}

func TestValidatorRejectsUnauthorizedToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unauthorized", http.StatusUnauthorized) }))
	defer srv.Close()
	v := newValidator(srv.URL+"/mcp", srv.Client())
	if err := v.ValidateToken(context.Background(), "bad-token"); err == nil { t.Fatal("ValidateToken accepted unauthorized token") }
}

func TestValidatorRejectsNonMCPResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Type","application/json"); _, _ = w.Write([]byte(`{"ok":true}`)) }))
	defer srv.Close()
	v := newValidator(srv.URL+"/mcp", srv.Client())
	if err := v.ValidateToken(context.Background(), "token"); err == nil { t.Fatal("ValidateToken accepted non-MCP response") }
}

func TestValidatorRejectsRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w,r,target.URL,http.StatusFound) }))
	defer source.Close()
	v := newValidator(source.URL+"/mcp", &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
	if err := v.ValidateToken(context.Background(), "token"); err == nil { t.Fatal("ValidateToken accepted redirect") }
}

func TestValidatorAcceptsServerSentEventInitialize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"token-validation\",\"result\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},\"serverInfo\":{\"name\":\"coolify\",\"version\":\"test\"}}}\n\n"))
	}))
	defer srv.Close()
	v := newValidator(srv.URL+"/mcp", srv.Client())
	if err := v.ValidateToken(context.Background(), "token"); err != nil { t.Fatalf("ValidateToken() error = %v", err) }
}

func TestValidatorRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(strings.Repeat("x", (1<<20)+1)))
	}))
	defer srv.Close()
	v := newValidator(srv.URL+"/mcp", srv.Client())
	if err := v.ValidateToken(context.Background(), "token"); err == nil { t.Fatal("ValidateToken accepted oversized response") }
}

func TestValidatorRejectsInvalidTokenInput(t *testing.T) {
	v := NewValidator()
	for _, token := range []string{"", "  ", "bad\r\ntoken"} {
		if err := v.ValidateToken(context.Background(), token); err == nil { t.Fatalf("ValidateToken accepted %q", token) }
	}
}
