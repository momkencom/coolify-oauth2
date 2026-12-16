package mcpproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

type testTokens struct {
	userID string
	err error
}

func (t testTokens) AuthenticateAccessToken(context.Context, string) (store.AccessToken, error) {
	if t.err != nil { return store.AccessToken{}, t.err }
	return store.AccessToken{UserID: t.userID, Scope: "mcp"}, nil
}

type testCredentials struct {
	userID string
	token string
	err error
}

func (c testCredentials) Token(_ context.Context, userID string) (string, error) {
	if c.err != nil { return "", c.err }
	if userID != c.userID { return "", context.Canceled }
	return c.token, nil
}

func TestProxyUsesOnlyTheAuthenticatedUsersCoolifyCredential(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer personal-coolify-token" {
			t.Errorf("upstream Authorization = %q, want the user's Coolify credential", got)
		}
		if got := r.Header.Get("MCP-Session-Id"); got != "session-123" {
			t.Errorf("MCP-Session-Id = %q, want forwarded session", got)
		}
		if got := r.Header.Get("MCP-Protocol-Version"); got != "2025-03-26" {
			t.Errorf("MCP-Protocol-Version = %q, want forwarded protocol version", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("MCP-Session-Id", "session-456")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()
	client := upstream.Client()
	proxy, err := newProxy(upstream.URL+"/mcp", testTokens{userID: "principal-1"}, testCredentials{
		userID: "principal-1", token: "personal-coolify-token",
	}, client)
	if err != nil { t.Fatal(err) }

	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	request.Header.Set("Authorization", "Bearer gateway-access-token")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set("MCP-Session-Id", "session-123")
	request.Header.Set("MCP-Protocol-Version", "2025-03-26")
	response := httptest.NewRecorder()
	proxy.ServeHTTP(response, request)

	if response.Code != http.StatusAccepted { t.Fatalf("proxy status = %d, want 202: %s", response.Code, response.Body.String()) }
	if response.Header().Get("MCP-Session-Id") != "session-456" { t.Fatal("upstream MCP session header was not returned") }
	if !strings.Contains(response.Body.String(), `"jsonrpc":"2.0"`) { t.Fatal("upstream MCP response body was not proxied") }
}

func TestProxyRejectsMissingOrInvalidBearerToken(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("upstream must not be called for an unauthenticated request")
	}))
	defer upstream.Close()
	proxy, err := newProxy(upstream.URL+"/mcp", testTokens{err: context.Canceled}, testCredentials{}, upstream.Client())
	if err != nil { t.Fatal(err) }
	for _, authorization := range []string{"", "Basic abc", "Bearer"} {
		request := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		request.Header.Set("Authorization", authorization)
		request.Header.Set("Accept", "application/json, text/event-stream")
		response := httptest.NewRecorder()
		proxy.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized { t.Fatalf("Authorization %q status = %d, want 401", authorization, response.Code) }
		if response.Header().Get("WWW-Authenticate") == "" { t.Fatal("missing WWW-Authenticate challenge") }
	}
}

func TestProxyRejectsUnsupportedMethodAndOversizedBody(t *testing.T) {
	upstream := httptest.NewServer(http.NotFoundHandler())
	defer upstream.Close()
	proxy, err := newProxy(upstream.URL+"/mcp", testTokens{userID: "principal-1"}, testCredentials{
		userID: "principal-1", token: "personal-token",
	}, upstream.Client())
	if err != nil { t.Fatal(err) }

	methodRequest := httptest.NewRequest(http.MethodPut, "/mcp", nil)
	methodRequest.Header.Set("Authorization", "Bearer gateway-token")
	methodResponse := httptest.NewRecorder()
	proxy.ServeHTTP(methodResponse, methodRequest)
	if methodResponse.Code != http.StatusMethodNotAllowed { t.Fatalf("PUT status = %d, want 405", methodResponse.Code) }

	largeBody := strings.NewReader(strings.Repeat("x", maxRequestBody+1))
	bodyRequest := httptest.NewRequest(http.MethodPost, "/mcp", largeBody)
	bodyRequest.Header.Set("Authorization", "Bearer gateway-token")
	bodyRequest.Header.Set("Content-Type", "application/json")
	bodyRequest.Header.Set("Accept", "application/json, text/event-stream")
	bodyResponse := httptest.NewRecorder()
	proxy.ServeHTTP(bodyResponse, bodyRequest)
	if bodyResponse.Code != http.StatusRequestEntityTooLarge { t.Fatalf("oversized request status = %d, want 413", bodyResponse.Code) }
}
