package mcpproxy

import (
	"errors"
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/momkencom/coolify-oauth2/internal/store"
)

const (
	mainCoolifyMCPURL = "https://deploy.momken.com/mcp"
	maxRequestBody    = 4 << 20
)

type TokenAuthenticator interface {
	AuthenticateAccessToken(context.Context, string) (store.AccessToken, error)
}

type CredentialProvider interface {
	Token(context.Context, string) (string, error)
}

type Proxy struct {
	upstream    string
	tokens      TokenAuthenticator
	credentials CredentialProvider
	client      *http.Client
}

func New(tokens TokenAuthenticator, credentials CredentialProvider) (*Proxy, error) {
	if tokens == nil || credentials == nil {
		return nil, errors.New("MCP proxy token and credential providers are required")
	}
	return newProxy(mainCoolifyMCPURL, tokens, credentials, &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2: true,
			MaxIdleConns: 100,
			MaxIdleConnsPerHost: 20,
			IdleConnTimeout: 90 * time.Second,
			TLSHandshakeTimeout: 5 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
	})
}

func newProxy(upstream string, tokens TokenAuthenticator, credentials CredentialProvider, client *http.Client) (*Proxy, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Path != "/mcp" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("invalid MCP proxy upstream")
	}
	isMain := u.Scheme == "https" && u.Host == "deploy.momken.com"
	ip := net.ParseIP(u.Hostname())
	isLoopbackTest := u.Scheme == "http" && ip != nil && ip.IsLoopback()
	if !isMain && !isLoopbackTest {
		return nil, errors.New("MCP proxy upstream must be Main Coolify")
	}
	if tokens == nil || credentials == nil || client == nil {
		return nil, errors.New("MCP proxy dependencies are required")
	}
	return &Proxy{upstream: u.String(), tokens: tokens, credentials: credentials, client: client}, nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodGet && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, GET, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	bearer, ok := parseBearer(r.Header.Get("Authorization"))
	if !ok {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	access, err := p.tokens.AuthenticateAccessToken(r.Context(), bearer)
	if err != nil {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	coolifyToken, err := p.credentials.Token(r.Context(), access.UserID)
	if err != nil {
		bearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}

	var body io.Reader
	if r.Method == http.MethodPost {
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			http.Error(w, "MCP POST requests must use application/json", http.StatusUnsupportedMediaType)
			return
		}
		limited := io.LimitReader(r.Body, maxRequestBody+1)
		payload, err := io.ReadAll(limited)
		if err != nil {
			http.Error(w, "unable to read MCP request", http.StatusBadRequest)
			return
		}
		if len(payload) > maxRequestBody {
			http.Error(w, "MCP request body is too large", http.StatusRequestEntityTooLarge)
			return
		}
		body = bytes.NewReader(payload)
	}
	if r.Method != http.MethodDelete && !acceptsMCPResponse(r.Header.Get("Accept")) {
		http.Error(w, "MCP requests must accept application/json and text/event-stream", http.StatusNotAcceptable)
		return
	}

	upstreamRequest, err := http.NewRequestWithContext(r.Context(), r.Method, p.upstream, body)
	if err != nil {
		http.Error(w, "unable to create upstream MCP request", http.StatusInternalServerError)
		return
	}
	upstreamRequest.Header.Set("Authorization", "Bearer "+coolifyToken)
	if r.Method == http.MethodPost {
		upstreamRequest.Header.Set("Content-Type", "application/json")
	}
	upstreamRequest.Header.Set("Accept", r.Header.Get("Accept"))
	for _, name := range []string{"MCP-Protocol-Version", "MCP-Session-Id", "Last-Event-ID"} {
		if value := r.Header.Get(name); value != "" {
			upstreamRequest.Header.Set(name, value)
		}
	}
	if r.Method == http.MethodPost {
		upstreamRequest.ContentLength = int64(r.ContentLength)
		if upstreamRequest.ContentLength < 0 {
			upstreamRequest.ContentLength = -1
		}
	}

	response, err := p.client.Do(upstreamRequest)
	if err != nil {
		if r.Context().Err() != nil { return }
		http.Error(w, "Main Coolify MCP upstream is unavailable", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	for _, name := range []string{
		"Content-Type", "Cache-Control", "MCP-Session-Id", "MCP-Protocol-Version",
		"Last-Event-ID", "Retry-After",
	} {
		if value := response.Header.Values(name); len(value) > 0 {
			for _, item := range value { w.Header().Add(name, item) }
		}
	}
	w.WriteHeader(response.StatusCode)
	if err := copyAndFlush(w, response.Body); err != nil {
		// The client may have disconnected; the request context owns cancellation.
		return
	}
}

func parseBearer(header string) (string, bool) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") ||
		parts[1] == "" || len(parts[1]) > 256 || strings.ContainsAny(parts[1], "\r\n") {
		return "", false
	}
	return parts[1], true
}

func acceptsMCPResponse(header string) bool {
	if header == "" { return false }
	foundJSON, foundSSE := false, false
	for _, item := range strings.Split(header, ",") {
		mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(strings.SplitN(item, ";", 2)[0]))
		if err != nil { continue }
		switch strings.ToLower(mediaType) {
		case "application/json": foundJSON = true
		case "text/event-stream": foundSSE = true
		}
	}
	return foundJSON && foundSSE
}

func bearerError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer realm=\"momken-mcp\", error=\"%s\"", code))
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, http.StatusText(status), status)
}

func copyAndFlush(w http.ResponseWriter, src io.Reader) error {
	flusher, canFlush := w.(http.Flusher)
	buffer := make([]byte, 32<<10)
	for {
		n, readErr := src.Read(buffer)
		if n > 0 {
			if _, err := w.Write(buffer[:n]); err != nil { return err }
			if canFlush { flusher.Flush() }
		}
		if readErr == io.EOF { return nil }
		if readErr != nil { return readErr }
	}
}
