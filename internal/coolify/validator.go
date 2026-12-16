package coolify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const MainMCPURL = "https://deploy.momken.com/mcp"

type Validator struct {
	endpoint string
	client   *http.Client
}

func NewValidator() *Validator {
	return &Validator{
		endpoint: MainMCPURL,
		client: &http.Client{
			Timeout: 8 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// newValidator is restricted to package tests so production cannot select an upstream.
func newValidator(endpoint string, client *http.Client) *Validator {
	return &Validator{endpoint: endpoint, client: client}
}

func (v *Validator) ValidateToken(ctx context.Context, token string) error {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 4096 || strings.ContainsAny(token, "\r\n") {
		return errors.New("valid Coolify API token is required")
	}
	u, err := url.Parse(v.endpoint)
	if err != nil || u.Scheme != "https" || u.Host != "deploy.momken.com" || u.Path != "/mcp" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		// The production constructor is pinned to Main Coolify. Test-only validators
		// use httptest endpoints and never enter a deployed binary path.
		if !strings.HasPrefix(v.endpoint, "http://127.0.0.1:") && !strings.HasPrefix(v.endpoint, "http://[::1]:") {
			return errors.New("Coolify validator endpoint is not the fixed Main Coolify MCP URL")
		}
	}
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id": "token-validation",
		"method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities": map[string]any{},
			"clientInfo": map[string]string{"name": "momken-coolify-oauth2", "version": "0.1.0"},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil { return errors.New("prepare Coolify token validation") }
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint, bytes.NewReader(body))
	if err != nil { return errors.New("prepare Coolify token validation") }
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := v.client.Do(req)
	if err != nil { return errors.New("Coolify token validation request failed") }
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Coolify rejected API token (HTTP %d)", resp.StatusCode)
	}
	const maxResponse = 1 << 20
	response, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil || len(response) > maxResponse {
		return errors.New("Coolify token validation response is invalid or too large")
	}
	if !validInitializeResponse(resp.Header.Get("Content-Type"), response) {
		return errors.New("Coolify did not return a valid MCP initialize response")
	}
	return nil
}

func validInitializeResponse(contentType string, body []byte) bool {
	var candidates [][]byte
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		for _, line := range bytes.Split(body, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if bytes.HasPrefix(line, []byte("data:")) {
				candidates = append(candidates, bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:"))))
			}
		}
	} else {
		candidates = append(candidates, body)
	}
	for _, candidate := range candidates {
		var message struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result struct {
				ProtocolVersion string `json:"protocolVersion"`
				ServerInfo struct { Name string `json:"name"` } `json:"serverInfo"`
			} `json:"result"`
			Error json.RawMessage `json:"error"`
		}
		if json.Unmarshal(candidate, &message) != nil { continue }
		if message.JSONRPC == "2.0" && string(message.ID) == `"token-validation"` &&
			message.Result.ProtocolVersion != "" && message.Result.ServerInfo.Name != "" && len(message.Error) == 0 {
			return true
		}
	}
	return false
}
