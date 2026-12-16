package config

import (
	"strings"
	"testing"
)

func TestLoadRejectsMissingRequiredValues(t *testing.T) {
	t.Setenv("GATEWAY_ISSUER", "")
	t.Setenv("GATEWAY_ENCRYPTION_KEY", "")
	t.Setenv("GATEWAY_DATABASE_PATH", "")
	t.Setenv("GATEWAY_ALLOW_INSECURE_HTTP", "")
	if _, err := Load(); err == nil {
		t.Fatal("Load() accepted missing required configuration")
	}
}

func TestLoadRejectsInvalidEncryptionKey(t *testing.T) {
	setValidEnv(t)
	t.Setenv("GATEWAY_ENCRYPTION_KEY", "not-a-32-byte-key")
	if _, err := Load(); err == nil || !strings.Contains(strings.ToLower(err.Error()), "encryption") {
		t.Fatalf("Load() error = %v, want encryption-key validation error", err)
	}
}

func TestLoadRejectsHTTPProductionIssuer(t *testing.T) {
	setValidEnv(t)
	t.Setenv("GATEWAY_ISSUER", "http://gateway.example.com")
	t.Setenv("GATEWAY_ALLOW_INSECURE_HTTP", "false")
	if _, err := Load(); err == nil {
		t.Fatal("Load() accepted an HTTP issuer outside development mode")
	}
}

func TestLoadAcceptsExplicitDevelopmentHTTP(t *testing.T) {
	setValidEnv(t)
	t.Setenv("GATEWAY_ISSUER", "http://127.0.0.1:8080")
	t.Setenv("GATEWAY_ALLOW_INSECURE_HTTP", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.AllowInsecureHTTP {
		t.Fatal("AllowInsecureHTTP = false, want true")
	}
}

func setValidEnv(t *testing.T) {
	t.Helper()
	t.Setenv("GATEWAY_ISSUER", "https://oauth.example.com")
	t.Setenv("GATEWAY_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("GATEWAY_DATABASE_PATH", "./data/gateway.db")
	t.Setenv("GATEWAY_ALLOW_INSECURE_HTTP", "false")
}
