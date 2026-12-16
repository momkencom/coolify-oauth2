package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

type Config struct {
	Issuer            string
	EncryptionKey     []byte
	DatabasePath      string
	CoolifyMCPURL     string
	AllowInsecureHTTP bool
	HTTPAddr          string
}

func Load() (Config, error) {
	issuer := strings.TrimSpace(os.Getenv("GATEWAY_ISSUER"))
	keyText := strings.TrimSpace(os.Getenv("GATEWAY_ENCRYPTION_KEY"))
	databasePath := strings.TrimSpace(os.Getenv("GATEWAY_DATABASE_PATH"))
	coolifyMCPURL := strings.TrimSpace(os.Getenv("COOLIFY_MCP_URL"))
	allowHTTP, err := parseBoolEnv("GATEWAY_ALLOW_INSECURE_HTTP", false)
	if err != nil {
		return Config{}, err
	}
	if issuer == "" || keyText == "" || databasePath == "" || coolifyMCPURL == "" {
		return Config{}, errors.New("GATEWAY_ISSUER, GATEWAY_ENCRYPTION_KEY, GATEWAY_DATABASE_PATH, and COOLIFY_MCP_URL are required")
	}

	key, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil || len(key) != 32 {
		return Config{}, errors.New("GATEWAY_ENCRYPTION_KEY must be base64-encoded 32-byte key material")
	}
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return Config{}, errors.New("GATEWAY_ISSUER must be an absolute URL without user info, query, or fragment")
	}
	if parsed.Scheme != "https" {
		if !allowHTTP || parsed.Scheme != "http" || !isLoopbackHost(parsed.Hostname()) {
			return Config{}, errors.New("GATEWAY_ISSUER must use HTTPS; HTTP is allowed only for explicit loopback development")
		}
	}
	upstream, err := url.Parse(coolifyMCPURL)
	if err != nil || upstream.Scheme != "https" || upstream.Host != "deploy.momken.com" ||
		upstream.Path != "/mcp" || upstream.User != nil || upstream.RawQuery != "" ||
		upstream.Fragment != "" || upstream.Opaque != "" {
		return Config{}, errors.New("COOLIFY_MCP_URL must be https://deploy.momken.com/mcp")
	}
	issuer = strings.TrimRight(parsed.String(), "/")
	addr := strings.TrimSpace(os.Getenv("GATEWAY_HTTP_ADDR"))
	if addr == "" {
		addr = ":8080"
	}
	return Config{
		Issuer: issuer, EncryptionKey: key, DatabasePath: databasePath,
		CoolifyMCPURL: coolifyMCPURL,
		AllowInsecureHTTP: allowHTTP, HTTPAddr: addr,
	}, nil
}

func parseBoolEnv(name string, fallback bool) (bool, error) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback, nil
	}
	switch strings.ToLower(value) {
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be a boolean", name)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
