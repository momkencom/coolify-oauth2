# Coolify OAuth2 Gateway Implementation Plan

**Goal:** Build a Go OAuth 2.1 gateway that securely binds each OAuth user to their own Coolify API token on Momken Main Coolify (`https://deploy.momken.com/mcp`) and proxies MCP requests to that fixed official endpoint.

**Architecture:** A single Go HTTP service owns OAuth metadata, authorization, token lifecycle, consent, encrypted credential storage, and the MCP reverse proxy. Coolify remains the source of truth for MCP tools, team isolation, and API abilities.

**Tech Stack:** Go (minimum version to be selected from the current supported stable release at implementation), standard `net/http`, SQLite for v1, AES-256-GCM, Docker, GitHub Actions.

**Spec:** `docs/design/2026-12-16-coolify-oauth2-design.md`

## Global Constraints

- Current work branch: `feat/main-coolify-upstream` (based on `feat/go-foundation`).
- The initial foundation exists; this branch adds the fixed Main Coolify upstream configuration and tests. Full pinned-toolchain verification remains outstanding.

- OAuth Authorization Code + PKCE S256 is mandatory.
- Do not reimplement Coolify MCP tools or bypass Coolify authorization.
- Main Coolify upstream is HTTPS-only and fixed to `https://deploy.momken.com/mcp` in every environment.
- The only upstream is the fixed `https://deploy.momken.com/mcp`; never accept a per-user or client-supplied upstream URL.
- Every user must connect their own API token on Main Coolify; do not use a shared/global service token.
- No arbitrary upstream proxy destinations, wildcard redirects, or unbounded metadata fetches.
- Store upstream credentials encrypted; store hashes of gateway bearer tokens.
- Never log secrets, bearer tokens, authorization codes, or sensitive upstream payloads.
- Keep dependencies minimal; use standard library unless a maintained protocol dependency materially reduces risk.
- Do not modify or replace the existing `mcp.momken.com` service in this project phase.

## Review Focus

- Malicious redirect URI and client metadata -> rejected before client registration or authorization.
- DNS rebinding, private/link-local IPs, and redirects -> blocked by outbound destination policy.
- OAuth code replay, wrong client, wrong redirect, or wrong PKCE verifier -> token exchange rejected.
- Concurrent token revocation and MCP requests -> no new request admitted after revocation; in-flight behavior is explicit and tested.
- Slow, oversized, malformed, or streaming upstream responses -> bounded without corrupting valid MCP streams.

---

### Task 1: Go service foundation and configuration

**Files:**
- Create: `go.mod`
- Create: `cmd/gateway/main.go`
- Create: `internal/config/config.go`
- Create: `internal/httpserver/server.go`
- Create: `internal/config/config_test.go`
- Create: `internal/httpserver/server_test.go`

**Interfaces:**
- `config.Load() (Config, error)` validates required environment configuration, key length/encoding, public issuer URL, database path, and explicit development mode.
- `httpserver.New(cfg config.Config, deps Dependencies) *http.Server` owns routes and server timeouts.

- [x] Write tests for missing/invalid config, insecure production issuer, invalid encryption key, health endpoint, and graceful shutdown behavior.
- [x] Implement config parsing and minimal HTTP server using `net/http`.
- [ ] Run `go test ./internal/config ./internal/httpserver` on the pinned Go toolchain and record the result.
- [x] Commit the initial Task 1 foundation on `feat/go-foundation`.

### Task 2: Persistent state, credential encryption, and token primitives

**Progress on `feat/main-coolify-upstream`:** SQLite per-user credential persistence, versioned AES-256-GCM encryption, credential connect/read/disconnect service, 256-bit gateway token generation + SHA-256 hashing, startup wiring, database-backed readiness checks, and Main Coolify MCP `initialize` token validation before persistence have been implemented. CI results and pinned-toolchain verification remain outstanding.

**Files:**
- Create: `internal/store/store.go`
- Create: `internal/store/sqlite.go`
- Create: `internal/store/sqlite_test.go`
- Create: `internal/secretbox/aesgcm.go`
- Create: `internal/secretbox/aesgcm_test.go`
- Create: `internal/oauth/token.go`
- Create: `internal/oauth/token_test.go`

**Interfaces:**
- `Store` exposes atomic operations for clients, authorization codes, gateway token hashes, and per-user Coolify credentials.
- `secretbox.Seal(key, plaintext []byte) ([]byte, error)` and `secretbox.Open(key, ciphertext []byte) ([]byte, error)` use AES-256-GCM with a versioned envelope.
- `oauth.GenerateToken() (plain string, hash []byte, err error)` uses `crypto/rand`; only the hash is persisted.

- [x] Write tests for ciphertext confidentiality, authentication failure on tampering, nonce uniqueness, token entropy/format, and SQLite atomic persistence.
- [x] Implement the minimal schema and encryption/token functions.
- [x] Implement per-user credential connect/read/disconnect and wire the store into process startup.
- [ ] Confirm CI passes, including race detection and concurrent store access.
- [ ] Review and commit Task 2 as a coherent milestone.

### Task 3: OAuth authorization and token lifecycle

**Files:**
- Create: `internal/oauth/authorize.go`
- Create: `internal/oauth/token_endpoint.go`
- Create: `internal/oauth/revoke.go`
- Create: `internal/oauth/oauth_test.go`

**Interfaces:**
- Authorization validates client, exact redirect URI, response type, state, S256 challenge, and user consent session.
- Token exchange validates one-time code binding to client ID, redirect URI, expiry, and PKCE verifier, then issues gateway tokens.
- Revocation invalidates matching token records; refresh-token support is implemented only if the chosen OAuth profile requires it and can be safely rotated.

- [ ] Write tests for successful PKCE exchange and rejection of wrong verifier, wrong client, wrong redirect, expired code, replayed code, malformed request, and revoked token.
- [ ] Run tests and confirm failure.
- [ ] Implement authorization, token, and revocation endpoints with atomic one-time code consumption.
- [ ] Run targeted tests and confirm pass.
- [ ] Commit Task 3.

### Task 4: Client metadata, DCR, and consent onboarding

**Files:**
- Create: `internal/client/metadata.go`
- Create: `internal/client/cimd.go`
- Create: `internal/client/dcr.go`
- Create: `internal/client/client_test.go`
- Create: `internal/consent/handler.go`
- Create: `internal/consent/handler_test.go`

**Interfaces:**
- `client.Resolve(ctx context.Context, clientID string) (Client, error)` resolves registered clients or validated CIMD documents.
- `client.Register(ctx context.Context, input RegistrationRequest) (Client, error)` validates and persists DCR registrations.
- Consent accepts the user's Main Coolify API token (no origin field), validates it against the fixed `https://deploy.momken.com/mcp` endpoint, then stores the token encrypted for the authenticated user.

- [ ] Write tests for valid/invalid CIMD metadata, HTTPS-only metadata fetch, redirect and response-size limits, DCR redirect validation/rate limiting, and consent credential isolation.
- [ ] Run tests and confirm failure.
- [ ] Implement CIMD, DCR, and consent handlers.
- [ ] Run targeted tests and confirm pass.
- [ ] Commit Task 4.

### Task 5: Coolify upstream validation and MCP Streamable HTTP proxy

**Files:**
- Create: `internal/coolify/client.go`
- Create: `internal/mcpproxy/handler.go`
- Create: `internal/mcpproxy/handler_test.go`

**Interfaces:**
- `coolify.MainMCPURL` comes only from startup-validated configuration; no handler accepts an upstream URL from a user or MCP client.
- `coolify.ValidateToken(ctx context.Context, token string) error` performs a bounded authenticated validation request against the fixed Main Coolify MCP endpoint.
- `mcpproxy.Handler(store Store, upstream Upstream) http.Handler` authenticates the gateway bearer token, loads that user's credential, and proxies the MCP request.

- [ ] Write tests for fixed-origin enforcement, private/link-local/multicast IPs, DNS rebinding defenses, redirect blocking, per-user upstream token validation, cross-user isolation, request cancellation, response streaming, status/header preservation, and secret redaction.
- [ ] Run tests and confirm failure.
- [ ] Implement safe outbound transport and streaming proxy without accepting caller-controlled upstream Authorization headers.
- [ ] Run targeted tests and confirm pass.
- [ ] Commit Task 5.

### Task 6: OAuth discovery, hardening, Docker, and CI

**Files:**
- Create: `internal/oauth/metadata.go`
- Create: `internal/oauth/metadata_test.go`
- Create: `Dockerfile`
- Create: `.dockerignore`
- Create: `.github/workflows/ci.yml`
- Create: `README.md`
- Create: `.env.example`

**Interfaces:**
- Discovery endpoints advertise only implemented issuer, authorization, token, registration, revocation, PKCE, and protected-resource capabilities.
- Container runs as non-root, uses read-only filesystem where practical, and receives encryption key only through runtime secret configuration.

- [ ] Write tests for metadata correctness, unsupported capability omission, secure cookie/session settings, request limits, and log redaction.
- [ ] Run tests and confirm failure.
- [ ] Implement discovery, production hardening, Docker image, CI (format, vet, tests, race, dependency checks), and operational documentation.
- [ ] Run `gofmt -w .`, `go vet ./...`, `go test -race ./...`, and build the container.
- [ ] Commit Task 6.

## Final verification

- Run the full test suite with race detection.
- Exercise a complete OAuth PKCE flow with a test Coolify MCP server.
- Exercise a real Main Coolify MCP request at `https://deploy.momken.com/mcp` using a least-privilege per-user test token.
- Verify revocation, disconnect, SSRF defenses, and cross-user isolation.
- Produce a verification report. Do not change DNS, existing services, or production routing without separate explicit approval.
