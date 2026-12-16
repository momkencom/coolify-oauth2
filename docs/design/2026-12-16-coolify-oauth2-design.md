# Momken Coolify OAuth Gateway — Design

**Status:** Approved
**Date:** 2026-12-16
**Repository:** https://github.com/momkencom/coolify-oauth2
**Language:** Go

## Intent

Provide ChatGPT and other compatible MCP clients with OAuth 2.1 access to the official Coolify MCP endpoint, without reimplementing Coolify tools or modifying Coolify itself. The gateway is pinned to the Momken Main Coolify MCP endpoint at `https://deploy.momken.com/mcp`. Each consenting user supplies their own Coolify API token for that same instance; Coolify remains authoritative for team scope and permissions.

## Goals

- OAuth 2.1 Authorization Code with PKCE S256.
- Client support for CIMD and Dynamic Client Registration (DCR), with strict metadata and redirect validation.
- User consent flow to connect a personal Coolify API token for the fixed Main Coolify instance.
- Validate each user's API token against the fixed official Main Coolify MCP endpoint before saving.
- Encrypt Coolify credentials at rest; store OAuth token hashes rather than bearer token plaintext.
- Proxy MCP Streamable HTTP requests to the official `/mcp` endpoint, preserving protocol semantics and streaming.
- Support token revocation, disconnect, credential deletion, safe operational logging, and health/readiness endpoints.
- Deploy as a standalone Go service with Docker support and CI.

## Non-goals

- Reimplementing or forking Coolify MCP tools.
- Changing Coolify's authentication, authorization, team policies, or IP allowlists.
- Automatically deploying or modifying Coolify resources.
- Replacing the existing `mcp.momken.com` service as part of the initial implementation.
- Multi-region/high-availability coordination in v1.

## Approaches considered

1. **Reimplement Coolify MCP in Go:** rejected because it duplicates the official server and risks behavior and permission drift.
2. **Go OAuth gateway/proxy to official Coolify MCP:** selected. It is the smallest integration boundary and preserves Coolify's own tool registration, team scoping, and token abilities.
3. **Extend Coolify's Laravel OAuth implementation:** rejected for v1 because it couples the project to a Coolify fork and its release lifecycle.

## Architecture

ChatGPT OAuth client -> Go OAuth Gateway -> authenticated per-user credential lookup -> `https://deploy.momken.com/mcp`.

The gateway owns OAuth client registration/metadata, authorization and token endpoints, consent, token lifecycle, encrypted credential storage, and upstream HTTP transport. Coolify owns MCP tools and all Coolify resource authorization.

## Security and trust boundaries

- Never accept a caller-supplied or user-configurable proxy destination. The only upstream is the configured Main Coolify MCP URL (`https://deploy.momken.com/mcp`); validate its exact canonical URL at startup and resolve/re-check DNS and IP policy to prevent SSRF, including redirects and rebinding.
- Require HTTPS for the fixed Main Coolify upstream. No per-user upstream origins and no production HTTP override.
- Preserve upstream TLS verification and do not forward caller-supplied authorization headers.
- Do not elevate or translate Coolify API abilities. A gateway token is only a binding to that user's own Coolify credential on Main Coolify; no shared/global upstream token is permitted.
- Use cryptographically random authorization codes and access/refresh tokens; store hashes for bearer tokens and bind authorization codes to client, redirect URI, PKCE challenge, user, and expiry.
- Encrypt stored Coolify API tokens with AES-256-GCM using a separately provisioned key and versioned ciphertext envelope.
- Redact secrets and sensitive MCP payloads from logs, errors, traces, and metrics.
- Bound request sizes, concurrency, and upstream durations; propagate cancellation and preserve streaming responses.
- Provide revocation and disconnect operations that invalidate gateway tokens and delete the stored upstream credential.
- SQLite is the v1 persistence default; PostgreSQL/multi-replica support is deferred until required.

## OAuth and MCP behavior

- Authorization Code + PKCE S256 is mandatory.
- Validate exact registered redirect URIs; no wildcard redirects.
- CIMD metadata must be fetched over HTTPS with bounded response size, redirect policy, and origin validation.
- DCR registration is rate-limited and validates redirect URIs and client metadata.
- Advertise only implemented OAuth capabilities and metadata.
- Proxy MCP requests to the configured official Coolify `/mcp` endpoint, preserving Streamable HTTP response headers, status, and streaming body behavior.
- The upstream Coolify bearer token is loaded from the authenticated gateway user's encrypted credential record and injected by the gateway; client-supplied upstream credentials and upstream destinations are ignored. Each user must connect their own API token. Never fall back to a shared service token.

## Operations

- Configuration is supplied through environment variables; encryption key material is never stored in SQLite.
- Provide `/healthz` and `/readyz`, graceful shutdown, structured redacted logs, Docker image, and CI checks.
- Initial validation occurs in an isolated development environment. Existing gateway and DNS/service routing remain untouched until a separate cutover approval.

## Acceptance criteria

1. End-to-end Authorization Code + PKCE succeeds with a supported MCP client.
2. CIMD and DCR paths enforce client and redirect validation.
3. A real MCP request reaches `https://deploy.momken.com/mcp` using only the authenticated user's own token.
4. Cross-user credential/token access is impossible in tests, and user-supplied upstream URLs are rejected.
5. Revocation and disconnect invalidate access and remove upstream credentials.
6. SSRF, redirect, DNS rebinding, malformed input, and oversized body tests pass.
7. No secrets appear in logs or error responses.
8. `go test -race ./...`, static analysis, and CI pass.

## Implementation decisions left to the builder

Use the Go standard library wherever practical. Keep dependencies minimal and choose maintained OAuth/MCP protocol libraries only where they materially reduce protocol risk. Tests must precede implementation for security- and protocol-sensitive behavior.
