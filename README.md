# Momken Coolify OAuth2 Gateway

Go OAuth 2.1 gateway for MCP clients. It proxies to the official Main Coolify MCP endpoint and never reimplements Coolify tools or permissions.

## Fixed upstream and credential model

- Main Coolify MCP: `https://deploy.momken.com/mcp`
- The upstream URL is fixed by service configuration and is not supplied by OAuth clients or individual users.
- Every gateway user connects their own Main Coolify API token.
- The gateway encrypts each user's token with AES-256-GCM before persistence.
- Gateway bearer tokens are generated from 256 bits of cryptographic randomness; persist only their SHA-256 hashes.
- Coolify remains authoritative for team scope and API abilities.

A shared/global Coolify token is intentionally unsupported.

## Current implementation status

Implemented on the feature branch:
- Go HTTP service foundation and configuration validation.
- Fixed Main Coolify upstream configuration.
- SQLite credential storage with per-user primary-key isolation.
- Versioned AES-256-GCM credential encryption.
- Per-user credential service and disconnect operation.
- Main Coolify MCP `initialize` validation before saving a user's API token, with redirect rejection, bounded responses, timeout, and JSON/SSE response checks.
- Random gateway token generation and hashing.
- GitHub Actions formatting, vet, race-test, and build workflow.

Not yet implemented: OAuth authorization/token endpoints, CIMD/DCR, authenticated consent UI/session identity, MCP Streamable HTTP proxy, and production deployment. Do not expose this branch as a working OAuth/MCP service yet.

## Configuration

Copy `.env.example` and provide a fresh encryption key:

```sh
openssl rand -base64 32
```

Required settings:
- `GATEWAY_ISSUER`: public OAuth issuer URL.
- `GATEWAY_ENCRYPTION_KEY`: base64-encoded 32-byte key; keep it in the deployment secret manager.
- `GATEWAY_DATABASE_PATH`: persistent SQLite path on a private volume.
- `COOLIFY_MCP_URL`: must be exactly `https://deploy.momken.com/mcp`.

Optional:
- `GATEWAY_HTTP_ADDR`: listen address (default `:8080`).
- `GATEWAY_ALLOW_INSECURE_HTTP`: loopback-only development issuer setting; it does not relax the HTTPS-only Coolify upstream.

## Development checks

```sh
gofmt -w .
go mod tidy
go vet ./...
go test -race ./...
go build ./cmd/gateway
```

## Security notes

- Never commit real Coolify tokens or the encryption key.
- Back up the SQLite database and encryption key separately; losing the key makes stored tokens unrecoverable.
- Restrict filesystem access to the database and secret material.
- Existing `mcp.momken.com` service, DNS, and production routing are outside this branch's scope.
