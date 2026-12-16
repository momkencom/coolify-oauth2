# Consent Session Identity Milestone

## Decision

There is no independent Momken account/login provider in v1. A browser consent session must therefore be created only after proof of possession of a valid personal Coolify API token. The token is validated against the fixed upstream `https://deploy.momken.com/mcp`.

A pseudonymous principal ID is derived with HMAC-SHA-256, using the 32-byte gateway key and a versioned domain separator. The raw token is not used as an identifier, cookie, URL value, or log field. A token rotation intentionally creates a new principal and requires reconnection.

## Implemented on this branch

- `internal/identity.PrincipalID` derives the pseudonymous principal identifier.
- Tests cover deterministic derivation, separation across tokens and keys, and invalid inputs.
- SQLite persists only SHA-256 digests of opaque browser session IDs and CSRF tokens, with user binding and expiry.
- `internal/session.Manager` creates random 256-bit session/CSRF secrets, validates expiry and CSRF in constant time, supports logout, and removes expired records.
- Gateway startup initializes the session manager and performs bounded one-time expired-session cleanup.
- The design document records the browser session requirements: opaque server-side session IDs, Secure/HttpOnly/SameSite cookies, bounded expiry, CSRF protection, explicit consent, and OAuth code binding.

## Not yet implemented

- HTTP connect/login flow and browser cookie issuance.
- Consent form bound to an actual validated OAuth authorization request.
- OAuth authorization-code persistence and one-time consumption.
- OAuth token and revocation endpoints.
- CIMD/DCR and MCP proxy integration.

## Verification limitation

The GitHub repository was updated through the connected GitHub integration. A local clone/test attempt could not resolve github.com from the execution environment, and no Actions run was returned for the new commit. The Go tests have therefore **not been executed or verified** in this milestone. The session tests are authored but likewise unexecuted.
