# Security summary (operational)

Full model: design document §8 (`docs/DESIGN.md`). The short version for
operators of rendezvous-shell v0.1.0:

- The system intentionally grants shell execution. There is **no sandbox**
  in the core; isolate by running the agent as a limited user or in a
  VM/container if you need a boundary.
- Biggest realistic threat: a legitimate-but-manipulated MCP client
  (prompt injection) issuing commands within its granted access.
  Defences: OAuth scopes (below), read-only heuristic mode, audit logs,
  revocation, output/timeout caps. Command allow-listing is future work.
- **Front authentication is OAuth 2.1** (authorization code + PKCE S256,
  dynamic client registration, refresh-token rotation with reuse
  detection, revocation endpoint). The authorization server is a minimal
  self-implementation in `internal/relayrun/oauth.go` — small enough to
  audit, and that audit is worth doing before public exposure.
  - The consent screen is gated by a single **owner password**
    (`RDVSH_FRONT_PASSWORD`). Anyone who learns it can authorize a
    client that gets shell access to every registered terminal. Treat
    it like a root password.
  - Scopes: `mcp` = list/info/exec; `admin` = additionally
    `session_revoke`. Grant `admin` sparingly.
  - Only SHA-256 hashes of access/refresh tokens and client secrets are
    persisted (`oauth.json`, mode 0600). Authorization codes are
    in-memory, single-use, 10-minute TTL.
  - The static front token (`RDVSH_FRONT_TOKEN`) is **not** accepted
    from MCP clients when OAuth is enabled; it remains the internal
    credential between a separate `rdvsh front` and its relay, and a
    development bearer only with the explicit `-dev-bearer` flag (or in
    no-OAuth private deployments, where the relay logs a warning).
- Relay sees exec bodies in this release (E2E is a designed extension
  point, not implemented). Metadata (which session, when, sizes) would
  remain visible to the relay even with E2E.
- Agent↔relay transport: use `wss://` (TLS) outside a private encrypted
  network; `ws://` is for tailnet/private deployments where the network
  itself encrypts. Certificate verification is on by default;
  `RDVSH_TLS_INSECURE=1` is a local-testing escape hatch only.
- Keys: one Ed25519 key per terminal, private key never leaves the
  terminal (file mode 0600), public key pinned at enrollment, reconnects
  proven by challenge–response signature. Revocation is per-terminal and
  irreversible in this release.
- Enrollment token leakage ⇒ an attacker's machine can register until
  noticed. Watch the audit log for unexpected `register` events; rotate
  the token and revoke unknown sessions if that happens.
- Audit logs (relay: registrations, presence, revocations, exec
  metadata, OAuth client registrations and token issuance; agent: local
  copy) are append-only JSONL. Command strings are logged by default;
  disable with `-audit-command=false` if commands may carry secrets.
- Known platform limitation: on Windows, a timed-out exec kills only the
  shell process, not a detached process tree (no Unix process groups).
