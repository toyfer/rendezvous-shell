<p align="center"><img src="assets/icon.png" alt="rendezvous-shell" width="160"></p>

# rendezvous-shell

Run one binary (`rdvsh`) on any machine and that machine appears as a
"session" in a single MCP endpoint. An MCP client (ChatGPT, Claude, …)
can list the registered machines, pick one, and run shell commands on it —
no inbound ports on the terminal, no per-machine connector.

**Mode A (self-hosted relay)** is the mode implemented in this release:
you run the rendezvous yourself, on your own host and your own domain.
Modes B (Tailscale-native rendezvous) and C (borrowed infrastructure) are
future work; the agent/front protocol contract does not depend on the mode.

- Single static binary, zero third-party dependencies (Go standard
  library only — the WebSocket and MCP layers are minimal in-tree
  implementations).
- One binary, three roles: `rdvsh agent`, `rdvsh relay`, `rdvsh front`.
- OAuth 2.1 on the MCP front: built-in authorization server with dynamic
  client registration and a password consent screen, so ChatGPT and other
  MCP clients can register and connect.
- Per-terminal Ed25519 identity, key pinning, revocation, JSONL audit.

## Quick start

You need: one always-on host for the relay, and a domain you own pointing
at it for public use (for a private-network trial, skip the domain and see
"Private / tailnet use" below). Candidate subdomain for the reference
setup: **`rdv.toys-master.dev`** — replace it with your own domain in the
examples below.

### 1. Start the relay

```sh
export RDVSH_ENROLL_TOKEN='<choose-a-long-random-token>'   # agents present this once, at first registration
export RDVSH_FRONT_PASSWORD='<choose-an-owner-password>'   # gates the OAuth consent screen
export RDVSH_FRONT_TOKEN='<choose-a-long-random-token>'    # internal credential (relay<->front); also the dev bearer
rdvsh relay -listen :8765 -state-dir ./state -public-url https://rdv.example.com
```

Put TLS in front of it (Caddy example and a full walkthrough:
[`docs/deploy-public.md`](docs/deploy-public.md)), or let the relay serve
TLS itself with `-tls-cert` / `-tls-key`.

### 2. Start an agent on each terminal

```sh
export RDVSH_ENROLL_TOKEN='<the same enrollment token>'
rdvsh agent -relay wss://rdv.example.com/agent -name my-laptop
# show this terminal's key fingerprint (compare with session_info):
rdvsh agent fingerprint
```

The agent connects outbound only, generates its Ed25519 identity on first
run (private key stays on the terminal, file mode 0600), heartbeats every
30 s, and reconnects with backoff — resuming the same `session_id`, which
is derived from its public key.

### 3. Register an MCP client

Point your MCP client at `https://rdv.example.com/mcp`. The front serves
the standard discovery documents, so OAuth-capable clients (ChatGPT
connectors, Claude, …) can:

1. discover the authorization server
   (`/.well-known/oauth-authorization-server`,
   `/.well-known/oauth-protected-resource`),
2. register dynamically (`POST /register`, RFC 7591),
3. send you to the consent screen (`/authorize`) — you approve with the
   owner password from step 1, with PKCE (S256) required,
4. exchange the code at `/token` and call the MCP tools with the access
   token. Refresh tokens rotate; reuse revokes the token family.

Then ask your client to run `session_list`, pick a terminal, and use
`session_exec`. Tools: `session_list`, `session_exec`, `session_info`,
`session_revoke` (the last one additionally requires the `admin` scope).

For a separated deployment, `rdvsh front` runs only the MCP front + OAuth
and proxies to a relay (`-relay-url`, `-relay-token`); see
`docs/deploy-public.md`.

### Private / tailnet use (no domain)

Inside a private network (e.g. a WireGuard tailnet) you can skip TLS and
OAuth for a first trial: start the relay with `RDVSH_FRONT_TOKEN` only
(no front password) and it accepts that token as a static Bearer
credential, and run agents with `-relay ws://<private-ip>:8765/agent`.
**This configuration must not be exposed to the public internet** — the
relay logs a warning when OAuth is disabled. OAuth mode also keeps the
static token working as the internal relay↔front credential, but no
longer accepts it from MCP clients unless `-dev-bearer` is set explicitly.

## How it works (protocol summary)

- **Enrollment (token scheme):** on first connect the agent presents the
  enrollment token plus its Ed25519 public key. The relay challenges it to
  sign a nonce; on success the key is pinned in the registry.
  `session_id` is derived deterministically from the public key, so a
  reconnecting agent **resumes the same session** after proving key
  possession (challenge–response). A lost key means a new registration.
- **Presence:** heartbeat every 30 s; a session is present iff its
  connection is live and a message was seen within 90 s (interval × 3).
  Exec to an absent session fails immediately with `session_not_present`
  (no queueing).
- **Exec:** one request = one shell invocation, no state carried across
  calls (`cwd` is per-request). Defaults: timeout 60 s (max 600 s),
  stdout+stderr capped at 1 MiB total (`truncated: true` beyond that),
  max 8 concurrent execs per terminal, timeouts kill the process group
  (on Windows, only the shell process — see limitations).
- **Revocation:** `session_revoke` (admin scope) disconnects the terminal
  and refuses future connections with that key (`session_revoked`).
  Irreversible in this release; re-register with a fresh key
  (`-config-dir` pointing elsewhere, or delete the identity file).
- **Messages** are split into a relay-visible *envelope* (destination,
  kind, exec id) and an uninterpreted *body* — the insertion point for
  future end-to-end encryption of the body. In this release the body is
  plaintext inside the transport.

## Security — read this before deploying

This system exists to give an MCP client shell access to your machines.
That is a strong capability; be honest about the model (full version:
[`docs/security.md`](docs/security.md)):

- **No sandbox.** A successful exec runs with the agent user's full
  privileges. Run the agent as an unprivileged user, or inside a VM /
  container, if you want a boundary — the core deliberately does not
  provide one.
- **The biggest realistic threat is a legitimate-but-manipulated MCP
  client** (e.g. prompt injection) issuing commands within its granted
  access. Defences: OAuth scopes (`admin` is separate from `mcp`), the
  consent screen, audit logs, revocation, output/timeout caps.
- **The relay can read exec bodies in this release** (no E2E yet). Run
  the relay on a host you trust; E2E is designed-for but not implemented.
  Metadata (which session, when, how large) would remain visible to the
  relay even with E2E.
- **The OAuth server is a minimal self-implementation.** It implements
  the authorization-code + PKCE flow, dynamic registration, refresh
  rotation with reuse detection, and revocation — and nothing more. Only
  SHA-256 hashes of tokens and client secrets are stored. Review
  `internal/relayrun/oauth.go` before exposing it, and keep the owner
  password strong: anyone with it can authorize a client.
- **Read-only mode is a heuristic, not a guarantee.** `-read-only` (agent
  and/or relay) refuses commands that *look* write-capable using a string
  denylist (`rm`, `>` redirects, interpreters, command substitution, …).
  It is trivially bypassable and only guards against accidents and
  casually-prompted destructive commands. Do not call it a security
  boundary.
- **Audit:** relay and agent both append JSONL audit logs (registration,
  presence transitions, revocation, exec metadata). Command strings are
  included by default and can be disabled with `-audit-command=false`
  (they may contain secrets if you put secrets in commands — don't).
- Enrollment tokens are compared in constant time, and a revoked or
  bad-signature connection is refused and audited. If the enrollment
  token leaks, an attacker's machine can register until noticed — watch
  the audit log and rotate the token.

## Layout

```
cmd/rdvsh/            the single binary: agent / relay / front subcommands
internal/agentrun/    terminal agent (identity, heartbeat, exec)
internal/relayrun/    relay (registry, relaying) + MCP front + OAuth server
internal/protocol/    wire messages (envelope/body split)
internal/ws/          minimal WebSocket (RFC 6455, stdlib only, ws:// + wss://)
internal/registry/    session registry (JSON persistence: registration + revocation)
internal/enroll/      Ed25519 identity, fingerprints, session id derivation
internal/audit/       append-only JSONL audit log
internal/policy/      read-only heuristic
docs/                 design + deployment + security notes
scripts/harness.py    MCP test harness (Bearer token from env)
scripts/build-release.sh  cross-build all release targets + checksums
```

## Releases

`scripts/build-release.sh` cross-builds `rdvsh` for linux/amd64,
linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64 into `dist/`
with a `SHA256SUMS` file. Version: **v0.1.0**.

## License

MIT — see `LICENSE`. The code has no third-party dependencies, so no
license conflicts arise.
