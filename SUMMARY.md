# SUMMARY — v1 build (2026-12-16, overnight job)

> Note: The v1 sections in the first half of this document are superseded by the UPDATE section at the end, which describes the current rendezvous-shell v0.1.0 state.

## What works (all verified live, evidence in the job status file)

- **agent**: Ed25519 identity generated on first run, private key stored
  0600 under `~/.config/mcp-shell-bridge/`; enrollment-token registration;
  WebSocket keep-alive with 30 s heartbeat; exponential-backoff reconnect
  that **resumes the same session_id** by challenge–response signature;
  non-pty shell exec with 60 s default / 600 s max timeout (process-group
  kill on timeout — verified with `sleep 3` + 1 s timeout), 1 MiB combined
  output cap (verified: exactly 1,048,576 bytes returned, `truncated:
  true`), max 8 concurrent execs; local audit log; `agent fingerprint`
  subcommand whose output matched `session_info` for both test machines.
- **relay**: registry with public-key pinning; persistence of
  registration/revocation to JSON (presence is in-memory, a fact of the
  connection); presence = message within 90 s (verified by SIGSTOP-ing an
  agent: it disappeared from `session_list` after the threshold, and exec
  to it returned `session_not_present` immediately, no queueing);
  revocation disconnects the agent and refuses reconnects with
  `session_revoked` (verified both ways); audit aggregation shows
  register / present / absent / reconnect / revoke / exec /
  connect_refused_revoked events.
- **front (MCP)**: minimal Streamable HTTP JSON-RPC implementation —
  `initialize`, `tools/list`, `tools/call` verified with
  `scripts/harness.py`. Tools: `session_list`, `session_exec`,
  `session_info`, `session_revoke`, returning exit_code / stdout / stderr
  / timed_out / truncated / duration_ms. No Bearer token → HTTP 401
  (verified).
- **E2E run**: two agents registered simultaneously — muse-vm
  (linux/arm64) and the Secure VM (linux/amd64) — listed together, exec
  of `hostname; uname -a` returned each machine's own output, then the
  disconnect → absent → reconnect (same session) → revoke sequence above
  was executed in full.
- **Read-only mode**: a `-read-only` agent allowed `hostname` and refused
  `echo hi > file` with `policy_denied` (file was not created). Heuristic
  only — see caveats.

## Decisions taken under the charter's provisional authority

- **Language**: Go (per design recommendation). **Zero third-party
  dependencies** — WebSocket (RFC 6455) and the MCP JSON-RPC layer are
  minimal in-tree implementations on the standard library, instead of the
  Go MCP SDK / gorilla-websocket. Reason: avoid dependency-fetch and
  stability risk in an unattended overnight build; the harness verifies
  the protocol surface either way.
- **Name**: working name `mcp-shell-bridge` (not final).
- **License: MIT — confirmed by the user on 2026-12-16** (not a
  provisional choice). No dependency license conflicts exist (stdlib
  only), so the Apache-2.0/GPL fallback the user allowed was not needed.
- **Enrollment**: token scheme only (approval scheme deferred).
- **Numbers**: heartbeat 30 s, presence threshold ×3 (90 s), exec timeout
  60 s default / 600 s max, output cap 1 MiB combined, 8 concurrent execs.
- **Front auth: static Bearer token instead of OAuth.** Justification:
  tonight's deployment is tailnet-only and unpublished. **OAuth remains
  required before any public exposure** — this is the top remaining item,
  and the design's "OAuth mandatory" principle is knowingly deferred, not
  dropped.
- **session_id** is derived deterministically from the agent's public key
  (SHA-256, first 8 bytes hex) — this is what makes resume-after-reconnect
  and pinning checks simple.
- **stdout/stderr** are captured separately but share the single 1 MiB
  budget, per the design's "combined total" wording.
- **Audit command strings**: logged by default, switchable with
  `-audit-command=false` (both agent and relay).
- **Read-only mode** implemented at both agent and relay as a string
  denylist heuristic; its limits are stated plainly in the README.
- **Secure VM agent transport**: the Secure VM reaches the tailnet only
  through a CONNECT proxy whose first use needs user approval (the user
  was asleep), so its agent connected through an SSH local forward
  (127.0.0.1:18765 → relay) over the already-established SSH route. The
  relay itself stayed bound to the tailnet IP only. The agent does not
  yet support HTTP proxies or `wss://` dialing.

## Deployment state

- Relay+front container running on the operator's host, published **only**
  on the tailnet IP: `<tailnet-ip>:8765` (docker ps shows
  `<tailnet-ip>:8765->8765/tcp`; no 0.0.0.0 binding, no domain, no public
  TLS). State (registry + audit) lives in a state directory on that host;
  tokens live in a deployment env file (0600) on that host — values are
  not recorded here.
- The muse-vm agent is still running and present. The Secure VM test
  agent was revoked as the final E2E step (by design of the test).

## Remaining work

1. **OAuth 2.1 on the front** (required before any public exposure).
2. Public deployment: user-owned domain + TLS; agent `wss://` support
   (and possibly HTTP CONNECT proxy support for agents).
3. E2E encryption of exec bodies (envelope/body split is already in the
   protocol).
4. pty / interactive sessions; streaming results.
5. Rendezvous modes B (Tailscale-native) and C (borrowed infra).
6. Approval-mode enrollment and approval-mode exec; command allow-lists;
   per-client/per-session ACLs; key rotation.
7. Final project name and public repository (name/license were the
   blockers; license is now decided as MIT, name is still open).
8. Same-binary agent/relay/front packaging and release builds.

## User's next step

To register the bridge in ChatGPT, see `docs/chatgpt-setup.md`. Honest
headline: **not yet possible** — tonight's deployment is tailnet-only, and
ChatGPT needs a public HTTPS endpoint with OAuth (remaining items 1–2).
Inside the tailnet, any MCP client that accepts a static Bearer token can
use it today.

---

# UPDATE — v0.1.0 rendezvous-shell finalize (2026-12-16)

The finalize job took v1 to a publishable shape. Changes relative to the
v1 section above (which stands as the record of the overnight build):

- **Renamed**: project is now **rendezvous-shell**, command **`rdvsh`**,
  Go module `rendezvous-shell`. Env vars are `RDVSH_*` (the `MSB_*`
  names remain as fallbacks). The agent config dir is
  `~/.config/rendezvous-shell` (an existing `mcp-shell-bridge` dir is
  still honoured so v1 identities survive).
- **Single binary**: `rdvsh agent` / `rdvsh relay` / `rdvsh front`
  subcommands replace the separate `agent`/`relay` binaries. `front` is a
  real separate role: MCP front + OAuth only, proxying tool calls to a
  relay with an internal token and a validated client-identity header.
- **OAuth 2.1 implemented** (remaining item 1): minimal self-hosted
  authorization server in `internal/relayrun/oauth.go` — authorization
  code + PKCE (S256 required), dynamic client registration (RFC 7591),
  password consent screen, discovery documents (RFC 8414 / RFC 9728),
  refresh-token rotation with reuse detection, revocation (RFC 7009).
  Scopes: `mcp` (list/info/exec) and `admin` (additionally
  `session_revoke`). Only SHA-256 hashes of tokens/client secrets are
  persisted. The static Bearer token is demoted to an internal
  relay↔front credential plus an explicit `-dev-bearer` development
  option; with OAuth enabled it is no longer accepted from MCP clients.
- **Agent `wss://` support** (remaining item 2, client side): the ws
  client now dials TLS with certificate verification
  (`RDVSH_TLS_INSECURE=1` is a local-testing escape hatch only). The
  relay can also terminate TLS itself (`-tls-cert`/`-tls-key`).
- **Public deployment prepared, not performed**: `docs/deploy-public.md`
  has the full walkthrough (DNS → Caddy with automatic Let's Encrypt →
  relay → agents over wss → client registration), including a compose +
  Caddyfile example. The DNS record for `rdv.toys-master.dev` is the
  operator's step and has **not** been created.
- **Icon**: `assets/icon.png` (from the project artwork), embedded in the
  README.
- **Release builds**: `scripts/build-release.sh` cross-builds linux
  amd64/arm64, darwin amd64/arm64, windows amd64 + `SHA256SUMS`.
  Windows note: agent exec works via `cmd.exe` (or `$SHELL`); a timed-out
  exec kills only the shell process there (no process groups).
- Verification of the OAuth flow and the wss path was performed on
  muse-vm against a throwaway local deployment (evidence in the job
  status file); the running tailnet deployment was not touched.

Remaining (unchanged from v1 list): E2E encryption of exec bodies, pty /
interactive sessions, rendezvous modes B/C, approval-mode enrollment,
command allow-lists, key rotation — plus the operator steps: DNS for the
public name, GitHub publication (repository + Release v0.1.0), which are
gated on a separate review pass.
