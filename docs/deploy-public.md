# Public deployment — rendezvous-shell (mode A)

This document takes a working private deployment public: your own domain,
TLS, and the OAuth 2.1 front, so MCP clients such as ChatGPT can connect.

> **What only you (the operator) can do:** the DNS step. Everything else
> in this document is configuration that ships with the repository.
> The reference subdomain used by the project owner is
> **`rdv.toys-master.dev`**; substitute your own domain throughout
> (examples use `rdv.example.com`).

## Overview

```
MCP client ──HTTPS──► TLS terminator (Caddy) ──HTTP──► rdvsh relay ──► agents (wss)
ChatGPT etc.            or the relay itself              (one process:
                                                          relay + front + OAuth)
agents ──────WSS (outbound only)───────────────────────► rdvsh relay /agent
```

Two TLS options:

- **Option 1 — Caddy in front (recommended).** Caddy obtains and renews
  Let's Encrypt certificates automatically and reverse-proxies to the
  relay, which stays on a private port. WebSocket upgrade for `/agent`
  is handled by Caddy's `reverse_proxy` transparently.
- **Option 2 — the relay serves TLS itself** with `-tls-cert` /
  `-tls-key` (bring your own certificate, e.g. from certbot; renewal is
  your job).

## Step 0 — secrets

Generate three independent random values and keep them in an env file
(mode 0600) on the relay host. Never commit them, never put them in
chat/tickets/docs.

```sh
RDVSH_ENROLL_TOKEN=...    # agents present this once at first registration
RDVSH_FRONT_PASSWORD=...  # owner password for the OAuth consent screen
RDVSH_FRONT_TOKEN=...     # internal relay<->front credential (also dev bearer)
```

## Step 1 — DNS (operator's step)

Create an `A`/`AAAA` record for your subdomain (reference:
`rdv.toys-master.dev`) pointing at the relay host, and wait for it to
resolve. **This step is deliberately not automated**: the domain is the
operator's asset (design principle 3).

## Step 2 — relay + Caddy via Docker Compose

```yaml
# docker-compose.yml
services:
  relay:
    build: .            # or use a released rdvsh binary on the host instead
    env_file: rdvsh.env # the three secrets above, mode 0600
    command: >
      relay -listen :8765 -state-dir /state
            -public-url https://rdv.example.com
    volumes:
      - ./state:/state
    expose:
      - "8765"          # not published: only Caddy talks to it

  caddy:
    image: caddy:2
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile
      - caddy_data:/data
      - caddy_config:/config
    depends_on:
      - relay

volumes:
  caddy_data:
  caddy_config:
```

```
# Caddyfile — automatic HTTPS via Let's Encrypt
rdv.example.com {
	reverse_proxy relay:8765
}
```

`-public-url` pins the OAuth issuer to the public origin. Without it the
issuer is derived from `X-Forwarded-*` headers, which also works behind
Caddy, but pinning is safer (the issuer must not depend on client
headers).

Without Docker, run the binary directly and use the same Caddyfile with
`reverse_proxy 127.0.0.1:8765`.

### Option 2 — relay-native TLS

```sh
rdvsh relay -listen :443 -state-dir ./state \
  -public-url https://rdv.example.com \
  -tls-cert /etc/letsencrypt/live/rdv.example.com/fullchain.pem \
  -tls-key  /etc/letsencrypt/live/rdv.example.com/privkey.pem
```

## Step 3 — agents over wss

Agents now dial the public endpoint over TLS:

```sh
export RDVSH_ENROLL_TOKEN=...
rdvsh agent -relay wss://rdv.example.com/agent -name my-laptop
```

Certificate verification is on by default. `RDVSH_TLS_INSECURE=1`
disables it and exists **only** for local testing with self-signed
certificates — never use it in production.

## Step 4 — register an MCP client

1. In the MCP client (e.g. ChatGPT → Settings → Connectors), add a
   custom connector with the server URL `https://rdv.example.com/mcp`.
2. The client discovers the authorization server from
   `/.well-known/oauth-protected-resource` and
   `/.well-known/oauth-authorization-server`, and registers itself via
   dynamic client registration.
3. Your browser opens the consent screen. Check the client name and the
   redirect target, enter the owner password (`RDVSH_FRONT_PASSWORD`),
   and approve. Scope `mcp` allows list/exec; `admin` additionally
   allows `session_revoke` — only grant it to clients you fully trust.
4. Back in the client, try `session_list`, then `session_exec` with
   `hostname` on one of your terminals.

Exact menu labels change as clients evolve; verify against the client's
current documentation at registration time.

## Step 5 — verify before you announce it

```sh
# discovery documents are public and must name your issuer:
curl -s https://rdv.example.com/.well-known/oauth-authorization-server | head
curl -s https://rdv.example.com/.well-known/oauth-protected-resource | head
# the MCP endpoint without a token must refuse, pointing at the metadata:
curl -si https://rdv.example.com/mcp -X POST -d '{}' | grep -i www-authenticate
# health:
curl -s https://rdv.example.com/healthz
```

## Separated front (optional)

For a split placement (DESIGN §2.2), run the relay on a private address
with the front token set, and publish only the front:

```sh
# relay host (private):
rdvsh relay -listen 10.0.0.5:8765 -state-dir ./state
# front host (public, behind Caddy or with -tls-cert/-tls-key):
rdvsh front -listen :8766 -state-dir ./front-state \
  -public-url https://rdv.example.com \
  -relay-url http://10.0.0.5:8765 -relay-token "$RDVSH_FRONT_TOKEN"
```

Point the Caddyfile at the front (`reverse_proxy front-host:8766`) and
let agents keep dialing the relay directly (`ws://`/`wss://` as
appropriate for that hop). The front authenticates the OAuth token,
then calls the relay with the internal token plus the validated client
identity; the relay honours that identity header only together with the
internal token.

## Operations notes

- State lives in the relay's `-state-dir`: `registry.json` (registrations
  and revocations), `audit.log` (JSONL), `oauth.json` (registered
  clients and token *hashes* — no plaintext tokens or secrets). Back it
  up; losing `oauth.json` logs out every client, losing `registry.json`
  un-registers every terminal.
- Watch `audit.log` for unexpected `register` events (enrollment-token
  leakage) and revoke unknown sessions with `session_revoke`.
- Rotating secrets: restart the relay with new values. Rotating
  `RDVSH_FRONT_PASSWORD` does not invalidate issued tokens; revoke them
  via `/revoke` or delete `oauth.json` (logs out all clients) if you
  need a hard reset.
- The previous tailnet-only deployment pattern (bind the relay to a
  tailnet IP, static bearer, `ws://` inside WireGuard) remains supported
  and is the right choice when no public access is needed at all.
