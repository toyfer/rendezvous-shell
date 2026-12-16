# Registering this bridge in ChatGPT — setup memo

## What you need first

A public deployment of the front: your own domain with TLS and the
OAuth 2.1 front enabled. The full walkthrough is
[`docs/deploy-public.md`](deploy-public.md). The reference subdomain for
the project owner is `rdv.toys-master.dev` (substitute your own domain).

A tailnet-only / private deployment cannot be registered in ChatGPT:
ChatGPT's servers must be able to reach the front over public HTTPS and
complete the OAuth flow.

## ChatGPT-side steps

1. ChatGPT → Settings → Connectors → (Developer mode may be required for
   custom MCP servers) → Add a custom connector.
2. Enter the server URL: `https://<your-domain>/mcp`
   (reference: `https://rdv.toys-master.dev/mcp`).
3. ChatGPT discovers the authorization server, registers itself via
   dynamic client registration, and opens the consent screen in your
   browser. Verify the client name and redirect target, enter the owner
   password (`RDVSH_FRONT_PASSWORD`), and approve. Request the `mcp`
   scope for normal use; `admin` (needed for `session_revoke`) only if
   you intend to revoke terminals from the client.
4. In a chat, enable the connector and try: "Use session_list to show my
   machines", then "Run `hostname` on <session>".

Exact menu labels change as ChatGPT evolves; verify against the current
ChatGPT documentation at registration time.

## Troubleshooting

- **401 from `/mcp`**: no/expired access token — reconnect the connector
  so the client refreshes or re-runs the OAuth flow. The 401 response
  carries a `WWW-Authenticate` header pointing at the protected-resource
  metadata; a client that cannot follow it is not OAuth-capable.
- **Consent screen rejects the password**: it must match the relay's
  `RDVSH_FRONT_PASSWORD` exactly. A wrong password authorizes nothing and
  issues no code.
- **`session_revoke` refused with `insufficient_scope`**: the token was
  issued without the `admin` scope. Re-authorize requesting both scopes.
- **No sessions listed**: no agent is present. Agents must be running and
  connected (`rdvsh agent -relay wss://<your-domain>/agent`), and a
  session disappears ~90 s after its connection drops.

## Private use without ChatGPT

Any MCP client inside the private network that accepts a static Bearer
token can use a no-OAuth deployment today:
`http://<private-ip>:8765/mcp` with `Authorization: Bearer <front token>`.
`scripts/harness.py` in this repo demonstrates the exact JSON-RPC calls
(initialize, tools/list, tools/call) and works with either an OAuth
access token or the dev token (`RDVSH_TOKEN` env var).
