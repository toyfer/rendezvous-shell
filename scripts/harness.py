#!/usr/bin/env python3
"""Tiny MCP test harness for rendezvous-shell.

Usage:
  RDVSH_TOKEN=<access-or-dev-token> python3 scripts/harness.py <base-url> <tool> [json-args]

Examples:
  python3 scripts/harness.py http://127.0.0.1:8765 session_list
  python3 scripts/harness.py http://127.0.0.1:8765 session_exec '{"session_id":"sess-...","command":"hostname"}'

With no tool argument it runs initialize + tools/list and prints both.
The Bearer token (an OAuth access token, or the dev token) is read from
the environment only (RDVSH_TOKEN, falling back to MSB_FRONT_TOKEN) and
never printed.
"""
import json
import os
import sys
import urllib.request

def rpc(url, token, method, params=None, rid=1):
    payload = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        payload["params"] = params
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=660) as resp:
        return json.loads(resp.read().decode())

def main():
    url = sys.argv[1].rstrip("/") + "/mcp"
    token = os.environ.get("RDVSH_TOKEN") or os.environ["MSB_FRONT_TOKEN"]
    if len(sys.argv) < 3:
        print(json.dumps(rpc(url, token, "initialize",
                             {"protocolVersion": "2025-03-26",
                              "capabilities": {},
                              "clientInfo": {"name": "harness", "version": "0.1"}}), indent=2))
        print(json.dumps(rpc(url, token, "tools/list", {}, rid=2), indent=2))
        return
    tool = sys.argv[2]
    args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
    res = rpc(url, token, "tools/call", {"name": tool, "arguments": args}, rid=3)
    result = res.get("result", res)
    if isinstance(result, dict) and result.get("content"):
        text = result["content"][0]["text"]
        try:
            print(json.dumps(json.loads(text), indent=2, ensure_ascii=False))
        except json.JSONDecodeError:
            print(text)
        if result.get("isError"):
            sys.exit(2)
    else:
        print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
