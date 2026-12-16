package relayrun

// Minimal Streamable HTTP MCP front: JSON-RPC 2.0 over a single POST /mcp
// endpoint (initialize, ping, tools/list, tools/call). Callers are
// authenticated by the OAuth 2.1 authorization server in oauth.go
// (access tokens), or — development only, when explicitly enabled — by a
// static Bearer token. session_revoke additionally requires the "admin"
// scope for OAuth callers.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"rendezvous-shell/internal/protocol"
	"rendezvous-shell/internal/registry"
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	id, ok := s.auth.authenticate(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", s.auth.wwwAuthenticate(r))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
		return
	}
	// Notifications (no id) get an empty 202-style response.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		ver := p.ProtocolVersion
		if ver == "" {
			ver = "2025-03-26"
		}
		resp.Result = map[string]any{
			"protocolVersion": ver,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "rendezvous-shell", "version": "0.1.0"},
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": toolDefs()}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			resp.Error = &rpcError{Code: -32602, Message: "invalid params"}
			break
		}
		resp.Result = s.callTool(id, p.Name, p.Arguments)
	default:
		resp.Error = &rpcError{Code: -32601, Message: "method not found: " + req.Method}
	}
	writeRPC(w, resp)
}

func writeRPC(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func toolDefs() []map[string]any {
	str := map[string]any{"type": "string"}
	return []map[string]any{
		{
			"name":        "session_list",
			"description": "List registered terminal sessions. By default only present (connected) sessions are returned.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"include_offline": map[string]any{"type": "boolean", "description": "Also return offline/revoked sessions"},
				},
			},
		},
		{
			"name":        "session_exec",
			"description": "Run one shell command (no pty) on the chosen session and return its result.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"session_id", "command"},
				"properties": map[string]any{
					"session_id":  str,
					"command":     str,
					"timeout_sec": map[string]any{"type": "integer", "description": "Default 60, max 600"},
					"cwd":         str,
				},
			},
		},
		{
			"name":        "session_info",
			"description": "Show details of one session, including its full key fingerprint for pinning checks.",
			"inputSchema": map[string]any{
				"type":       "object",
				"required":   []string{"session_id"},
				"properties": map[string]any{"session_id": str},
			},
		},
		{
			"name":        "session_revoke",
			"description": "Revoke a session: disconnect it and refuse future connections. Irreversible in v1; the terminal must re-register with a new key.",
			"inputSchema": map[string]any{
				"type":       "object",
				"required":   []string{"session_id"},
				"properties": map[string]any{"session_id": str},
			},
		},
	}
}

// toolResult builds an MCP tool result whose text content is a JSON document.
func toolResult(payload any, isError bool) map[string]any {
	b, _ := json.Marshal(payload)
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(b)}},
		"isError": isError,
	}
}

func sessionJSON(sess registry.Session) map[string]any {
	m := map[string]any{
		"session_id":      sess.SessionID,
		"name":            sess.Name,
		"platform":        sess.Platform,
		"present":         sess.Present,
		"key_fingerprint": sess.KeyFingerprint,
		"registered_at":   sess.RegisteredAt.UTC().Format(time.RFC3339),
		"revoked":         sess.Revoked,
		"exec_count":      sess.ExecCount,
	}
	if sess.Present {
		m["last_seen"] = sess.LastSeen.UTC().Format(time.RFC3339)
	}
	return m
}

func (s *server) callTool(id identity, name string, args json.RawMessage) map[string]any {
	switch name {
	case "session_list":
		var a struct {
			IncludeOffline bool `json:"include_offline"`
		}
		_ = json.Unmarshal(args, &a)
		list := s.reg.List(a.IncludeOffline)
		out := make([]map[string]any, 0, len(list))
		for _, sess := range list {
			out = append(out, sessionJSON(sess))
		}
		return toolResult(map[string]any{"sessions": out}, false)

	case "session_info":
		var a struct {
			SessionID string `json:"session_id"`
		}
		_ = json.Unmarshal(args, &a)
		sess, ok := s.reg.Get(a.SessionID)
		if !ok {
			return toolResult(map[string]any{"error": protocol.ErrSessionNotFound, "session_id": a.SessionID}, true)
		}
		return toolResult(sessionJSON(sess), false)

	case "session_exec":
		var a struct {
			SessionID  string `json:"session_id"`
			Command    string `json:"command"`
			TimeoutSec int    `json:"timeout_sec"`
			Cwd        string `json:"cwd"`
		}
		if err := json.Unmarshal(args, &a); err != nil || a.SessionID == "" || a.Command == "" {
			return toolResult(map[string]any{"error": "invalid_arguments", "message": "session_id and command are required"}, true)
		}
		res, errCode := s.exec(a.SessionID, a.Command, a.TimeoutSec, a.Cwd, id.ClientID)
		if errCode != "" {
			return toolResult(map[string]any{
				"error": errCode, "session_id": a.SessionID,
				"exit_code": res.ExitCode, "stdout": res.Stdout, "stderr": res.Stderr,
				"timed_out": res.TimedOut, "truncated": res.Truncated, "duration_ms": res.DurationMs,
			}, true)
		}
		return toolResult(map[string]any{
			"session_id": a.SessionID, "exit_code": res.ExitCode,
			"stdout": res.Stdout, "stderr": res.Stderr,
			"timed_out": res.TimedOut, "truncated": res.Truncated, "duration_ms": res.DurationMs,
		}, false)

	case "session_revoke":
		if !id.hasScope(scopeAdmin) {
			return toolResult(map[string]any{"error": "insufficient_scope", "message": "session_revoke requires the admin scope"}, true)
		}
		var a struct {
			SessionID string `json:"session_id"`
		}
		_ = json.Unmarshal(args, &a)
		ok, errCode := s.revoke(a.SessionID, id.ClientID)
		if !ok {
			return toolResult(map[string]any{"error": errCode, "session_id": a.SessionID}, true)
		}
		return toolResult(map[string]any{"revoked": true, "session_id": a.SessionID}, false)
	}
	return toolResult(map[string]any{"error": "unknown_tool", "message": fmt.Sprintf("no such tool: %s", name)}, true)
}
