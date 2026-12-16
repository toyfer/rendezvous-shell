package relayrun

// The "front" subcommand: a standalone MCP front + OAuth 2.1
// authorization server. It holds no registry and no agent connections;
// authenticated MCP requests are proxied to a relay's /mcp endpoint using
// an internal token, with the validated client identity passed in
// X-Rdvsh-Client / X-Rdvsh-Scopes headers (the relay only honours those
// headers together with the internal token — see frontAuth.authenticate).
//
// This split mirrors DESIGN §2.2 (separated placement): the public entry
// point (front) can live on a different host or behind a different TLS
// terminator than the rendezvous (relay). The integrated `rdvsh relay`
// remains the recommended single-host deployment.

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// RunFront executes the front subcommand; args are the arguments after "front".
func RunFront(args []string) {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	fs := flag.NewFlagSet("front", flag.ExitOnError)
	listen := fs.String("listen", ":8766", "listen address for the MCP front")
	stateDir := fs.String("state-dir", "./front-state", "directory for oauth.json")
	frontPassword := fs.String("front-password", "", "owner password for the OAuth consent screen (or env RDVSH_FRONT_PASSWORD); required")
	publicURL := fs.String("public-url", "", "public base URL of this front, e.g. https://rdv.example.com (OAuth issuer; default: derive from request headers)")
	relayURL := fs.String("relay-url", "http://127.0.0.1:8765", "base URL of the relay to proxy MCP calls to")
	relayToken := fs.String("relay-token", "", "internal token shared with the relay (or env RDVSH_FRONT_TOKEN)")
	devBearer := fs.Bool("dev-bearer", false, "also accept the static relay token directly from MCP clients (development only)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file (PEM) — serve HTTPS directly")
	tlsKey := fs.String("tls-key", "", "TLS private key file (PEM)")
	_ = fs.Parse(args)

	if *frontPassword == "" {
		*frontPassword = envFirst("RDVSH_FRONT_PASSWORD")
	}
	if *relayToken == "" {
		*relayToken = envFirst("RDVSH_FRONT_TOKEN", "MSB_FRONT_TOKEN")
	}
	if *frontPassword == "" {
		log.Fatal("front password is required (flag or RDVSH_FRONT_PASSWORD): the front always runs the OAuth authorization server")
	}
	if *relayToken == "" {
		log.Fatal("relay token is required (flag or RDVSH_FRONT_TOKEN): it is the internal credential toward the relay")
	}
	store, err := loadOAuthStore(*stateDir + "/oauth.json")
	if err != nil {
		log.Fatalf("oauth store: %v", err)
	}
	fa := &frontAuth{
		store: store, password: *frontPassword, publicURL: strings.TrimSuffix(*publicURL, "/"),
		devToken: *relayToken, devBearer: *devBearer,
	}
	f := &front{auth: fa, relayURL: strings.TrimSuffix(*relayURL, "/"), relayToken: *relayToken,
		client: &http.Client{Timeout: 660 * time.Second}}

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", f.handleMCP)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	fa.registerRoutes(mux)

	if *tlsCert != "" && *tlsKey != "" {
		log.Printf("front listening on %s (TLS), proxying to %s", *listen, f.relayURL)
		log.Fatal(http.ListenAndServeTLS(*listen, *tlsCert, *tlsKey, mux))
	}
	log.Printf("front listening on %s, proxying to %s", *listen, f.relayURL)
	log.Fatal(http.ListenAndServe(*listen, mux))
}

type front struct {
	auth       *frontAuth
	relayURL   string
	relayToken string
	client     *http.Client
}

func (f *front) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	id, ok := f.auth.authenticate(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", f.auth.wwwAuthenticate(r))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	// session_revoke needs the admin scope; enforce it here as well as on
	// the relay (defense in depth — the relay re-checks). The refusal is
	// shaped exactly like the relay's own tool result so clients cannot
	// tell the two placements apart.
	if !id.hasScope(scopeAdmin) && isRevokeCall(body) {
		var reqID json.RawMessage
		var probe struct {
			ID json.RawMessage `json:"id"`
		}
		if json.Unmarshal(body, &probe) == nil && len(probe.ID) > 0 {
			reqID = probe.ID
		} else {
			reqID = json.RawMessage("null")
		}
		payload, _ := json.Marshal(map[string]any{
			"error":   "insufficient_scope",
			"message": "session_revoke requires the admin scope",
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": reqID,
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(payload)}},
				"isError": true,
			},
		})
		return
	}
	req, err := http.NewRequest(http.MethodPost, f.relayURL+"/mcp", bytes.NewReader(body))
	if err != nil {
		http.Error(w, "bad relay url", http.StatusInternalServerError)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+f.relayToken)
	req.Header.Set("X-Rdvsh-Client", id.ClientID)
	req.Header.Set("X-Rdvsh-Scopes", strings.Join(id.Scopes, " "))
	resp, err := f.client.Do(req)
	if err != nil {
		http.Error(w, "relay unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func isRevokeCall(body []byte) bool {
	var req struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return false
	}
	return req.Method == "tools/call" && req.Params.Name == "session_revoke"
}
