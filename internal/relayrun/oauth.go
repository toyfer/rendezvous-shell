package relayrun

// Minimal self-hosted OAuth 2.1 authorization server for the MCP front.
//
// Scope of this implementation (deliberately small, zero dependencies):
//   - Authorization Code flow with PKCE (S256 required), per OAuth 2.1
//     and the MCP authorization specification.
//   - Dynamic Client Registration (RFC 7591) at /register.
//   - Authorization-server metadata (RFC 8414) and protected-resource
//     metadata (RFC 9728) discovery documents.
//   - Refresh tokens with rotation and reuse detection (per client family).
//   - Token revocation (RFC 7009) at /revoke.
//   - A single owner password gates the consent screen: the person who
//     runs the rendezvous is the only user. Approving a client means
//     "this MCP client may use my terminals, within the granted scopes".
//
// Tokens are opaque; only SHA-256 hashes of tokens and client secrets are
// persisted (oauth.json, mode 0600, in the state directory). Access tokens
// live 1 hour, refresh tokens 30 days, authorization codes 10 minutes.
//
// Scopes: "mcp" (list/info/exec) and "admin" (additionally session_revoke).

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	accessTokenTTL  = time.Hour
	refreshTokenTTL = 30 * 24 * time.Hour
	authCodeTTL     = 10 * time.Minute
	scopeExec       = "mcp"
	scopeAdmin      = "admin"
)

// --- persistent store ---

type oauthClient struct {
	ID                      string   `json:"client_id"`
	SecretHash              string   `json:"client_secret_hash,omitempty"` // empty for public clients
	Name                    string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope,omitempty"`
	CreatedAt               string   `json:"created_at"`
}

type tokenRecord struct {
	Hash      string `json:"hash"`
	Kind      string `json:"kind"` // "access" or "refresh"
	ClientID  string `json:"client_id"`
	Scope     string `json:"scope"`
	Family    string `json:"family"` // refresh-token family for reuse detection
	Used      bool   `json:"used,omitempty"`
	ExpiresAt int64  `json:"expires_at"` // unix seconds
}

type oauthStore struct {
	mu      sync.Mutex
	path    string
	Clients map[string]*oauthClient `json:"clients"`
	Tokens  map[string]*tokenRecord `json:"tokens"` // keyed by token hash

	codes map[string]*authCode // in-memory only
}

type authCode struct {
	ClientID    string
	RedirectURI string
	Scope       string
	Challenge   string
	ExpiresAt   time.Time
}

func loadOAuthStore(path string) (*oauthStore, error) {
	st := &oauthStore{path: path, Clients: map[string]*oauthClient{}, Tokens: map[string]*tokenRecord{}, codes: map[string]*authCode{}}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, st); err != nil {
			return nil, err
		}
		if st.Clients == nil {
			st.Clients = map[string]*oauthClient{}
		}
		if st.Tokens == nil {
			st.Tokens = map[string]*tokenRecord{}
		}
		st.codes = map[string]*authCode{}
	}
	return st, nil
}

func (st *oauthStore) saveLocked() {
	if st.path == "" {
		return
	}
	// Prune expired tokens on every save.
	now := time.Now().Unix()
	for h, t := range st.Tokens {
		if t.ExpiresAt <= now {
			delete(st.Tokens, h)
		}
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(st.path), 0o700); err == nil {
		tmp := st.path + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, st.path)
		}
	}
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// --- front authentication (shared by the integrated relay and `rdvsh front`) ---

type identity struct {
	ClientID string
	Scopes   []string
	Dev      bool // static dev bearer token
}

func (id identity) hasScope(want string) bool {
	if id.Dev {
		return true
	}
	for _, sc := range id.Scopes {
		if sc == want {
			return true
		}
	}
	return false
}

type frontAuth struct {
	store     *oauthStore
	password  string // owner password for the consent screen; "" disables OAuth endpoints
	publicURL string // configured issuer base URL; "" derives from request headers
	devToken  string // static token: internal front->relay credential
	devBearer bool   // accept devToken directly from MCP clients (development only)
}

func (a *frontAuth) oauthEnabled() bool { return a != nil && a.password != "" && a.store != nil }

func (a *frontAuth) issuer(r *http.Request) string {
	if a.publicURL != "" {
		return a.publicURL
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		scheme = strings.TrimSpace(strings.Split(p, ",")[0])
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	return scheme + "://" + host
}

// authenticate validates the Authorization header of an MCP request.
// It returns the caller identity; ok=false means the caller must be
// rejected with 401 (the caller writes the WWW-Authenticate header).
func (a *frontAuth) authenticate(r *http.Request) (identity, bool) {
	if a == nil {
		return identity{}, false
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return identity{}, false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	if tok == "" {
		return identity{}, false
	}
	if a.devBearer && a.devToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(a.devToken)) == 1 {
		return identity{ClientID: "dev-bearer", Dev: true}, true
	}
	// A separate `rdvsh front` process passes its validated client identity
	// in X-Rdvsh-Client and authenticates itself with the internal token.
	if a.devToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(a.devToken)) == 1 {
		if cid := r.Header.Get("X-Rdvsh-Client"); cid != "" {
			scopes := strings.Fields(r.Header.Get("X-Rdvsh-Scopes"))
			return identity{ClientID: cid, Scopes: scopes}, true
		}
		return identity{}, false
	}
	if a.store == nil {
		return identity{}, false
	}
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	rec, ok := a.store.Tokens[hashOf(tok)]
	if !ok || rec.Kind != "access" || rec.ExpiresAt <= time.Now().Unix() {
		return identity{}, false
	}
	return identity{ClientID: rec.ClientID, Scopes: strings.Fields(rec.Scope)}, true
}

func (a *frontAuth) wwwAuthenticate(r *http.Request) string {
	if a.oauthEnabled() {
		return fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, a.issuer(r))
	}
	return "Bearer"
}

func (a *frontAuth) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/.well-known/oauth-authorization-server", a.handleASMetadata)
	mux.HandleFunc("/.well-known/oauth-protected-resource", a.handlePRMetadata)
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", a.handlePRMetadata)
	if a.oauthEnabled() {
		mux.HandleFunc("/register", a.handleRegister)
		mux.HandleFunc("/authorize", a.handleAuthorize)
		mux.HandleFunc("/token", a.handleToken)
		mux.HandleFunc("/revoke", a.handleRevoke)
	}
}

// --- discovery documents ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *frontAuth) handleASMetadata(w http.ResponseWriter, r *http.Request) {
	if !a.oauthEnabled() {
		http.NotFound(w, r)
		return
	}
	iss := a.issuer(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                     iss,
		"authorization_endpoint":                     iss + "/authorize",
		"token_endpoint":                             iss + "/token",
		"registration_endpoint":                      iss + "/register",
		"revocation_endpoint":                        iss + "/revoke",
		"response_types_supported":                   []string{"code"},
		"grant_types_supported":                      []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":           []string{"S256"},
		"token_endpoint_auth_methods_supported":      []string{"client_secret_basic", "client_secret_post", "none"},
		"revocation_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"scopes_supported":                           []string{scopeExec, scopeAdmin},
	})
}

func (a *frontAuth) handlePRMetadata(w http.ResponseWriter, r *http.Request) {
	if !a.oauthEnabled() {
		http.NotFound(w, r)
		return
	}
	iss := a.issuer(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 iss + "/mcp",
		"authorization_servers":    []string{iss},
		"scopes_supported":         []string{scopeExec, scopeAdmin},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            "rendezvous-shell",
	})
}

// --- dynamic client registration (RFC 7591) ---

func validRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	}
	return false // custom schemes are not accepted by this minimal server
}

func (a *frontAuth) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
		Scope                   string   `json:"scope"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_client_metadata", "error_description": "bad JSON"})
		return
	}
	if len(req.RedirectURIs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_redirect_uri", "error_description": "at least one redirect_uri is required"})
		return
	}
	for _, ru := range req.RedirectURIs {
		if !validRedirectURI(ru) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_redirect_uri", "error_description": "redirect_uri must be https (or http on loopback) without a fragment: " + ru})
			return
		}
	}
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	for _, g := range req.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_client_metadata", "error_description": "unsupported grant_type: " + g})
			return
		}
	}
	method := req.TokenEndpointAuthMethod
	if method == "" {
		method = "client_secret_basic"
	}
	if method != "client_secret_basic" && method != "client_secret_post" && method != "none" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_client_metadata", "error_description": "unsupported token_endpoint_auth_method: " + method})
		return
	}
	c := &oauthClient{
		ID:                      "rdvsh-" + randomToken(12),
		Name:                    req.ClientName,
		RedirectURIs:            req.RedirectURIs,
		GrantTypes:              req.GrantTypes,
		TokenEndpointAuthMethod: method,
		Scope:                   req.Scope,
		CreatedAt:               time.Now().UTC().Format(time.RFC3339),
	}
	resp := map[string]any{
		"client_id":                  c.ID,
		"client_id_issued_at":        time.Now().Unix(),
		"client_name":                c.Name,
		"redirect_uris":              c.RedirectURIs,
		"grant_types":                c.GrantTypes,
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": method,
		"scope":                      c.Scope,
	}
	if method != "none" {
		secret := randomToken(24)
		c.SecretHash = hashOf(secret)
		resp["client_secret"] = secret
		resp["client_secret_expires_at"] = 0
	}
	a.store.mu.Lock()
	a.store.Clients[c.ID] = c
	a.store.saveLocked()
	a.store.mu.Unlock()
	log.Printf("oauth: client registered: %s (%s)", c.ID, c.Name)
	writeJSON(w, http.StatusCreated, resp)
}

// --- authorization endpoint: password consent screen ---

func (a *frontAuth) lookupClient(id string) *oauthClient {
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	return a.store.Clients[id]
}

func redirectAllowed(c *oauthClient, uri string) bool {
	for _, ru := range c.RedirectURIs {
		if ru == uri {
			return true
		}
	}
	return false
}

func (a *frontAuth) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		client, errMsg := a.validateAuthorizeParams(q)
		if errMsg != "" {
			http.Error(w, errMsg, http.StatusBadRequest)
			return
		}
		a.renderConsent(w, client, q, "")
	case http.MethodPost:
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		f := r.Form
		q := url.Values{}
		for _, k := range []string{"response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method"} {
			q.Set(k, f.Get(k))
		}
		client, errMsg := a.validateAuthorizeParams(q)
		if errMsg != "" {
			http.Error(w, errMsg, http.StatusBadRequest)
			return
		}
		if subtle.ConstantTimeCompare([]byte(f.Get("password")), []byte(a.password)) != 1 {
			a.renderConsent(w, client, q, "Password did not match. Nothing was authorized.")
			return
		}
		redirectURI := q.Get("redirect_uri")
		state := q.Get("state")
		if f.Get("decision") != "approve" {
			u, _ := url.Parse(redirectURI)
			qs := u.Query()
			qs.Set("error", "access_denied")
			if state != "" {
				qs.Set("state", state)
			}
			u.RawQuery = qs.Encode()
			http.Redirect(w, r, u.String(), http.StatusFound)
			return
		}
		code := randomToken(24)
		scope := q.Get("scope")
		if scope == "" {
			scope = scopeExec
		}
		a.store.mu.Lock()
		a.store.codes[code] = &authCode{
			ClientID: client.ID, RedirectURI: redirectURI, Scope: scope,
			Challenge: q.Get("code_challenge"), ExpiresAt: time.Now().Add(authCodeTTL),
		}
		a.store.mu.Unlock()
		log.Printf("oauth: authorization code issued to client %s (scope %q)", client.ID, scope)
		u, _ := url.Parse(redirectURI)
		qs := u.Query()
		qs.Set("code", code)
		if state != "" {
			qs.Set("state", state)
		}
		u.RawQuery = qs.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	default:
		http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
	}
}

func (a *frontAuth) validateAuthorizeParams(q url.Values) (*oauthClient, string) {
	if q.Get("response_type") != "code" {
		return nil, "unsupported response_type (only \"code\")"
	}
	client := a.lookupClient(q.Get("client_id"))
	if client == nil {
		return nil, "unknown client_id"
	}
	if !redirectAllowed(client, q.Get("redirect_uri")) {
		return nil, "redirect_uri is not registered for this client"
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		return nil, "PKCE with code_challenge_method=S256 is required"
	}
	return client, ""
}

func (a *frontAuth) renderConsent(w http.ResponseWriter, client *oauthClient, q url.Values, errMsg string) {
	scope := q.Get("scope")
	if scope == "" {
		scope = scopeExec
	}
	hidden := ""
	for _, k := range []string{"response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method"} {
		hidden += fmt.Sprintf(`<input type="hidden" name="%s" value="%s">`, html.EscapeString(k), html.EscapeString(q.Get(k))) + "\n"
	}
	errHTML := ""
	if errMsg != "" {
		errHTML = `<p style="color:#b00"><strong>` + html.EscapeString(errMsg) + `</strong></p>`
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Authorize — rendezvous-shell</title></head>
<body style="font-family:system-ui,sans-serif;max-width:34em;margin:3em auto;padding:0 1em">
<h1>rendezvous-shell</h1>
<p>The client <strong>%s</strong> (<code>%s</code>) asks to connect to this
rendezvous and use your registered terminals through MCP.</p>
<p>Redirect after authorization: <code>%s</code></p>
<p>Requested scopes: <code>%s</code> — <em>mcp</em> allows listing terminals
and running shell commands on them; <em>admin</em> additionally allows
revoking terminals. <strong>Shell access is powerful: only approve a client
you trust, on a machine you control.</strong></p>
%s
<form method="POST" action="/authorize">
%s
<p><label>Owner password: <input type="password" name="password" autocomplete="current-password" required></label></p>
<p><button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny" formnovalidate>Deny</button></p>
</form>
</body></html>`,
		html.EscapeString(client.Name), html.EscapeString(client.ID),
		html.EscapeString(q.Get("redirect_uri")), html.EscapeString(scope),
		errHTML, hidden)
}

// --- token endpoint ---

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]any{"error": code, "error_description": desc})
}

// authenticateClient validates client credentials per the client's
// registered token_endpoint_auth_method. Returns the client or nil.
func (a *frontAuth) authenticateClient(r *http.Request) *oauthClient {
	id, secret, hasBasic := r.BasicAuth()
	if !hasBasic {
		id = r.Form.Get("client_id")
		secret = r.Form.Get("client_secret")
	}
	if id == "" {
		return nil
	}
	c := a.lookupClient(id)
	if c == nil {
		return nil
	}
	if c.TokenEndpointAuthMethod == "none" {
		return c // public client: PKCE is the protection
	}
	if secret == "" || subtle.ConstantTimeCompare([]byte(hashOf(secret)), []byte(c.SecretHash)) != 1 {
		return nil
	}
	return c
}

func (a *frontAuth) issueTokens(clientID, scope, family string) (access, refresh string) {
	access = randomToken(32)
	rec := &tokenRecord{Hash: hashOf(access), Kind: "access", ClientID: clientID, Scope: scope, Family: family, ExpiresAt: time.Now().Add(accessTokenTTL).Unix()}
	a.store.mu.Lock()
	a.store.Tokens[rec.Hash] = rec
	if family != "" {
		refresh = randomToken(32)
		rrec := &tokenRecord{Hash: hashOf(refresh), Kind: "refresh", ClientID: clientID, Scope: scope, Family: family, ExpiresAt: time.Now().Add(refreshTokenTTL).Unix()}
		a.store.Tokens[rrec.Hash] = rrec
	}
	a.store.saveLocked()
	a.store.mu.Unlock()
	return access, refresh
}

func (a *frontAuth) handleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "bad form")
		return
	}
	client := a.authenticateClient(r)
	if client == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	switch r.Form.Get("grant_type") {
	case "authorization_code":
		code := r.Form.Get("code")
		a.store.mu.Lock()
		ac, ok := a.store.codes[code]
		if ok {
			delete(a.store.codes, code) // single use, whatever happens next
		}
		a.store.mu.Unlock()
		if !ok || time.Now().After(ac.ExpiresAt) {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "code is unknown, used, or expired")
			return
		}
		if ac.ClientID != client.ID {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "code was issued to a different client")
			return
		}
		if r.Form.Get("redirect_uri") != ac.RedirectURI {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri does not match the authorization request")
			return
		}
		verifier := r.Form.Get("code_verifier")
		if verifier == "" {
			oauthError(w, http.StatusBadRequest, "invalid_request", "code_verifier is required")
			return
		}
		sum := sha256.Sum256([]byte(verifier))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(challenge), []byte(ac.Challenge)) != 1 {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}
		family := randomToken(8)
		access, refresh := a.issueTokens(client.ID, ac.Scope, family)
		resp := map[string]any{
			"access_token": access, "token_type": "Bearer",
			"expires_in": int(accessTokenTTL.Seconds()), "scope": ac.Scope,
		}
		if refresh != "" {
			resp["refresh_token"] = refresh
		}
		log.Printf("oauth: tokens issued to client %s (scope %q)", client.ID, ac.Scope)
		writeJSON(w, http.StatusOK, resp)
	case "refresh_token":
		rt := r.Form.Get("refresh_token")
		if rt == "" {
			oauthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
			return
		}
		h := hashOf(rt)
		a.store.mu.Lock()
		rec, ok := a.store.Tokens[h]
		if ok && rec.Kind == "refresh" && rec.ClientID == client.ID {
			if rec.Used || rec.ExpiresAt <= time.Now().Unix() {
				// Reuse of a rotated (or expired) refresh token: kill the
				// whole family, per OAuth 2.1 guidance.
				fam := rec.Family
				for th, tr := range a.store.Tokens {
					if tr.Family == fam {
						delete(a.store.Tokens, th)
					}
				}
				a.store.saveLocked()
				a.store.mu.Unlock()
				log.Printf("oauth: refresh token reuse detected for client %s; family revoked", client.ID)
				oauthError(w, http.StatusBadRequest, "invalid_grant", "refresh token reuse detected; token family revoked")
				return
			}
			rec.Used = true
			a.store.saveLocked()
			family, scope := rec.Family, rec.Scope
			a.store.mu.Unlock()
			access, refresh := a.issueTokens(client.ID, scope, family)
			writeJSON(w, http.StatusOK, map[string]any{
				"access_token": access, "token_type": "Bearer",
				"expires_in": int(accessTokenTTL.Seconds()), "scope": scope,
				"refresh_token": refresh,
			})
			return
		}
		a.store.mu.Unlock()
		oauthError(w, http.StatusBadRequest, "invalid_grant", "unknown refresh token")
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
	}
}

// --- revocation endpoint (RFC 7009) ---

func (a *frontAuth) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	client := a.authenticateClient(r)
	if client == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="revoke"`)
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	tok := r.Form.Get("token")
	if tok == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	h := hashOf(tok)
	a.store.mu.Lock()
	if rec, ok := a.store.Tokens[h]; ok && rec.ClientID == client.ID {
		delete(a.store.Tokens, h)
		a.store.saveLocked()
		log.Printf("oauth: %s token revoked for client %s", rec.Kind, client.ID)
	}
	a.store.mu.Unlock()
	// RFC 7009: success even for unknown tokens.
	w.WriteHeader(http.StatusOK)
}
