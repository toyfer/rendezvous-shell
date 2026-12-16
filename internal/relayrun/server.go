// Package relayrun is the rendezvous: it keeps the session registry,
// holds the agents' outbound WebSocket connections, relays exec requests
// without interpreting their bodies, and serves the MCP front (Streamable
// HTTP, minimal JSON-RPC implementation) with an OAuth 2.1 authorization
// server from the same process. It runs as the "relay" subcommand of
// rdvsh; the "front" subcommand (front.go) serves only the front + OAuth
// side and proxies tool calls to a relay.
package relayrun

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"rendezvous-shell/internal/audit"
	"rendezvous-shell/internal/enroll"
	"rendezvous-shell/internal/policy"
	"rendezvous-shell/internal/protocol"
	"rendezvous-shell/internal/registry"
	"rendezvous-shell/internal/ws"
)

const (
	heartbeatIntervalSec = 30
	presenceTimeout      = 90 * time.Second // heartbeat interval x3 (DESIGN §4.2)
	maxTimeoutSec        = 600
)

type server struct {
	reg          *registry.Registry
	audit        *audit.Logger
	enrollToken  string
	frontToken   string
	readOnly     bool
	auditCommand bool
	auth         *frontAuth // nil when neither OAuth nor dev bearer is configured

	mu      sync.Mutex
	conns   map[string]*agentConn // session_id -> live connection
	pending map[string]chan protocol.ExecResultBody
}

type agentConn struct {
	conn      *ws.Conn
	sessionID string
	sendMu    sync.Mutex
}

func (ac *agentConn) send(m protocol.Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	ac.sendMu.Lock()
	defer ac.sendMu.Unlock()
	return ac.conn.WriteMessage(b)
}

// Run executes the relay subcommand; args are the arguments after "relay".
func Run(args []string) {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	listen := fs.String("listen", ":8765", "listen address (bind to a tailnet IP for tailnet-only deployment)")
	stateDir := fs.String("state-dir", "./state", "directory for registry.json, audit.log and oauth.json")
	enrollToken := fs.String("enroll-token", "", "enrollment token (or env RDVSH_ENROLL_TOKEN)")
	frontToken := fs.String("front-token", "", "internal/dev MCP Bearer token (or env RDVSH_FRONT_TOKEN)")
	frontPassword := fs.String("front-password", "", "owner password for the OAuth consent screen (or env RDVSH_FRONT_PASSWORD); setting it enables the OAuth 2.1 authorization server")
	publicURL := fs.String("public-url", "", "public base URL of this front, e.g. https://rdv.example.com (OAuth issuer; default: derive from request headers)")
	devBearer := fs.Bool("dev-bearer", false, "also accept the static front token as an MCP Bearer credential (development only; NOT for public deployment)")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file (PEM) — serve HTTPS/WSS directly instead of behind a proxy")
	tlsKey := fs.String("tls-key", "", "TLS private key file (PEM)")
	readOnly := fs.Bool("read-only", false, "read-only mode: session_exec refuses write-like commands (heuristic)")
	auditCommand := fs.Bool("audit-command", true, "include command strings in the audit log")
	_ = fs.Parse(args)

	if *enrollToken == "" {
		*enrollToken = envFirst("RDVSH_ENROLL_TOKEN", "MSB_ENROLL_TOKEN")
	}
	if *frontToken == "" {
		*frontToken = envFirst("RDVSH_FRONT_TOKEN", "MSB_FRONT_TOKEN")
	}
	if *frontPassword == "" {
		*frontPassword = envFirst("RDVSH_FRONT_PASSWORD")
	}
	oauthOn := *frontPassword != ""
	if *enrollToken == "" {
		log.Fatal("enrollment token is required (flag or RDVSH_ENROLL_TOKEN)")
	}
	if !oauthOn && *frontToken == "" {
		log.Fatal("either OAuth (-front-password / RDVSH_FRONT_PASSWORD) or a front token is required")
	}
	if oauthOn && !*devBearer {
		// The static token stays valid only as the internal credential a
		// separate "front" process uses; it is not accepted from MCP
		// clients directly unless -dev-bearer is set explicitly.
	}
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		log.Fatalf("state dir: %v", err)
	}
	reg, err := registry.Load(*stateDir + "/registry.json")
	if err != nil {
		log.Fatalf("registry: %v", err)
	}
	auditLog, err := audit.New(*stateDir + "/audit.log")
	if err != nil {
		log.Fatalf("audit: %v", err)
	}
	defer auditLog.Close()

	s := &server{
		reg: reg, audit: auditLog,
		enrollToken: *enrollToken, frontToken: *frontToken,
		readOnly: *readOnly, auditCommand: *auditCommand,
		conns: map[string]*agentConn{}, pending: map[string]chan protocol.ExecResultBody{},
	}
	if oauthOn || *frontToken != "" {
		store, err := loadOAuthStore(*stateDir + "/oauth.json")
		if err != nil {
			log.Fatalf("oauth store: %v", err)
		}
		s.auth = &frontAuth{
			store: store, password: *frontPassword, publicURL: strings.TrimSuffix(*publicURL, "/"),
			devToken: *frontToken, devBearer: *devBearer || !oauthOn,
		}
		if oauthOn {
			log.Printf("OAuth 2.1 authorization server enabled (issuer from %s)", issuerLabel(*publicURL))
		} else {
			log.Printf("WARNING: OAuth is disabled; the MCP front accepts only the static Bearer token. Do not expose this deployment publicly.")
		}
	}
	go s.presenceSweeper()

	mux := http.NewServeMux()
	mux.HandleFunc("/agent", s.handleAgent)
	mux.HandleFunc("/mcp", s.handleMCP)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok\n"))
	})
	if s.auth != nil {
		s.auth.registerRoutes(mux)
	}
	if *tlsCert != "" && *tlsKey != "" {
		log.Printf("relay+front listening on %s (TLS, read_only=%v, oauth=%v)", *listen, *readOnly, oauthOn)
		log.Fatal(http.ListenAndServeTLS(*listen, *tlsCert, *tlsKey, mux))
	}
	log.Printf("relay+front listening on %s (read_only=%v, oauth=%v)", *listen, *readOnly, oauthOn)
	log.Fatal(http.ListenAndServe(*listen, mux))
}

func issuerLabel(publicURL string) string {
	if publicURL != "" {
		return publicURL
	}
	return "request headers"
}

// envFirst returns the first non-empty environment variable among names.
func envFirst(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

// --- agent connection handling ---

func (s *server) handleAgent(w http.ResponseWriter, r *http.Request) {
	conn, err := ws.Accept(w, r)
	if err != nil {
		log.Printf("agent upgrade: %v", err)
		return
	}
	ac := &agentConn{conn: conn}
	defer func() {
		conn.Close()
		if ac.sessionID != "" {
			s.dropConn(ac, "connection closed")
		}
	}()

	// hello
	msg, err := readMsg(conn)
	if err != nil || msg.Type != protocol.TypeHello {
		return
	}
	var hello protocol.HelloBody
	if err := protocol.DecodeBody(msg, &hello); err != nil {
		return
	}
	pubBytes, err := base64.StdEncoding.DecodeString(hello.PublicKey)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		s.sendErr(ac, protocol.ErrEnrollmentDenied, "bad public key")
		return
	}
	pub := ed25519.PublicKey(pubBytes)
	sessionID := enroll.SessionID(pub)
	fp := enroll.Fingerprint(pub)
	name := hello.Name
	if name == "" {
		name = sessionID
	}

	existing, known := s.reg.Get(sessionID)
	if known && existing.Revoked {
		s.audit.Log(audit.Event{Kind: "connect_refused_revoked", SessionID: sessionID, KeyFingerprint: fp})
		s.sendErr(ac, protocol.ErrSessionRevoked, "session has been revoked")
		return
	}
	if !known {
		if subtle.ConstantTimeCompare([]byte(hello.EnrollmentToken), []byte(s.enrollToken)) != 1 {
			s.audit.Log(audit.Event{Kind: "enroll_denied", SessionID: sessionID, KeyFingerprint: fp, Error: protocol.ErrEnrollmentDenied})
			s.sendErr(ac, protocol.ErrEnrollmentDenied, "invalid enrollment token")
			return
		}
	}

	// challenge-response: prove possession of the private key.
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return
	}
	ch, _ := protocol.EncodeBody(protocol.TypeChallenge, protocol.Envelope{SessionID: sessionID}, protocol.ChallengeBody{
		Nonce: base64.StdEncoding.EncodeToString(nonce),
	})
	if err := ac.send(ch); err != nil {
		return
	}
	msg, err = readMsg(conn)
	if err != nil || msg.Type != protocol.TypeAuth {
		return
	}
	var auth protocol.AuthBody
	if err := protocol.DecodeBody(msg, &auth); err != nil {
		return
	}
	sig, err := base64.StdEncoding.DecodeString(auth.Signature)
	if err != nil || !ed25519.Verify(pub, nonce, sig) {
		s.audit.Log(audit.Event{Kind: "auth_failed", SessionID: sessionID, KeyFingerprint: fp})
		s.sendErr(ac, protocol.ErrEnrollmentDenied, "signature verification failed")
		return
	}

	rec, err := s.reg.Upsert(registry.Record{
		SessionID: sessionID, Name: name, PublicKey: hello.PublicKey,
		KeyFingerprint: fp, Platform: hello.Platform, RegisteredAt: time.Now().UTC(),
	})
	if err != nil {
		log.Printf("registry upsert: %v", err)
		return
	}
	_ = rec
	ac.sessionID = sessionID
	s.attachConn(ac)
	s.reg.MarkPresent(sessionID, time.Now())
	kind := "register"
	if known {
		kind = "reconnect"
	}
	s.audit.Log(audit.Event{Kind: kind, SessionID: sessionID, Name: name, KeyFingerprint: fp, Detail: "platform=" + hello.Platform})
	s.audit.Log(audit.Event{Kind: "present", SessionID: sessionID, Name: name, KeyFingerprint: fp})

	regMsg, _ := protocol.EncodeBody(protocol.TypeRegistered, protocol.Envelope{SessionID: sessionID}, protocol.RegisteredBody{
		SessionID: sessionID, HeartbeatIntervalSec: heartbeatIntervalSec, Resumed: known,
	})
	if err := ac.send(regMsg); err != nil {
		return
	}
	log.Printf("agent connected: %s (%s) fp=%s", sessionID, name, fp)

	for {
		msg, err := readMsg(conn)
		if err != nil {
			return
		}
		s.reg.MarkPresent(sessionID, time.Now())
		switch msg.Type {
		case protocol.TypeHeartbeat:
			// Presence already refreshed above.
		case protocol.TypeExecResult:
			var res protocol.ExecResultBody
			_ = protocol.DecodeBody(msg, &res)
			s.deliverResult(msg.Envelope.ExecID, res)
		}
	}
}

func (s *server) sendErr(ac *agentConn, code, message string) {
	m, _ := protocol.EncodeBody(protocol.TypeError, protocol.Envelope{}, protocol.ErrorBody{Code: code, Message: message})
	_ = ac.send(m)
}

func readMsg(conn *ws.Conn) (protocol.Message, error) {
	var m protocol.Message
	b, err := conn.ReadMessage()
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return m, err
}

func (s *server) attachConn(ac *agentConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.conns[ac.sessionID]; ok && old != ac {
		old.conn.Close() // newest connection wins (DESIGN §4.4)
	}
	s.conns[ac.sessionID] = ac
}

func (s *server) dropConn(ac *agentConn, reason string) {
	s.mu.Lock()
	if cur, ok := s.conns[ac.sessionID]; ok && cur == ac {
		delete(s.conns, ac.sessionID)
		// Fail any in-flight execs for this session: their results are unknown.
		for id, ch := range s.pending {
			if strings.HasPrefix(id, ac.sessionID+"/") {
				ch <- protocol.ExecResultBody{ExitCode: -1, Error: protocol.ErrTerminalError, ErrorMsg: "agent disconnected during exec"}
				delete(s.pending, id)
			}
		}
		s.mu.Unlock()
		s.reg.MarkAbsent(ac.sessionID)
		s.audit.Log(audit.Event{Kind: "absent", SessionID: ac.sessionID, Detail: reason})
		log.Printf("agent disconnected: %s (%s)", ac.sessionID, reason)
		return
	}
	s.mu.Unlock()
}

func (s *server) presenceSweeper() {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		for sessionID, last := range s.reg.PresentSessions() {
			if now.Sub(last) > presenceTimeout {
				s.mu.Lock()
				ac := s.conns[sessionID]
				s.mu.Unlock()
				if ac != nil {
					ac.conn.Close() // dropConn performs the absent transition + audit
				} else {
					s.reg.MarkAbsent(sessionID)
					s.audit.Log(audit.Event{Kind: "absent", SessionID: sessionID, Detail: "heartbeat timeout"})
				}
			}
		}
	}
}

func (s *server) deliverResult(execID string, res protocol.ExecResultBody) {
	s.mu.Lock()
	ch, ok := s.pending[execID]
	if ok {
		delete(s.pending, execID)
	}
	s.mu.Unlock()
	if ok {
		ch <- res
	}
}

// exec dispatches one exec to a present agent and waits for the result.
func (s *server) exec(sessionID, command string, timeoutSec int, cwd, client string) (protocol.ExecResultBody, string) {
	sess, ok := s.reg.Get(sessionID)
	if !ok {
		return protocol.ExecResultBody{}, protocol.ErrSessionNotFound
	}
	if sess.Revoked {
		return protocol.ExecResultBody{}, protocol.ErrSessionRevoked
	}
	if !sess.Present {
		return protocol.ExecResultBody{}, protocol.ErrSessionNotPresent
	}
	if s.readOnly {
		if ok, reason := policy.CheckReadOnly(command); !ok {
			s.audit.Log(audit.Event{Kind: "exec_denied", SessionID: sessionID, Client: client, Error: protocol.ErrPolicyDenied, Detail: reason})
			return protocol.ExecResultBody{}, protocol.ErrPolicyDenied
		}
	}
	s.mu.Lock()
	ac := s.conns[sessionID]
	s.mu.Unlock()
	if ac == nil {
		return protocol.ExecResultBody{}, protocol.ErrSessionNotPresent
	}
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	if timeoutSec > maxTimeoutSec {
		timeoutSec = maxTimeoutSec
	}
	execID := sessionID + "/" + randomID()
	ch := make(chan protocol.ExecResultBody, 1)
	s.mu.Lock()
	s.pending[execID] = ch
	s.mu.Unlock()

	req, _ := protocol.EncodeBody(protocol.TypeExecRequest,
		protocol.Envelope{SessionID: sessionID, ExecID: execID},
		protocol.ExecRequestBody{Command: command, TimeoutSec: timeoutSec, Cwd: cwd})
	if err := ac.send(req); err != nil {
		s.mu.Lock()
		delete(s.pending, execID)
		s.mu.Unlock()
		return protocol.ExecResultBody{}, protocol.ErrTerminalError
	}
	start := time.Now()
	timer := time.NewTimer(time.Duration(timeoutSec)*time.Second + 15*time.Second)
	defer timer.Stop()
	select {
	case res := <-ch:
		s.reg.AddExec(sessionID)
		ev := audit.Event{
			Kind: "exec", SessionID: sessionID, ExecID: execID, Client: client,
			ExitCode: &res.ExitCode, DurationMs: res.DurationMs,
			StdoutBytes: len(res.Stdout), StderrBytes: len(res.Stderr),
			TimedOut: res.TimedOut, Truncated: res.Truncated, Error: res.Error,
			KeyFingerprint: sess.KeyFingerprint,
		}
		if s.auditCommand {
			ev.Command = command
		}
		s.audit.Log(ev)
		return res, res.Error
	case <-timer.C:
		s.mu.Lock()
		delete(s.pending, execID)
		s.mu.Unlock()
		s.audit.Log(audit.Event{Kind: "exec", SessionID: sessionID, ExecID: execID, Client: client, Error: protocol.ErrTimeout, DurationMs: time.Since(start).Milliseconds()})
		return protocol.ExecResultBody{TimedOut: true, ExitCode: -1}, protocol.ErrTimeout
	}
}

// revoke marks a session revoked, disconnects it, and persists the state.
func (s *server) revoke(sessionID, client string) (bool, string) {
	sess, ok := s.reg.Get(sessionID)
	if !ok {
		return false, protocol.ErrSessionNotFound
	}
	done, err := s.reg.Revoke(sessionID)
	if err != nil || !done {
		return false, protocol.ErrTerminalError
	}
	s.mu.Lock()
	ac := s.conns[sessionID]
	delete(s.conns, sessionID)
	s.mu.Unlock()
	if ac != nil {
		m, _ := protocol.EncodeBody(protocol.TypeRevoked, protocol.Envelope{SessionID: sessionID}, nil)
		_ = ac.send(m)
		ac.conn.Close()
	}
	s.audit.Log(audit.Event{Kind: "revoke", SessionID: sessionID, Client: client, KeyFingerprint: sess.KeyFingerprint})
	return true, ""
}

func randomID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}
