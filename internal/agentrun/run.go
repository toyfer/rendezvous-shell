// Package agentrun is the terminal agent: it registers itself with a
// relay, keeps a heartbeat, and executes exec requests in the local shell
// (no pty). It runs as the "agent" subcommand of rdvsh.
package agentrun

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"rendezvous-shell/internal/audit"
	"rendezvous-shell/internal/enroll"
	"rendezvous-shell/internal/policy"
	"rendezvous-shell/internal/protocol"
	"rendezvous-shell/internal/ws"
)

const (
	defaultTimeoutSec = 60
	maxTimeoutSec     = 600
	maxOutputBytes    = 1 << 20 // 1 MiB total stdout+stderr
	maxConcurrentExec = 8
	heartbeatSec      = 30
)

func configDir() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".config")
	}
	dir := filepath.Join(base, "rendezvous-shell")
	if _, err := os.Stat(dir); err != nil {
		// Legacy v1 (mcp-shell-bridge) config dir keeps an existing identity.
		if legacy := filepath.Join(base, "mcp-shell-bridge"); dirExists(legacy) {
			return legacy
		}
	}
	return dir
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// envFirst returns the first non-empty environment variable among names.
func envFirst(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

// Run executes the agent subcommand; args are the arguments after "agent".
func Run(args []string) {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	if len(args) > 0 && args[0] == "fingerprint" {
		dir := configDir()
		if len(args) > 1 {
			dir = args[1]
		}
		id, _, err := enroll.LoadOrCreateIdentity(dir)
		if err != nil {
			log.Fatalf("identity: %v", err)
		}
		fmt.Printf("session_id: %s\nfingerprint: %s\n", enroll.SessionID(id.PublicKey), enroll.Fingerprint(id.PublicKey))
		return
	}

	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	relay := fs.String("relay", envFirst("RDVSH_RELAY_URL", "MSB_RELAY_URL"), "relay WebSocket URL, e.g. wss://rdv.example.com/agent or ws://100.x.y.z:8765/agent")
	token := fs.String("token", envFirst("RDVSH_ENROLL_TOKEN", "MSB_ENROLL_TOKEN"), "enrollment token (or env RDVSH_ENROLL_TOKEN)")
	name := fs.String("name", "", "display name (default: hostname)")
	dir := fs.String("config-dir", configDir(), "config/identity directory")
	readOnly := fs.Bool("read-only", envFirst("RDVSH_READ_ONLY", "MSB_READ_ONLY") == "1", "read-only mode: refuse write-like commands (heuristic, see README)")
	auditCommand := fs.Bool("audit-command", true, "include command strings in the local audit log")
	_ = fs.Parse(args)

	if *relay == "" {
		log.Fatal("-relay or RDVSH_RELAY_URL is required")
	}
	if *name == "" {
		h, _ := os.Hostname()
		*name = h
	}
	id, created, err := enroll.LoadOrCreateIdentity(*dir)
	if err != nil {
		log.Fatalf("identity: %v", err)
	}
	if created {
		log.Printf("generated new Ed25519 identity in %s", *dir)
	}
	log.Printf("session_id=%s fingerprint=%s", enroll.SessionID(id.PublicKey), enroll.Fingerprint(id.PublicKey))

	auditLog, err := audit.New(filepath.Join(*dir, "audit.log"))
	if err != nil {
		log.Fatalf("audit: %v", err)
	}
	defer auditLog.Close()

	a := &agent{
		relay: *relay, token: *token, name: *name, id: id,
		readOnly: *readOnly, auditCommand: *auditCommand, audit: auditLog,
		sem: make(chan struct{}, maxConcurrentExec),
	}
	a.run()
}

type agent struct {
	relay, token, name string
	id                 *enroll.Identity
	readOnly           bool
	auditCommand       bool
	audit              *audit.Logger
	sem                chan struct{}
}

var errFatal = errors.New("fatal: do not reconnect")

func (a *agent) run() {
	backoff := time.Second
	for {
		err := a.session()
		if errors.Is(err, errFatal) {
			log.Printf("stopping: %v", err)
			os.Exit(1)
		}
		if err != nil {
			log.Printf("connection ended: %v; reconnecting in %s", err, backoff)
		}
		jitter := time.Duration(rand.Int63n(int64(backoff / 2)))
		time.Sleep(backoff/2 + jitter)
		backoff *= 2
		if backoff > 60*time.Second {
			backoff = 60 * time.Second
		}
	}
}

// session runs one connection until it drops.
func (a *agent) session() error {
	conn, err := ws.Dial(a.relay, 15*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	hello, _ := protocol.EncodeBody(protocol.TypeHello, protocol.Envelope{}, protocol.HelloBody{
		EnrollmentToken: a.token,
		PublicKey:       base64.StdEncoding.EncodeToString(a.id.PublicKey),
		Name:            a.name,
		Platform:        runtime.GOOS + "/" + runtime.GOARCH,
	})
	if err := send(conn, hello); err != nil {
		return err
	}
	msg, err := recv(conn)
	if err != nil {
		return err
	}
	if msg.Type == protocol.TypeError {
		var eb protocol.ErrorBody
		_ = protocol.DecodeBody(msg, &eb)
		a.audit.Log(audit.Event{Kind: "connection_refused", SessionID: enroll.SessionID(a.id.PublicKey), Error: eb.Code, Detail: eb.Message})
		return fmt.Errorf("%w: relay refused connection: %s: %s", errFatal, eb.Code, eb.Message)
	}
	if msg.Type != protocol.TypeChallenge {
		return fmt.Errorf("unexpected message %q waiting for challenge", msg.Type)
	}
	var ch protocol.ChallengeBody
	if err := protocol.DecodeBody(msg, &ch); err != nil {
		return err
	}
	nonce, err := base64.StdEncoding.DecodeString(ch.Nonce)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(a.id.PrivateKey, nonce)
	auth, _ := protocol.EncodeBody(protocol.TypeAuth, protocol.Envelope{}, protocol.AuthBody{
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
	if err := send(conn, auth); err != nil {
		return err
	}
	msg, err = recv(conn)
	if err != nil {
		return err
	}
	if msg.Type == protocol.TypeError {
		var eb protocol.ErrorBody
		_ = protocol.DecodeBody(msg, &eb)
		return fmt.Errorf("%w: relay refused auth: %s: %s", errFatal, eb.Code, eb.Message)
	}
	if msg.Type != protocol.TypeRegistered {
		return fmt.Errorf("unexpected message %q waiting for registered", msg.Type)
	}
	var reg protocol.RegisteredBody
	_ = protocol.DecodeBody(msg, &reg)
	hb := time.Duration(reg.HeartbeatIntervalSec) * time.Second
	if hb <= 0 {
		hb = heartbeatSec * time.Second
	}
	log.Printf("registered: session_id=%s resumed=%v heartbeat=%s", reg.SessionID, reg.Resumed, hb)
	a.audit.Log(audit.Event{Kind: "registered", SessionID: reg.SessionID, Name: a.name, KeyFingerprint: enroll.Fingerprint(a.id.PublicKey), Detail: fmt.Sprintf("resumed=%v", reg.Resumed)})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		t := time.NewTicker(hb)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m, _ := protocol.EncodeBody(protocol.TypeHeartbeat, protocol.Envelope{SessionID: reg.SessionID}, nil)
				if err := send(conn, m); err != nil {
					return
				}
			}
		}
	}()

	for {
		msg, err := recv(conn)
		if err != nil {
			return err
		}
		switch msg.Type {
		case protocol.TypeExecRequest:
			go a.handleExec(conn, msg)
		case protocol.TypeRevoked:
			a.audit.Log(audit.Event{Kind: "revoked", SessionID: reg.SessionID})
			return fmt.Errorf("%w: session revoked by relay", errFatal)
		default:
			// Heartbeat acks and anything else: ignore.
		}
	}
}

func send(conn *ws.Conn, m protocol.Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return conn.WriteMessage(b)
}

func recv(conn *ws.Conn) (protocol.Message, error) {
	var m protocol.Message
	b, err := conn.ReadMessage()
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return m, err
}

func (a *agent) handleExec(conn *ws.Conn, msg protocol.Message) {
	var req protocol.ExecRequestBody
	_ = protocol.DecodeBody(msg, &req)
	env := protocol.Envelope{SessionID: msg.Envelope.SessionID, ExecID: msg.Envelope.ExecID}

	select {
	case a.sem <- struct{}{}:
		defer func() { <-a.sem }()
	default:
		res, _ := protocol.EncodeBody(protocol.TypeExecResult, env, protocol.ExecResultBody{
			ExitCode: -1, Error: protocol.ErrTooManyExec, ErrorMsg: "too many concurrent execs",
		})
		_ = send(conn, res)
		return
	}

	start := time.Now()
	result := a.execute(req)
	result.DurationMs = time.Since(start).Milliseconds()

	ev := audit.Event{
		Kind: "exec", SessionID: env.SessionID, ExecID: env.ExecID,
		ExitCode: &result.ExitCode, DurationMs: result.DurationMs,
		StdoutBytes: len(result.Stdout), StderrBytes: len(result.Stderr),
		TimedOut: result.TimedOut, Truncated: result.Truncated, Error: result.Error,
	}
	if a.auditCommand {
		ev.Command = req.Command
	}
	a.audit.Log(ev)

	res, _ := protocol.EncodeBody(protocol.TypeExecResult, env, result)
	if err := send(conn, res); err != nil {
		log.Printf("send exec_result %s: %v", env.ExecID, err)
	}
}

// sharedCap enforces one combined byte budget across stdout and stderr.
type sharedCap struct {
	mu        sync.Mutex
	remaining int
	truncated bool
}

// cappedWriter writes into its own buffer while debiting the shared budget;
// bytes beyond the budget are swallowed so the process never blocks.
type cappedWriter struct {
	shared *sharedCap
	buf    bytes.Buffer
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.shared.mu.Lock()
	defer w.shared.mu.Unlock()
	n := len(p)
	if n > w.shared.remaining {
		if w.shared.remaining > 0 {
			w.buf.Write(p[:w.shared.remaining])
		}
		w.shared.remaining = 0
		w.shared.truncated = true
		return n, nil
	}
	w.shared.remaining -= n
	w.buf.Write(p)
	return n, nil
}

func (a *agent) execute(req protocol.ExecRequestBody) protocol.ExecResultBody {
	if a.readOnly {
		if ok, reason := policy.CheckReadOnly(req.Command); !ok {
			return protocol.ExecResultBody{ExitCode: -1, Error: protocol.ErrPolicyDenied, ErrorMsg: "read-only mode: " + reason}
		}
	}
	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = defaultTimeoutSec * time.Second
	}
	if timeout > maxTimeoutSec*time.Second {
		timeout = maxTimeoutSec * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	prog, argv := shellInvocation(req.Command)
	cmd := exec.CommandContext(ctx, prog, argv...)
	configureProcessGroup(cmd) // platform-specific: kill the whole process tree on timeout
	cmd.WaitDelay = 3 * time.Second
	if req.Cwd != "" {
		cmd.Dir = req.Cwd
	}
	shared := &sharedCap{remaining: maxOutputBytes}
	outW := &cappedWriter{shared: shared}
	errW := &cappedWriter{shared: shared}
	cmd.Stdout = outW
	cmd.Stderr = errW

	err := cmd.Run()
	res := protocol.ExecResultBody{ExitCode: 0}
	res.Stdout = outW.buf.String()
	res.Stderr = errW.buf.String()
	res.Truncated = shared.truncated
	if ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = -1
		return res
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
			res.Error = protocol.ErrTerminalError
			res.ErrorMsg = err.Error()
			res.Stderr = err.Error()
		}
	}
	return res
}
