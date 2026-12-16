// Package protocol defines the wire messages between agent, relay and front.
//
// Every message is split into an Envelope (routing metadata that the relay
// is allowed to read: destination, kind, exec correlation id) and a Body
// (the payload the relay does not interpret). This split is the insertion
// point for future end-to-end encryption of the Body (DESIGN §6.1): in v1
// the Body is plaintext JSON protected only by the transport.
package protocol

import "encoding/json"

// Envelope is the relay-visible routing header of a message.
type Envelope struct {
	Kind      string `json:"kind"`                 // message kind, mirrors Message.Type
	SessionID string `json:"session_id,omitempty"` // destination/source session
	ExecID    string `json:"exec_id,omitempty"`    // correlation id for exec request/result
}

// Message is the single wire unit used on the agent<->relay WebSocket.
type Message struct {
	Type     string          `json:"type"`
	Envelope Envelope        `json:"envelope"`
	Body     json.RawMessage `json:"body,omitempty"`
}

// Message types.
const (
	TypeHello       = "hello"        // agent -> relay: first message on a new connection
	TypeChallenge   = "challenge"    // relay -> agent: nonce to sign
	TypeAuth        = "auth"         // agent -> relay: signature over the nonce
	TypeRegistered  = "registered"   // relay -> agent: registration/resume accepted
	TypeError       = "error"        // relay -> agent: fatal connection error (see ErrorBody.Code)
	TypeHeartbeat   = "heartbeat"    // agent -> relay
	TypeExecRequest = "exec_request" // relay -> agent (Envelope carries session_id + exec_id)
	TypeExecResult  = "exec_result"  // agent -> relay (Envelope carries session_id + exec_id)
	TypeRevoked     = "revoked"      // relay -> agent: this session has been revoked; connection closes
)

// Error codes distinguished by the protocol (DESIGN §4.3).
const (
	ErrSessionNotPresent = "session_not_present"
	ErrSessionRevoked    = "session_revoked"
	ErrSessionNotFound   = "session_not_found"
	ErrTimeout           = "timeout"
	ErrOutputTooLarge    = "output_too_large"
	ErrPolicyDenied      = "policy_denied"
	ErrTerminalError     = "terminal_error"
	ErrEnrollmentDenied  = "enrollment_denied"
	ErrTooManyExec       = "too_many_concurrent_exec"
)

// HelloBody is sent by the agent as the first message on a connection.
type HelloBody struct {
	EnrollmentToken string `json:"enrollment_token,omitempty"` // required only for first registration
	PublicKey       string `json:"public_key"`                 // base64 Ed25519 public key
	Name            string `json:"name,omitempty"`
	Platform        string `json:"platform"` // e.g. "linux/arm64"
}

// ChallengeBody carries the nonce the agent must sign to prove key possession.
type ChallengeBody struct {
	Nonce string `json:"nonce"` // base64 random bytes
}

// AuthBody carries the Ed25519 signature over the raw nonce bytes.
type AuthBody struct {
	Signature string `json:"signature"` // base64
}

// RegisteredBody confirms registration or resume.
type RegisteredBody struct {
	SessionID            string `json:"session_id"`
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
	Resumed              bool   `json:"resumed"`
}

// ErrorBody is a fatal connection-level error.
type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ExecRequestBody is the Body of an exec_request message.
type ExecRequestBody struct {
	Command    string `json:"command"`
	TimeoutSec int    `json:"timeout_sec,omitempty"`
	Cwd        string `json:"cwd,omitempty"`
}

// ExecResultBody is the Body of an exec_result message.
type ExecResultBody struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	TimedOut   bool   `json:"timed_out"`
	Truncated  bool   `json:"truncated"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"` // protocol error code, if execution itself failed
	ErrorMsg   string `json:"error_message,omitempty"`
}

// EncodeBody marshals v into a Message with the given type/envelope.
func EncodeBody(msgType string, env Envelope, v any) (Message, error) {
	env.Kind = msgType
	m := Message{Type: msgType, Envelope: env}
	if v != nil {
		b, err := json.Marshal(v)
		if err != nil {
			return m, err
		}
		m.Body = b
	}
	return m, nil
}

// DecodeBody unmarshals the Body of m into v.
func DecodeBody(m Message, v any) error {
	if len(m.Body) == 0 {
		return nil
	}
	return json.Unmarshal(m.Body, v)
}
