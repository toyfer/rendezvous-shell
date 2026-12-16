// Package audit is an append-only JSON Lines audit log.
package audit

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Event is one audit record. Command is included only when the configured
// policy says so (DESIGN §8.4).
type Event struct {
	Time           string `json:"time"`
	Kind           string `json:"kind"` // register, present, absent, revoke, exec, enroll_denied, ...
	SessionID      string `json:"session_id,omitempty"`
	Name           string `json:"name,omitempty"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	ExecID         string `json:"exec_id,omitempty"`
	Client         string `json:"client,omitempty"`
	Command        string `json:"command,omitempty"`
	ExitCode       *int   `json:"exit_code,omitempty"`
	DurationMs     int64  `json:"duration_ms,omitempty"`
	StdoutBytes    int    `json:"stdout_bytes,omitempty"`
	StderrBytes    int    `json:"stderr_bytes,omitempty"`
	TimedOut       bool   `json:"timed_out,omitempty"`
	Truncated      bool   `json:"truncated,omitempty"`
	Error          string `json:"error,omitempty"`
	Detail         string `json:"detail,omitempty"`
}

// Logger appends events to a file. Safe for concurrent use.
type Logger struct {
	mu sync.Mutex
	f  *os.File
}

// New opens (creating if needed) the audit log at path. If path is empty,
// events are discarded.
func New(path string) (*Logger, error) {
	if path == "" {
		return &Logger{}, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Logger{f: f}, nil
}

// Log appends one event.
func (l *Logger) Log(e Event) {
	if l == nil || l.f == nil {
		return
	}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.f.Write(append(b, '\n'))
}

// Close closes the underlying file.
func (l *Logger) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	return l.f.Close()
}
