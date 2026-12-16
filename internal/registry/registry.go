// Package registry is the relay's session registry. Registration and
// revocation state is persisted to a JSON file; presence is a fact of the
// live connection and is kept in memory only (DESIGN §3.2).
package registry

import (
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
)

// Record is the persisted part of a session.
type Record struct {
	SessionID      string    `json:"session_id"`
	Name           string    `json:"name"`
	PublicKey      string    `json:"public_key"` // base64 Ed25519
	KeyFingerprint string    `json:"key_fingerprint"`
	Platform       string    `json:"platform"`
	RegisteredAt   time.Time `json:"registered_at"`
	Revoked        bool      `json:"revoked"`
	RevokedAt      time.Time `json:"revoked_at,omitempty"`
	ExecCount      int64     `json:"exec_count"`
}

// Session is a Record plus live presence state.
type Session struct {
	Record
	Present  bool      `json:"present"`
	LastSeen time.Time `json:"last_seen,omitempty"`
}

// Registry is a concurrency-safe registry with JSON file persistence.
type Registry struct {
	mu      sync.Mutex
	path    string
	records map[string]*Record
	present map[string]time.Time // session_id -> last seen
}

// Load opens the registry at path (an empty/missing file is a fresh registry).
func Load(path string) (*Registry, error) {
	r := &Registry{path: path, records: map[string]*Record{}, present: map[string]time.Time{}}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return r, nil
		}
		return nil, err
	}
	if len(data) == 0 {
		return r, nil
	}
	var file struct {
		Records map[string]*Record `json:"records"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	if file.Records != nil {
		r.records = file.Records
	}
	return r, nil
}

func (r *Registry) saveLocked() error {
	if r.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(struct {
		Records map[string]*Record `json:"records"`
	}{r.records}, "", "  ")
	if err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}

// Upsert inserts or updates a registration record (not the revoked flag of
// an existing record: revocation is sticky in v1, DESIGN §5.3).
func (r *Registry) Upsert(rec Record) (Record, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.records[rec.SessionID]; ok {
		existing.Name = rec.Name
		existing.Platform = rec.Platform
		existing.PublicKey = rec.PublicKey
		existing.KeyFingerprint = rec.KeyFingerprint
		err := r.saveLocked()
		return *existing, err
	}
	cp := rec
	r.records[rec.SessionID] = &cp
	err := r.saveLocked()
	return cp, err
}

// Get returns one session (with presence), if known.
func (r *Registry) Get(sessionID string) (Session, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[sessionID]
	if !ok {
		return Session{}, false
	}
	return r.sessionLocked(rec), true
}

func (r *Registry) sessionLocked(rec *Record) Session {
	s := Session{Record: *rec}
	if t, ok := r.present[rec.SessionID]; ok {
		s.Present = true
		s.LastSeen = t
	}
	return s
}

// List returns all sessions; includeOffline=false returns present ones only.
func (r *Registry) List(includeOffline bool) []Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Session, 0, len(r.records))
	for _, rec := range r.records {
		s := r.sessionLocked(rec)
		if includeOffline || s.Present {
			out = append(out, s)
		}
	}
	return out
}

// MarkPresent records liveness for a session.
func (r *Registry) MarkPresent(sessionID string, t time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.present[sessionID] = t
}

// MarkAbsent drops presence for a session.
func (r *Registry) MarkAbsent(sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.present, sessionID)
}

// PresentSessions returns a snapshot of present session ids and last-seen times.
func (r *Registry) PresentSessions() map[string]time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]time.Time, len(r.present))
	for k, v := range r.present {
		out[k] = v
	}
	return out
}

// Revoke marks a session revoked and persists it. Returns false if unknown.
func (r *Registry) Revoke(sessionID string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.records[sessionID]
	if !ok {
		return false, nil
	}
	rec.Revoked = true
	rec.RevokedAt = time.Now().UTC()
	delete(r.present, sessionID)
	return true, r.saveLocked()
}

// AddExec increments the persisted exec counter.
func (r *Registry) AddExec(sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec, ok := r.records[sessionID]; ok {
		rec.ExecCount++
		_ = r.saveLocked()
	}
}
