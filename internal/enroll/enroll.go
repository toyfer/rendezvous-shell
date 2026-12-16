// Package enroll holds terminal identity helpers: Ed25519 key handling,
// fingerprints (pinning) and deterministic session id derivation.
package enroll

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Fingerprint returns an SSH-style SHA256 fingerprint of a public key.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "SHA256:" + base64.StdEncoding.EncodeToString(sum[:])
}

// SessionID derives the stable session id from the public key. The same key
// always maps to the same session id, which is what lets a reconnecting
// agent resume its previous session (DESIGN §4.4).
func SessionID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sess-" + hex.EncodeToString(sum[:8])
}

// Identity is an agent's persisted key pair.
type Identity struct {
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

type identityFile struct {
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

// LoadOrCreateIdentity loads the identity from dir/identity.json, generating
// and persisting a new Ed25519 key pair (0600) on first use.
func LoadOrCreateIdentity(dir string) (*Identity, bool, error) {
	path := filepath.Join(dir, "identity.json")
	data, err := os.ReadFile(path)
	if err == nil {
		var f identityFile
		if err := json.Unmarshal(data, &f); err != nil {
			return nil, false, err
		}
		pub, err := base64.StdEncoding.DecodeString(f.PublicKey)
		if err != nil {
			return nil, false, fmt.Errorf("decode public key: %w", err)
		}
		priv, err := base64.StdEncoding.DecodeString(f.PrivateKey)
		if err != nil {
			return nil, false, fmt.Errorf("decode private key: %w", err)
		}
		if len(priv) != ed25519.PrivateKeySize {
			return nil, false, fmt.Errorf("bad private key size %d", len(priv))
		}
		return &Identity{PublicKey: ed25519.PublicKey(pub), PrivateKey: ed25519.PrivateKey(priv)}, false, nil
	}
	if !os.IsNotExist(err) {
		return nil, false, err
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	content := fmt.Sprintf("{\n  \"public_key\": %q,\n  \"private_key\": %q\n}\n",
		base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return nil, false, err
	}
	return &Identity{PublicKey: pub, PrivateKey: priv}, true, nil
}
