// Node signing keys: Ed25519, persisted as a base64 file outside the database.
package idmesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// KeyPair is the active signing key of the node.
type KeyPair struct {
	KID        string
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

// LoadOrCreateKey reads the private key from `path`, or generates and stores a
// new one with mode 0600.
func LoadOrCreateKey(path string) (KeyPair, error) {
	if data, err := os.ReadFile(path); err == nil {
		raw, err := base64.StdEncoding.DecodeString(stringsTrim(data))
		if err != nil || len(raw) != ed25519.PrivateKeySize {
			return KeyPair{}, fmt.Errorf("idmesh: invalid key file %s", path)
		}
		priv := ed25519.PrivateKey(raw)
		pub := priv.Public().(ed25519.PublicKey)
		return KeyPair{KID: KeyID(pub), PublicKey: pub, PrivateKey: priv}, nil
	} else if !os.IsNotExist(err) {
		return KeyPair{}, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return KeyPair{}, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(priv)), 0600); err != nil {
		return KeyPair{}, err
	}
	return KeyPair{KID: KeyID(pub), PublicKey: pub, PrivateKey: priv}, nil
}

// KeyID derives a stable key id from the public key.
func KeyID(publicKey ed25519.PublicKey) string {
	sum := sha256.Sum256([]byte(base64.RawURLEncoding.EncodeToString(publicKey)))
	return "k-" + hex.EncodeToString(sum[:])[:12]
}

func stringsTrim(b []byte) string {
	return string(bytes.TrimSpace(b))
}
