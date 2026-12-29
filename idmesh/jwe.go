// End-to-end content encryption between peers:
// X25519 key agreement + HKDF-SHA256 + AES-256-GCM.
//
// Wire format (one string, base64url segments):
//
//	idm1.<ephemeral public key>.<nonce>.<ciphertext + tag>
package idmesh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	jwePrefix = "idm1"
	jweInfo   = "idmesh-jwe-v1"
)

// EncryptionKeyPair is the node's X25519 key for peer-to-peer encryption.
type EncryptionKeyPair struct {
	PublicKey  []byte
	PrivateKey []byte
}

// GenerateEncryptionKey creates a fresh X25519 key pair.
func GenerateEncryptionKey() (EncryptionKeyPair, error) {
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return EncryptionKeyPair{}, err
	}
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return EncryptionKeyPair{}, err
	}
	return EncryptionKeyPair{PublicKey: pub, PrivateKey: priv}, nil
}

// LoadOrCreateEncryptionKey reads the private key from `path` or creates it.
func LoadOrCreateEncryptionKey(path string) (EncryptionKeyPair, error) {
	if data, err := os.ReadFile(path); err == nil {
		raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(data)))
		if err != nil || len(raw) != 32 {
			return EncryptionKeyPair{}, fmt.Errorf("idmesh: invalid encryption key file %s", path)
		}
		pub, err := curve25519.X25519(raw, curve25519.Basepoint)
		if err != nil {
			return EncryptionKeyPair{}, err
		}
		return EncryptionKeyPair{PublicKey: pub, PrivateKey: raw}, nil
	} else if !os.IsNotExist(err) {
		return EncryptionKeyPair{}, err
	}
	pair, err := GenerateEncryptionKey()
	if err != nil {
		return EncryptionKeyPair{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return EncryptionKeyPair{}, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(pair.PrivateKey)), 0600); err != nil {
		return EncryptionKeyPair{}, err
	}
	return pair, nil
}

func jweKey(shared, salt []byte) ([]byte, error) {
	key := make([]byte, 32)
	r := hkdf.New(sha256.New, shared, salt, []byte(jweInfo))
	if _, err := r.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

// JWEEncrypt encrypts plaintext for a recipient's X25519 public key.
func JWEEncrypt(recipientPublic, plaintext []byte) (string, error) {
	if len(recipientPublic) != 32 {
		return "", errors.New("idmesh: invalid recipient encryption key")
	}
	ephPriv := make([]byte, 32)
	if _, err := rand.Read(ephPriv); err != nil {
		return "", err
	}
	ephPub, err := curve25519.X25519(ephPriv, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	shared, err := curve25519.X25519(ephPriv, recipientPublic)
	if err != nil {
		return "", err
	}
	key, err := jweKey(shared, ephPub)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	return strings.Join([]string{
		jwePrefix,
		base64.RawURLEncoding.EncodeToString(ephPub),
		base64.RawURLEncoding.EncodeToString(nonce),
		base64.RawURLEncoding.EncodeToString(sealed),
	}, "."), nil
}

// JWEDecrypt decrypts a payload with the recipient's private key.
func JWEDecrypt(privateKey []byte, payload string) ([]byte, error) {
	parts := strings.Split(payload, ".")
	if len(parts) != 4 || parts[0] != jwePrefix {
		return nil, errors.New("idmesh: malformed JWE")
	}
	ephPub, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("idmesh: malformed JWE")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("idmesh: malformed JWE")
	}
	sealed, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return nil, errors.New("idmesh: malformed JWE")
	}
	if len(ephPub) != 32 || len(nonce) != 12 {
		return nil, errors.New("idmesh: malformed JWE")
	}
	shared, err := curve25519.X25519(privateKey, ephPub)
	if err != nil {
		return nil, err
	}
	key, err := jweKey(shared, ephPub)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, sealed, nil)
}
