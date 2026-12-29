// Federation log and peer credentials.
package idmesh

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// EventHashInput is the canonical string covered by the hash and signature.
func EventHashInput(e Event) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s", e.Issuer, e.Type, e.Iat, string(e.Payload), e.Prev)
}

// EventHash computes the SHA-256 hex hash of an event's canonical input.
func EventHash(e Event) string {
	sum := sha256.Sum256([]byte(EventHashInput(e)))
	return hex.EncodeToString(sum[:])
}

// AppendEvent adds a signed event to this node's hash-chained log.
func AppendEvent(store *Store, key KeyPair, issuer, typ, payload string) (Event, error) {
	prev, err := store.LastEvent()
	prevHash := ""
	if err == nil {
		prevHash = prev.Hash
	} else if !errors.Is(err, ErrNotFound) {
		return Event{}, err
	}
	e := Event{
		Issuer:  issuer,
		Type:    typ,
		Iat:     time.Now().UTC().Format(time.RFC3339),
		Payload: json.RawMessage(payload),
		Prev:    prevHash,
	}
	e.Hash = EventHash(e)
	e.Sig = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key.PrivateKey, []byte(e.Hash)))
	return store.InsertEvent(e)
}

// VerifyEvent checks the hash chain input and the Ed25519 signature of an
// event against a peer's public key.
func VerifyEvent(publicKey ed25519.PublicKey, e Event) bool {
	if EventHash(e) != e.Hash {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(e.Sig)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(publicKey, []byte(e.Hash), sig)
}

// CreatePeerToken issues a scoped credential for a peer and returns the
// plaintext once; only its hash is stored.
func CreatePeerToken(store *Store, peerID string, scopes []string, ttlSeconds int64) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := "idmp_" + base64.RawURLEncoding.EncodeToString(buf)
	err := store.CreatePeerToken(PeerToken{
		TokenHash: HashToken(token), PeerID: peerID, Scopes: scopes,
		ExpiresAt: time.Now().Unix() + ttlSeconds,
	})
	return token, err
}

// VerifyPeerToken checks a peer credential and its required scope.
func VerifyPeerToken(store *Store, token, requiredScope string) (PeerToken, error) {
	stored, err := store.FindPeerToken(HashToken(token))
	if err != nil {
		return PeerToken{}, err
	}
	if stored.Revoked {
		return PeerToken{}, errors.New("idmesh: peer token revoked")
	}
	if stored.ExpiresAt < time.Now().Unix() {
		return PeerToken{}, errors.New("idmesh: peer token expired")
	}
	if requiredScope != "" {
		ok := false
		for _, s := range stored.Scopes {
			if s == requiredScope {
				ok = true
				break
			}
		}
		if !ok {
			return PeerToken{}, fmt.Errorf("idmesh: peer token lacks scope %s", requiredScope)
		}
	}
	return stored, nil
}

// ProposeLink validates and stores a link proposed by an authenticated peer,
// then records it in the event log. The peer must own one side of the link.
func ProposeLink(store *Store, key KeyPair, issuer, peerID string, link AccountLink) (AccountLink, error) {
	if link.A == "" || link.B == "" {
		return AccountLink{}, errors.New("idmesh: link sides are required")
	}
	if link.A == link.B {
		return AccountLink{}, errors.New("idmesh: cannot link an account to itself")
	}
	aOwner := link.A[strings.LastIndex(link.A, "@")+1:]
	bOwner := link.B[strings.LastIndex(link.B, "@")+1:]
	if peerID != aOwner && peerID != bOwner {
		return AccountLink{}, fmt.Errorf("idmesh: peer %s does not own a side of the link", peerID)
	}
	if link.SigA == "" {
		return AccountLink{}, errors.New("idmesh: sig_a is required")
	}
	stored := link
	if stored.Iat == "" {
		stored.Iat = time.Now().UTC().Format(time.RFC3339)
	}
	if stored.SigB != "" {
		stored.Status = "active"
	} else {
		stored.Status = "pending"
	}
	if err := store.UpsertLink(stored); err != nil {
		return AccountLink{}, err
	}
	payload, err := json.Marshal(struct {
		A      string `json:"a"`
		B      string `json:"b"`
		Status string `json:"status"`
	}{stored.A, stored.B, stored.Status})
	if err != nil {
		return AccountLink{}, err
	}
	if _, err := AppendEvent(store, key, issuer, "account.link", string(payload)); err != nil {
		return AccountLink{}, err
	}
	return stored, nil
}
