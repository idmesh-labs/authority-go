// Outbound synchronization: pull peer event logs over HTTP, push over WebSocket,
// and run the periodic worker.
package idmesh

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// PeerResponse is a transport-neutral peer HTTP response.
type PeerResponse struct {
	Status int
	Body   []byte
}

// PeerTransport is the outbound HTTP seam (mockable in tests).
type PeerTransport interface {
	Get(url string, headers map[string]string) (PeerResponse, error)
}

// NetPeerTransport talks to peers with net/http.
type NetPeerTransport struct {
	Client *http.Client
}

// Get performs a GET request against a peer.
func (t NetPeerTransport) Get(url string, headers map[string]string) (PeerResponse, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return PeerResponse{}, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return PeerResponse{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	return PeerResponse{Status: resp.StatusCode, Body: body}, err
}

type wireEventPage struct {
	Events  []WireEvent `json:"events"`
	Next    int64       `json:"next"`
	HasMore bool        `json:"has_more"`
}

// PullPeerEvents fetches events after the last stored one and verifies each.
func PullPeerEvents(tr PeerTransport, store *Store, peer Peer, token string, limit int) (int, error) {
	last, err := store.LastPeerEvent(peer.NodeID)
	lastSeq := int64(0)
	if err == nil {
		lastSeq = last.Seq
	} else if !errors.Is(err, ErrNotFound) {
		return 0, err
	}
	url := fmt.Sprintf("%s/federation/v1/events?since=%d&limit=%d", strings.TrimRight(peer.URL, "/"), lastSeq, limit)
	resp, err := tr.Get(url, map[string]string{
		"Authorization": "Bearer " + token,
		"Accept":        "application/json",
	})
	if err != nil {
		return 0, err
	}
	if resp.Status != http.StatusOK {
		return 0, fmt.Errorf("idmesh: peer %s returned HTTP %d", peer.NodeID, resp.Status)
	}
	var page wireEventPage
	if err := json.Unmarshal(resp.Body, &page); err != nil {
		return 0, err
	}
	count := 0
	for _, ev := range page.Events {
		if err := AcceptPeerEvent(store, peer.NodeID, ev); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// EncryptPeerToken seals an outbound peer token with the node encryption key.
func EncryptPeerToken(enc EncryptionKeyPair, token string) (string, error) {
	return JWEEncrypt(enc.PublicKey, []byte(token))
}

// DecryptPeerToken opens a stored outbound peer token.
func DecryptPeerToken(enc EncryptionKeyPair, stored string) (string, error) {
	plain, err := JWEDecrypt(enc.PrivateKey, stored)
	return string(plain), err
}

// SyncOnce pulls from every peer that allows pull and has an outbound token.
// Failures of one peer do not stop the others.
func SyncOnce(tr PeerTransport, store *Store, enc EncryptionKeyPair) (int, error) {
	peers, err := store.ListPeers()
	if err != nil {
		return 0, err
	}
	total := 0
	for _, peer := range peers {
		if peer.SyncMode == "push" {
			continue
		}
		stored, err := store.PeerOutboundToken(peer.NodeID)
		if err != nil {
			continue
		}
		token, err := DecryptPeerToken(enc, stored)
		if err != nil {
			continue
		}
		pulled, err := PullPeerEvents(tr, store, peer, token, 100)
		if err != nil {
			continue
		}
		total += pulled
	}
	return total, nil
}

// WsStreamURL converts a peer base URL into its WebSocket stream URL.
func WsStreamURL(peerURL string) string {
	base := strings.TrimRight(peerURL, "/")
	switch {
	case strings.HasPrefix(base, "https://"):
		base = "wss://" + base[8:]
	case strings.HasPrefix(base, "http://"):
		base = "ws://" + base[7:]
	}
	return base + "/federation/v1/stream"
}

func pushEnvelope(from, peerToken, msgID string, e Event) ([]byte, error) {
	return json.Marshal(map[string]any{
		"v": 1, "kind": "event", "from": from, "msg_id": msgID,
		"peer_token": peerToken, "event": e,
	})
}

// PushPeerEvents dials a peer and pushes events, waiting for one ack per event.
func PushPeerEvents(peer Peer, token, nodeID string, events []Event) (int, error) {
	conn, _, err := websocket.DefaultDialer.Dial(WsStreamURL(peer.URL), nil)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	hello, _ := json.Marshal(map[string]any{
		"v": 1, "kind": "hello", "from": nodeID, "peer_token": token,
		"msg_id": fmt.Sprintf("hello-%d", time.Now().Unix()),
	})
	if err := conn.WriteMessage(websocket.TextMessage, hello); err != nil {
		return 0, err
	}
	_, reply, err := conn.ReadMessage()
	if err != nil || !strings.Contains(string(reply), `"kind":"hello"`) {
		return 0, errors.New("idmesh: peer did not accept the hello")
	}
	acked := 0
	for _, e := range events {
		env, err := pushEnvelope(nodeID, token, fmt.Sprintf("evt-%d", e.Seq), e)
		if err != nil {
			return acked, err
		}
		if err := conn.WriteMessage(websocket.TextMessage, env); err != nil {
			return acked, err
		}
		_, reply, err := conn.ReadMessage()
		if err != nil || !strings.Contains(string(reply), `"kind":"ack"`) {
			break
		}
		acked++
	}
	return acked, nil
}

// PushOnce pushes new local events to every peer that allows push and has a
// sealed outbound token. The cursor advances only over acknowledged events.
func PushOnce(store *Store, enc EncryptionKeyPair, nodeID string) (int, error) {
	peers, err := store.ListPeers()
	if err != nil {
		return 0, err
	}
	total := 0
	for _, peer := range peers {
		if peer.SyncMode == "pull" {
			continue
		}
		stored, err := store.PeerOutboundToken(peer.NodeID)
		if err != nil {
			continue
		}
		token, err := DecryptPeerToken(enc, stored)
		if err != nil {
			continue
		}
		cursor, err := store.PeerPushCursor(peer.NodeID)
		if err != nil {
			continue
		}
		events, err := store.EventsSince(cursor, 50)
		if err != nil || len(events) == 0 {
			continue
		}
		sent, err := PushPeerEvents(peer, token, nodeID, events)
		if err != nil || sent == 0 {
			continue
		}
		if err := store.SetPeerPushCursor(peer.NodeID, events[sent-1].Seq); err != nil {
			return total, err
		}
		total += sent
	}
	return total, nil
}

// StartSyncWorker runs one pull and one push round every interval in a
// background goroutine with its own database connection.
func StartSyncWorker(dbPath string, enc EncryptionKeyPair, nodeID string, intervalSeconds int64) {
	if intervalSeconds <= 0 {
		return
	}
	go func() {
		store, err := OpenStore(dbPath)
		if err != nil {
			log.Printf("idmesh sync: %v", err)
			return
		}
		defer store.Close()
		ticker := time.NewTicker(time.Duration(intervalSeconds) * time.Second)
		defer ticker.Stop()
		tr := NetPeerTransport{}
		for range ticker.C {
			pulled, err := SyncOnce(tr, store, enc)
			if err != nil {
				log.Printf("idmesh sync: %v", err)
				pulled = 0
			}
			pushed, err := PushOnce(store, enc, nodeID)
			if err != nil {
				log.Printf("idmesh sync: %v", err)
				pushed = 0
			}
			if pulled > 0 || pushed > 0 {
				log.Printf("idmesh sync: pulled %d, pushed %d events", pulled, pushed)
			}
		}
	}()
}
