// WebSocket push stream and inbound event validation.
package idmesh

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/gorilla/websocket"
)

// WsEnvelope is the wire format of the stream.
type WsEnvelope struct {
	V         int       `json:"v"`
	Kind      string    `json:"kind"`
	From      string    `json:"from"`
	To        string    `json:"to"`
	MsgID     string    `json:"msg_id"`
	PeerToken string    `json:"peer_token"`
	Event     WireEvent `json:"event"`
}

// WireEvent is one event as it travels between peers.
type WireEvent struct {
	Seq     int64           `json:"seq"`
	Prev    string          `json:"prev"`
	Type    string          `json:"type"`
	Issuer  string          `json:"issuer"`
	Iat     string          `json:"iat"`
	Payload json.RawMessage `json:"payload"`
	Sig     string          `json:"sig"`
}

// AcceptPeerEvent checks that the event belongs to the peer namespace and
// enforces the per-issuer hash chain before inserting. Re-sending an already
// stored event is an idempotent success; a conflicting one is an error.
func AcceptPeerEvent(store *Store, peerID string, wire WireEvent) error {
	if wire.Issuer != peerID {
		return errors.New("idmesh: issuer is not this peer")
	}
	payload := string(wire.Payload)
	if payload == "" {
		payload = "{}"
	}
	hash := EventHash(Event{
		Issuer: wire.Issuer, Type: wire.Type, Iat: wire.Iat,
		Payload: json.RawMessage(payload), Prev: wire.Prev,
	})
	previous, err := store.LastPeerEvent(wire.Issuer)
	prevSeq, prevHash := int64(0), ""
	if err == nil {
		prevSeq, prevHash = previous.Seq, previous.Hash
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	if wire.Seq == prevSeq {
		if hash == prevHash {
			return nil
		}
		return fmt.Errorf("idmesh: conflicting event at seq %d", wire.Seq)
	}
	if wire.Seq != prevSeq+1 {
		return fmt.Errorf("idmesh: event sequence gap (got %d, expected %d)", wire.Seq, prevSeq+1)
	}
	if wire.Prev != prevHash {
		return errors.New("idmesh: event chain mismatch")
	}
	return store.InsertPeerEvent(Event{
		Seq: wire.Seq, Issuer: wire.Issuer, Type: wire.Type, Iat: wire.Iat,
		Payload: json.RawMessage(payload), Prev: wire.Prev, Hash: hash, Sig: wire.Sig,
	})
}

// HandleWSText processes one peer message and returns the replies (or an error
// JSON message to send to the peer).
func HandleWSText(svc *Service, text string) ([]string, error) {
	var env WsEnvelope
	if err := json.Unmarshal([]byte(text), &env); err != nil {
		return []string{`{"kind":"error","error":"invalid message"}`}, nil
	}
	switch env.Kind {
	case "hello":
		stored, err := VerifyPeerToken(svc.Store, env.PeerToken, "events:write")
		if err != nil {
			return wsError(err)
		}
		if env.From != stored.PeerID {
			return wsError(errors.New("idmesh: from does not match the peer token"))
		}
		reply, _ := json.Marshal(map[string]string{"kind": "hello", "node_id": svc.Config.NodeID})
		return []string{string(reply)}, nil
	case "event":
		stored, err := VerifyPeerToken(svc.Store, env.PeerToken, "events:write")
		if err != nil {
			return wsError(err)
		}
		if err := AcceptPeerEvent(svc.Store, stored.PeerID, env.Event); err != nil {
			return wsError(err)
		}
		reply, _ := json.Marshal(map[string]any{"kind": "ack", "msg_id": env.MsgID, "seq": env.Event.Seq})
		return []string{string(reply)}, nil
	case "ping":
		return []string{`{"kind":"pong"}`}, nil
	default:
		return wsError(fmt.Errorf("idmesh: unknown message kind %q", env.Kind))
	}
}

func wsError(err error) ([]string, error) {
	b, _ := json.Marshal(map[string]string{"kind": "error", "error": err.Error()})
	return []string{string(b)}, nil
}

// WebSocketUpgrader upgrades the federation stream endpoint.
var WebSocketUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

// ServeWSStream handles one WebSocket connection on /federation/v1/stream.
func ServeWSStream(svc *Service, w http.ResponseWriter, r *http.Request) {
	conn, err := WebSocketUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	for {
		typ, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if typ != websocket.TextMessage {
			continue
		}
		replies, _ := HandleWSText(svc, string(data))
		for _, reply := range replies {
			if err := conn.WriteMessage(websocket.TextMessage, []byte(reply)); err != nil {
				return
			}
		}
	}
}
