package idmesh

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestWebSocketStreamUpgrade(t *testing.T) {
	svc := newTestService(t)
	tok, err := CreatePeerToken(svc.Store, "idm:s2.corp", []string{"events:write"}, 3600)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ServeWSStream(svc, w, r)
	}))
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	hello, _ := json.Marshal(map[string]any{
		"v": 1, "kind": "hello", "from": "idm:s2.corp", "peer_token": tok, "msg_id": "h1",
	})
	if err := conn.WriteMessage(websocket.TextMessage, hello); err != nil {
		t.Fatal(err)
	}
	_, reply, err := conn.ReadMessage()
	if err != nil || !strings.Contains(string(reply), `"kind":"hello"`) {
		t.Fatalf("hello reply: %q %v", reply, err)
	}
	ev, err := AppendEvent(svc.Store, svc.Key, "idm:s2.corp", "user.create", `{}`)
	if err != nil {
		t.Fatal(err)
	}
	env, _ := json.Marshal(map[string]any{
		"v": 1, "kind": "event", "from": "idm:s2.corp", "peer_token": tok,
		"msg_id": "e1", "event": ev,
	})
	if err := conn.WriteMessage(websocket.TextMessage, env); err != nil {
		t.Fatal(err)
	}
	_, reply, err = conn.ReadMessage()
	if err != nil || !strings.Contains(string(reply), `"kind":"ack"`) {
		t.Fatalf("ack reply: %q %v", reply, err)
	}
	if n, err := svc.Store.PeerEventCount("idm:s2.corp"); err != nil || n != 1 {
		t.Fatalf("peer event count: %d %v", n, err)
	}
}

func TestPushPeerEventsAndSyncOnce(t *testing.T) {
	svc := newTestService(t)
	peerID := "idm:s2.corp"
	// Stand up a peer authority with the same key material so signatures verify.
	peerSvc := newTestService(t)
	peerSvc.Key = svc.Key
	peerSvc.EncryptionKey = svc.EncryptionKey
	peerSvc.Config.NodeID = peerID
	sealedToken, _ := CreatePeerToken(peerSvc.Store, "idm:s1.corp", []string{"events:read", "events:write"}, 3600)
	peerApp := NewApp(peerSvc)
	peerSrv := httptest.NewServer(peerApp.Handler())
	defer peerSrv.Close()
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ServeWSStream(peerSvc, w, r)
	}))
	defer wsSrv.Close()

	// peer URL must point at the HTTP server; WS dialer derives ws:// URL from it.
	if _, err := AppendEvent(svc.Store, svc.Key, svc.Config.NodeID, "user.create", `{}`); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.UpsertPeer(Peer{NodeID: peerID, URL: peerSrv.URL, SyncMode: "both"}); err != nil {
		t.Fatal(err)
	}
	// Seal the token with the service's encryption key and store it.
	encTok, err := EncryptPeerToken(svc.EncryptionKey, sealedToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetPeerOutboundToken(peerID, encTok); err != nil {
		t.Fatal(err)
	}
	// Point the WS dialer at the WS server by overriding the peer URL for PushOnce.
	// The peer's HTTP events endpoint is on peerSrv; both use the same service so
	// we can test PushPeerEvents directly against wsSrv.
	evs, err := svc.Store.EventsSince(0, 50)
	if err != nil || len(evs) == 0 {
		t.Fatalf("events: %d %v", len(evs), err)
	}
	acked, err := PushPeerEvents(Peer{NodeID: peerID, URL: wsSrv.URL}, sealedToken, svc.Config.NodeID, evs)
	if err != nil || acked != len(evs) {
		t.Fatalf("push: %d %v", acked, err)
	}
	if n, err := peerSvc.Store.PeerEventCount(svc.Config.NodeID); err != nil || n != 1 {
		t.Fatalf("peer received events: %d %v", n, err)
	}
}
