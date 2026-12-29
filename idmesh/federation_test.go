package idmesh

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEventChainAndSignatures(t *testing.T) {
	svc := newTestService(t)
	e1, err := AppendEvent(svc.Store, svc.Key, svc.Config.NodeID, "user.create", `{"fqid":"alice@idm:s1.corp"}`)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := AppendEvent(svc.Store, svc.Key, svc.Config.NodeID, "user.create", `{"fqid":"bob@idm:s1.corp"}`)
	if err != nil {
		t.Fatal(err)
	}
	if e1.Seq != 1 || e2.Seq != 2 || e2.Prev != e1.Hash {
		t.Fatalf("chain broken: %+v %+v", e1, e2)
	}
	if !VerifyEvent(svc.Key.PublicKey, e1) || !VerifyEvent(svc.Key.PublicKey, e2) {
		t.Fatal("event signature invalid")
	}
	e2.Payload = json.RawMessage(`{"fqid":"mallory@idm:s1.corp"}`)
	if VerifyEvent(svc.Key.PublicKey, e2) {
		t.Fatal("tampered event verified")
	}
	events, err := svc.Store.EventsSince(1, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("events_since: %d %v", len(events), err)
	}
}

func TestPeerTokenAndLink(t *testing.T) {
	svc := newTestService(t)
	tok, err := CreatePeerToken(svc.Store, "idm:s2.corp", []string{"events:read", "links:write"}, 3600)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, "idmp_") {
		t.Fatal("unexpected token prefix")
	}
	if _, err := VerifyPeerToken(svc.Store, tok, "events:write"); err == nil {
		t.Fatal("missing scope accepted")
	}
	if _, err := VerifyPeerToken(svc.Store, tok, "links:write"); err != nil {
		t.Fatal(err)
	}
	if _, err := ProposeLink(svc.Store, svc.Key, svc.Config.NodeID, "idm:s3.corp", AccountLink{
		A: "alice@idm:s1.corp", B: "bob@idm:s2.corp", SigA: "sig",
	}); err == nil {
		t.Fatal("peer not owning a side accepted")
	}
	link, err := ProposeLink(svc.Store, svc.Key, svc.Config.NodeID, "idm:s2.corp", AccountLink{
		A: "alice@idm:s1.corp", B: "bob@idm:s2.corp", SigA: "sig-a",
	})
	if err != nil || link.Status != "pending" {
		t.Fatalf("propose link: %+v %v", link, err)
	}
	links, err := svc.Store.LinksFor("bob@idm:s2.corp")
	if err != nil || len(links) != 1 {
		t.Fatalf("links_for: %d %v", len(links), err)
	}
}

type mockPeerTransport struct {
	responses map[string]PeerResponse
}

func (m mockPeerTransport) Get(u string, h map[string]string) (PeerResponse, error) {
	if r, ok := m.responses[u]; ok {
		return r, nil
	}
	return PeerResponse{Status: 404}, nil
}

func TestPeerEventSyncAndHTTPPush(t *testing.T) {
	svc := newTestService(t)
	peerID := "idm:s2.corp"
	token, err := CreatePeerToken(svc.Store, peerID, []string{"events:read", "events:write"}, 3600)
	if err != nil {
		t.Fatal(err)
	}
	// Produce a signed event on the peer side using the same key for simplicity.
	ev, err := AppendEvent(svc.Store, svc.Key, peerID, "account.link", `{"a":"x"}`)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := json.Marshal(wireEventPage{Events: []WireEvent{{
		Seq: ev.Seq, Prev: ev.Prev, Type: ev.Type, Issuer: ev.Issuer,
		Iat: ev.Iat, Payload: ev.Payload, Sig: ev.Sig,
	}}, Next: ev.Seq})
	base := "http://peer.local"
	tr := mockPeerTransport{responses: map[string]PeerResponse{
		base + "/federation/v1/events?since=0&limit=10": {Status: 200, Body: page},
		base + "/federation/v1/events?since=1&limit=10": {Status: 200, Body: []byte(`{"events":[],"next":1,"has_more":false}`)},
	}}
	if err := svc.Store.UpsertPeer(Peer{NodeID: peerID, URL: base}); err != nil {
		t.Fatal(err)
	}
	n, err := PullPeerEvents(tr, svc.Store, Peer{NodeID: peerID, URL: base}, token, 10)
	if err != nil || n != 1 {
		t.Fatalf("pull: %d %v", n, err)
	}
	// Replaying the same event is idempotent.
	n, err = PullPeerEvents(tr, svc.Store, Peer{NodeID: peerID, URL: base}, token, 10)
	if err != nil || n != 0 {
		t.Fatalf("duplicate pull: %d %v", n, err)
	}
	if count, _ := svc.Store.PeerEventCount(peerID); count != 1 {
		t.Fatalf("expected 1 peer event, got %d", count)
	}

	// HTTP push endpoint on another authority instance.
	app := NewApp(newTestService(t))
	mux := app.Handler()
	pushToken, err := CreatePeerToken(app.Svc.Store, peerID, []string{"events:write"}, 3600)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(WireEvent{
		Seq: 1, Prev: "", Type: "account.link", Issuer: peerID,
		Iat: "2026-01-01T00:00:00Z", Payload: json.RawMessage(`{"a":"x"}`), Sig: ev.Sig,
	})
	req := httptest.NewRequest(http.MethodPost, "/federation/v1/events", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+pushToken)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("HTTP push returned %d: %s", w.Code, w.Body.String())
	}
}

func TestWSStreamEnvelope(t *testing.T) {
	svc := newTestService(t)
	tok, _ := CreatePeerToken(svc.Store, "idm:s2.corp", []string{"events:write"}, 3600)
	hello := `{"v":1,"kind":"hello","from":"idm:s2.corp","peer_token":"` + tok + `","msg_id":"h1"}`
	replies, err := HandleWSText(svc, hello)
	if err != nil || len(replies) != 1 || !strings.Contains(replies[0], svc.Config.NodeID) {
		t.Fatalf("hello: %v %v", replies, err)
	}
	badFrom := `{"v":1,"kind":"hello","from":"idm:s9.corp","peer_token":"` + tok + `","msg_id":"h2"}`
	replies, _ = HandleWSText(svc, badFrom)
	if !strings.Contains(replies[0], `"kind":"error"`) {
		t.Fatalf("expected error reply, got %v", replies)
	}
	replies, _ = HandleWSText(svc, `{"v":1,"kind":"ping"}`)
	if replies[0] != `{"kind":"pong"}` {
		t.Fatalf("ping: %v", replies)
	}
	ev, _ := AppendEvent(svc.Store, svc.Key, "idm:s2.corp", "user.create", `{}`)
	env, _ := json.Marshal(map[string]any{
		"v": 1, "kind": "event", "from": "idm:s2.corp", "peer_token": tok,
		"msg_id": "m1", "event": ev,
	})
	replies, _ = HandleWSText(svc, string(env))
	if !strings.Contains(replies[0], `"kind":"ack"`) {
		t.Fatalf("event: %v", replies)
	}
}

func TestPeerTokenSealing(t *testing.T) {
	svc := newTestService(t)
	sealed, err := EncryptPeerToken(svc.EncryptionKey, "idmp_secret")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := DecryptPeerToken(svc.EncryptionKey, sealed)
	if err != nil || plain != "idmp_secret" {
		t.Fatalf("unseal: %q %v", plain, err)
	}
}
