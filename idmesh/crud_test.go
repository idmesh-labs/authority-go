package idmesh

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAdminCRUDAndPasswordReset(t *testing.T) {
	svc := newTestService(t)
	svc.Notifiers = []Notifier{&captureNotifier{}}
	app := NewApp(svc)
	srv := httptest.NewServer(app.Handler())
	defer srv.Close()
	svc.Config.AdvertiseURL = srv.URL

	req := func(method, path, body string) *http.Response {
		t.Helper()
		r, err := http.NewRequest(method, srv.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-Admin-Token", "admin")
		r.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Create user
	resp := req("POST", "/admin/v1/users", `{"username":"alice","password":"secret12345","display_name":"Alice","email":"alice@example.test"}`)
	var u map[string]any
	json.NewDecoder(resp.Body).Decode(&u)
	resp.Body.Close()
	uid := u["uid"].(string)

	// Read + Update + Delete user
	resp = req("GET", "/admin/v1/users/"+uid, "")
	if resp.StatusCode != 200 {
		t.Fatalf("get user: %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp = req("PATCH", "/admin/v1/users/"+uid, `{"display_name":"Alice B","email":"b@example.test","status":"active"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("patch user: %d", resp.StatusCode)
	}
	var updated map[string]any
	json.NewDecoder(resp.Body).Decode(&updated)
	resp.Body.Close()
	if updated["display_name"] != "Alice B" {
		t.Fatalf("patch did not update: %+v", updated)
	}

	// Generate a temporary password and authenticate with it.
	resp = req("POST", "/admin/v1/users/"+uid+"/password", `{"mode":"generate"}`)
	var gen map[string]string
	json.NewDecoder(resp.Body).Decode(&gen)
	resp.Body.Close()
	if len(gen["password"]) < 12 {
		t.Fatalf("generated password too short: %q", gen["password"])
	}
	if _, err := svc.Authenticate("alice", gen["password"], ""); err != nil {
		t.Fatalf("generated password rejected: %v", err)
	}

	// Email reset link then consume it at the form endpoint.
	resp = req("POST", "/admin/v1/users/"+uid+"/password", `{"mode":"reset_link"}`)
	var sent map[string]bool
	json.NewDecoder(resp.Body).Decode(&sent)
	resp.Body.Close()
	if !sent["sent"] {
		t.Fatal("reset link not sent")
	}
	cap := svc.Notifiers[0].(*captureNotifier)
	body := cap.msgs[len(cap.msgs)-1].Body
	link := body[strings.Index(body, srv.URL):]
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	resetTok := parsed.Query().Get("token")
	if resetTok == "" {
		t.Fatal("no token in reset link")
	}
	resp, err = http.PostForm(srv.URL+"/oauth/password-reset", map[string][]string{
		"token": {resetTok}, "password": {"brand-new-password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(rb), "Password updated") {
		t.Fatalf("reset failed: %s", rb)
	}
	if _, err := svc.Authenticate("alice", "brand-new-password", ""); err != nil {
		t.Fatalf("new password rejected: %v", err)
	}
	// Reuse fails.
	resp, _ = http.PostForm(srv.URL+"/oauth/password-reset", map[string][]string{
		"token": {resetTok}, "password": {"another-password"},
	})
	rb, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(rb), "Password updated") {
		t.Fatal("reset token reused")
	}

	// Clients CRUD
	resp = req("POST", "/admin/v1/clients", `{"client_id":"shop","name":"Shop","redirect_uris":["http://shop.local/cb"]}`)
	resp.Body.Close()
	resp = req("GET", "/admin/v1/clients/shop", "")
	if resp.StatusCode != 200 {
		t.Fatalf("get client: %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp = req("PATCH", "/admin/v1/clients/shop", `{"name":"Shop 2","redirect_uris":["http://shop.local/cb"],"scopes":["openid"]}`)
	if resp.StatusCode != 200 {
		t.Fatalf("patch client: %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp = req("DELETE", "/admin/v1/clients/shop", "")
	if resp.StatusCode != 200 {
		t.Fatalf("delete client: %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp = req("GET", "/admin/v1/clients/shop", "")
	if resp.StatusCode != 404 {
		t.Fatalf("deleted client still exists: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Peers CRUD
	resp = req("POST", "/admin/v1/peers", `{"node_id":"idm:s2.corp","url":"http://peer.local"}`)
	resp.Body.Close()
	resp = req("GET", "/admin/v1/peers/idm:s2.corp", "")
	if resp.StatusCode != 200 {
		t.Fatalf("get peer: %d", resp.StatusCode)
	}
	var p peerDetailResponse
	json.NewDecoder(resp.Body).Decode(&p)
	resp.Body.Close()
	if p.HasToken {
		t.Fatal("unexpected outbound token")
	}
	resp = req("PATCH", "/admin/v1/peers/idm:s2.corp", `{"url":"http://peer2.local","trust":"limited","sync_mode":"pull"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("patch peer: %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp = req("DELETE", "/admin/v1/peers/idm:s2.corp", "")
	if resp.StatusCode != 200 {
		t.Fatalf("delete peer: %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp = req("GET", "/admin/v1/peers/idm:s2.corp", "")
	if resp.StatusCode != 404 {
		t.Fatalf("deleted peer still exists: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Delete user
	resp = req("DELETE", "/admin/v1/users/"+uid, "")
	if resp.StatusCode != 200 {
		t.Fatalf("delete user: %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp = req("GET", "/admin/v1/users/"+uid, "")
	if resp.StatusCode != 404 {
		t.Fatalf("deleted user still exists: %d", resp.StatusCode)
	}
	resp.Body.Close()
}
