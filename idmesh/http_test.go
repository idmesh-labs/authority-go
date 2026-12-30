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

func TestHTTPServerEndToEnd(t *testing.T) {
	svc := newTestService(t)
	app := NewApp(svc)
	srv := httptest.NewServer(app.Handler())
	defer srv.Close()

	do := func(method, path, body string, headers map[string]string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	admin := map[string]string{"X-Admin-Token": "admin", "Content-Type": "application/json"}

	// Health + discovery
	resp := do("GET", "/healthz", "", nil)
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("healthz: %d %q", resp.StatusCode, b)
	}
	resp.Body.Close()
	for _, path := range []string{"/readyz", "/.well-known/identity-node.json", "/.well-known/openid-configuration", "/oauth/jwks.json"} {
		resp := do("GET", path, "", nil)
		if resp.StatusCode != 200 {
			t.Fatalf("%s returned %d", path, resp.StatusCode)
		}
		resp.Body.Close()
	}
	resp = do("GET", "/federation/v1/events", "", nil)
	if resp.StatusCode != 401 {
		t.Fatalf("unauthenticated events returned %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Admin create user + client
	resp = do("POST", "/admin/v1/users", `{"username":"alice","password":"secret12345","display_name":"Alice","email":"alice@example.test"}`, admin)
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("create user: %d %s", resp.StatusCode, b)
	}
	var u map[string]any
	json.NewDecoder(resp.Body).Decode(&u)
	resp.Body.Close()
	if u["fqid"] != "alice@idm:s1.corp" {
		t.Fatalf("unexpected user %+v", u)
	}
	resp = do("POST", "/admin/v1/clients", `{"client_id":"shop","name":"Shop","redirect_uris":["http://shop.local/cb"]}`, admin)
	if resp.StatusCode != 200 {
		t.Fatalf("create client: %d", resp.StatusCode)
	}
	var c clientResponse
	json.NewDecoder(resp.Body).Decode(&c)
	resp.Body.Close()
	if c.ClientSecret == "" {
		t.Fatal("client secret not returned")
	}

	// Authorize → login → consent → code → token → userinfo
	verifier := "verifier-abcdefghijklmnopqrstuvwxyz-0123456789"
	challenge := PKCEChallenge(verifier)
	q := url.Values{
		"client_id": {"shop"}, "redirect_uri": {"http://shop.local/cb"},
		"response_type": {"code"}, "state": {"xyz"}, "code_challenge": {challenge},
		"code_challenge_method": {"S256"}, "scope": {"openid"},
	}
	resp = do("GET", "/oauth/authorize?"+q.Encode(), "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("authorize: %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	idx := strings.Index(string(body), `name="request_id" value="`)
	if idx < 0 {
		t.Fatal("login page lacks request_id")
	}
	requestID := string(body)[idx+len(`name="request_id" value="`):]
	requestID = requestID[:strings.Index(requestID, `"`)]

	form := url.Values{"request_id": {requestID}, "username": {"alice"}, "password": {"secret12345"}}
	resp = do("POST", "/oauth/login", form.Encode(), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(resp.Header.Get("Location"), "/oauth/consent") {
		t.Fatalf("login: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	cookie := resp.Header.Get("Set-Cookie")
	resp.Body.Close()
	sessionCookie := strings.Split(cookie, ";")[0]

	resp = do("GET", "/oauth/consent?request_id="+url.QueryEscape(requestID), "", map[string]string{"Cookie": sessionCookie})
	if resp.StatusCode != 200 {
		t.Fatalf("consent page: %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp = do("POST", "/oauth/consent", url.Values{"request_id": {requestID}, "decision": {"approve"}}.Encode(),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Cookie": sessionCookie})
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("consent submit: %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "xyz" {
		t.Fatalf("bad redirect: %s", loc)
	}

	tokForm := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {"http://shop.local/cb"}, "client_id": {"shop"},
		"code_verifier": {verifier},
	}
	resp = do("POST", "/oauth/token", tokForm.Encode(), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("token: %d %s", resp.StatusCode, b)
	}
	var tr TokenResponse
	json.NewDecoder(resp.Body).Decode(&tr)
	resp.Body.Close()
	if tr.AccessToken == "" || tr.RefreshToken == "" {
		t.Fatal("missing tokens")
	}
	resp = do("GET", "/userinfo", "", map[string]string{"Authorization": "Bearer " + tr.AccessToken})
	if resp.StatusCode != 200 {
		t.Fatalf("userinfo: %d", resp.StatusCode)
	}
	var ui map[string]any
	json.NewDecoder(resp.Body).Decode(&ui)
	resp.Body.Close()
	if ui["sub"] != "alice@idm:s1.corp" {
		t.Fatalf("unexpected userinfo %+v", ui)
	}

	// Refresh rotation
	resp = do("POST", "/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {tr.RefreshToken}, "client_id": {"shop"},
	}.Encode(), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if resp.StatusCode != 200 {
		t.Fatalf("refresh: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Admin peer token + federation endpoints
	resp = do("POST", "/admin/v1/peers/idm:s2.corp/token", "", admin)
	if resp.StatusCode != 200 {
		t.Fatalf("peer token: %d", resp.StatusCode)
	}
	var pt peerTokenResponse
	json.NewDecoder(resp.Body).Decode(&pt)
	resp.Body.Close()
	resp = do("GET", "/federation/v1/events", "", map[string]string{"Authorization": "Bearer " + pt.PeerToken})
	if resp.StatusCode != 200 {
		t.Fatalf("federation events: %d", resp.StatusCode)
	}
	resp.Body.Close()
	resp = do("GET", "/federation/v1/keys", "", map[string]string{"Authorization": "Bearer " + pt.PeerToken})
	if resp.StatusCode != 200 {
		t.Fatalf("federation keys: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestHTTPMagicLinkAndMFA(t *testing.T) {
	svc := newTestService(t)
	// Capture notifications.
	svc.Notifiers = []Notifier{&captureNotifier{}}
	app := NewApp(svc)
	srv := httptest.NewServer(app.Handler())
	defer srv.Close()
	svc.Config.AdvertiseURL = srv.URL

	postAdmin := func(path, body string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewBufferString(body))
		req.Header.Set("X-Admin-Token", "admin")
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	resp := postAdmin("/admin/v1/users", `{"username":"bob","password":"secret12345","email":"bob@example.test"}`)
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("create user: %d %s", resp.StatusCode, b)
	}
	var u map[string]any
	json.NewDecoder(resp.Body).Decode(&u)
	resp.Body.Close()
	resp = postAdmin("/admin/v1/clients", `{"client_id":"app","name":"App","redirect_uris":["http://app.local/cb"]}`)
	cBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("create client: %d %s", resp.StatusCode, cBody)
	}

	verifier := "magic-verifier-abcdefghijklmnopqrstuvwxyz"
	q := url.Values{"client_id": {"app"}, "redirect_uri": {"http://app.local/cb"},
		"response_type": {"code"}, "state": {"s"}, "code_challenge": {PKCEChallenge(verifier)}}
	resp, _ = http.Get(srv.URL + "/oauth/authorize?" + q.Encode())
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	idx := strings.Index(string(body), `<input type="hidden" name="request_id" value="`)
	if idx < 0 {
		t.Fatalf("authorize returned %d: %s", resp.StatusCode, body)
	}
	rid := string(body)[idx+len(`<input type="hidden" name="request_id" value="`):]
	rid = rid[:strings.Index(rid, `"`)]

	resp, _ = http.PostForm(srv.URL+"/oauth/magic", url.Values{"request_id": {rid}, "email": {"bob@example.test"}})
	magicBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	cap := svc.Notifiers[0].(*captureNotifier)
	if len(cap.msgs) != 1 {
		t.Fatalf("expected 1 notification, got %d (magic response: %d %s, rid=%q)", len(cap.msgs), resp.StatusCode, magicBody, rid)
	}
	link := cap.msgs[0].Body[strings.Index(cap.msgs[0].Body, "http"):]
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err = client.Get(parsed.String())
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("magic verify: %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	resp, _ = http.PostForm(srv.URL+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")},
		"redirect_uri": {"http://app.local/cb"}, "client_id": {"app"}, "code_verifier": {verifier},
	})
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("magic token: %d %s", resp.StatusCode, b)
	}
	resp.Body.Close()

	// TOTP enrollment via admin API.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/admin/v1/users/"+u["uid"].(string)+"/mfa", nil)
	req.Header.Set("X-Admin-Token", "admin")
	resp, _ = http.DefaultClient.Do(req)
	var enroll totpEnrollment
	json.NewDecoder(resp.Body).Decode(&enroll)
	resp.Body.Close()
	code, _ := TOTPCode(enroll.Secret, nowUnix())
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/admin/v1/users/"+u["uid"].(string)+"/mfa/verify",
		strings.NewReader("code="+code))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Admin-Token", "admin")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 200 {
		t.Fatalf("confirm mfa: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Outbound peer token sealing + WS stream upgrade.
	resp = postAdmin("/admin/v1/peers", `{"node_id":"idm:s2.corp","url":"http://peer.local"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("add peer: %d", resp.StatusCode)
	}
	resp.Body.Close()
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/admin/v1/peers/idm:s2.corp/outbound-token",
		strings.NewReader("token=idmp_test-outbound-token"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Admin-Token", "admin")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 200 {
		t.Fatalf("outbound token: %d", resp.StatusCode)
	}
	resp.Body.Close()
	sealed, err := svc.Store.PeerOutboundToken("idm:s2.corp")
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := DecryptPeerToken(svc.EncryptionKey, sealed); err != nil || tok != "idmp_test-outbound-token" {
		t.Fatalf("sealed outbound token: %q %v", tok, err)
	}
}

type captureNotifier struct{ msgs []Message }

func (c *captureNotifier) Name() string         { return "capture" }
func (c *captureNotifier) Send(m Message) error { c.msgs = append(c.msgs, m); return nil }
