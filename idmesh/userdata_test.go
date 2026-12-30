package idmesh

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func adminName(m map[string]any) any {
	if add, ok := m["additional"].(map[string]any); ok {
		return add["name"]
	}
	return nil
}

type testUserDataPlugin struct {
	calls []UserDataSurface
}

func (p *testUserDataPlugin) Name() string { return "in-process-test" }

func (p *testUserDataPlugin) Project(ctx UserDataContext) (map[string]any, error) {
	p.calls = append(p.calls, ctx.Surface)
	out := make(map[string]any, len(ctx.Base)+2)
	for k, v := range ctx.Base {
		out[k] = v
	}
	out["department"] = "sales"
	out["surface"] = string(ctx.Surface)
	if ctx.Surface == SurfaceAdmin {
		delete(out, "email")
	}
	return out, nil
}

type mockUserDataTransport struct {
	status int
	body   string
	last   UserDataContext
}

func (m *mockUserDataTransport) Post(url string, headers map[string]string, body []byte) (int, []byte, error) {
	_ = json.Unmarshal(body, &m.last)
	return m.status, []byte(m.body), nil
}

func TestInProcessUserDataPluginAllSurfaces(t *testing.T) {
	svc := newTestService(t)
	plugin := &testUserDataPlugin{}
	svc.UserDataPlugin = plugin
	u, _, _ := seedUserAndClient(t, svc)

	// Admin projection.
	admin := svc.ProjectAdminUser(u)
	if admin["department"] != "sales" || admin["surface"] != "admin" || admin["fqid"] != u.FQID {
		t.Fatalf("admin projection: %+v", admin)
	}
	if _, exists := admin["email"]; exists {
		t.Fatal("plugin failed to remove email from admin projection")
	}

	// Token and userinfo projections via a full OAuth exchange.
	verifier := "userdata-verifier-abcdefghijklmnopqrstuvwxyz"
	req, err := svc.CreateAuthRequest("shop", "http://shop.local/cb", "s", "n", PKCEChallenge(verifier), "openid")
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := svc.CreateSession(u, []string{"pwd"})
	code, _ := svc.IssueCode(req, u, sess)
	tr, err := svc.ExchangeCode(code, verifier, "shop", "http://shop.local/cb")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tr.AccessToken, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["department"] != "sales" || claims["surface"] != "token" || claims["sub"] != u.FQID {
		t.Fatalf("token claims: %+v", claims)
	}
	if claims["iss"] != svc.Config.NodeID || claims["aud"] != "shop" || claims["jti"] == "" {
		t.Fatalf("protocol claims missing: %+v", claims)
	}
	info, err := svc.UserInfo(tr.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if info["department"] != "sales" || info["surface"] != "userinfo" || info["sub"] != u.FQID {
		t.Fatalf("userinfo: %+v", info)
	}
	if len(plugin.calls) != 3 {
		t.Fatalf("expected 3 plugin calls, got %v", plugin.calls)
	}
}

func TestHTTPUserDataPluginContractAndFallback(t *testing.T) {
	svc := newTestService(t)
	u, _, _ := seedUserAndClient(t, svc)
	tr := &mockUserDataTransport{status: 200, body: `{"name":"Overridden","department":"support","sub":"spoofed"}`}
	svc.UserDataPlugin = HTTPUserDataPlugin{URL: "http://plugin.local/project", SharedSecret: "s3cr3t", Transport: tr}

	got := svc.ProjectAdminUser(u)
	if got["name"] != "Overridden" || got["department"] != "support" {
		t.Fatalf("plugin output not used: %+v", got)
	}
	// Protocol invariants cannot be overridden.
	if got["fqid"] != u.FQID || got["uid"] != u.ID {
		t.Fatalf("plugin overrode identity fields: %+v", got)
	}
	if tr.last.Surface != SurfaceAdmin || tr.last.User.Username != "alice" || tr.last.Base["username"] != "alice" {
		t.Fatalf("unexpected plugin input: %+v", tr.last)
	}

	// Failing plugin falls back to defaults and does not break login/admin.
	tr.status = 500
	fallback := svc.ProjectAdminUser(u)
	if adminName(fallback) != "Alice" || fallback["department"] != nil {
		t.Fatalf("fallback failed: %+v", fallback)
	}
	tr.status = 200
	tr.body = `not-json`
	if got := svc.ProjectAdminUser(u); adminName(got) != "Alice" {
		t.Fatalf("non-object plugin body did not fall back: %+v", got)
	}
	// A nil map falls back to defaults.
	tr.body = `null`
	if got := svc.ProjectAdminUser(u); adminName(got) != "Alice" {
		t.Fatalf("null plugin body did not fall back: %+v", got)
	}
}

func TestUserDataPluginHTTPEndToEnd(t *testing.T) {
	svc := newTestService(t)
	u, _, _ := seedUserAndClient(t, svc)
	var seen []string
	pluginSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Plugin-Secret") != "topsecret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var ctx UserDataContext
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &ctx)
		seen = append(seen, string(ctx.Surface))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub": ctx.User.FQID, "name": "Custom " + ctx.User.DisplayName,
			"role": "admin",
		})
	}))
	defer pluginSrv.Close()
	svc.UserDataPlugin = HTTPUserDataPlugin{URL: pluginSrv.URL, SharedSecret: "topsecret"}
	app := NewApp(svc)
	srv := httptest.NewServer(app.Handler())
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/admin/v1/users", nil)
	req.Header.Set("X-Admin-Token", "admin")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var users []map[string]any
	json.NewDecoder(resp.Body).Decode(&users)
	resp.Body.Close()
	if len(users) != 1 || users[0]["role"] != "admin" || users[0]["fqid"] != u.FQID {
		t.Fatalf("admin users projection: %+v", users)
	}
	if len(seen) != 1 || seen[0] != "admin" {
		t.Fatalf("plugin surfaces: %v", seen)
	}
}

type failingPlugin struct{}

func (f failingPlugin) Name() string { return "failing" }
func (f failingPlugin) Project(ctx UserDataContext) (map[string]any, error) {
	return nil, errors.New("boom")
}

func TestFailingInProcessPluginFallsBack(t *testing.T) {
	svc := newTestService(t)
	u, _, _ := seedUserAndClient(t, svc)
	svc.UserDataPlugin = failingPlugin{}
	got := svc.ProjectAdminUser(u)
	if adminName(got) != "Alice" {
		t.Fatalf("fallback failed: %+v", got)
	}
}
