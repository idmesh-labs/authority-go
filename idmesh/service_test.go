package idmesh

import (
	"errors"
	"path/filepath"
	"testing"
)

func newTestService(t *testing.T) *Service {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "idmesh.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	cfg := DefaultConfig()
	cfg.NodeID = "idm:s1.corp"
	cfg.AdminToken = "admin"
	key, err := LoadOrCreateKey(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := LoadOrCreateEncryptionKey(filepath.Join(dir, "node.enc.key"))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(store, key, cfg)
	svc.EncryptionKey = enc
	return svc
}

func seedUserAndClient(t *testing.T, svc *Service) (User, Client, string) {
	t.Helper()
	hash, err := HashPassword("secret12345")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := RandomToken()
	u, err := svc.Store.CreateUser(User{
		ID: id, FQID: "alice@idm:s1.corp", Username: "alice", DisplayName: "Alice",
		Email: "alice@example.test", Status: "active", PasswordHash: hash, CreatedAt: nowUnix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := RandomToken()
	c, err := svc.Store.CreateClient(Client{
		ClientID: "shop", Name: "Shop", SecretHash: HashToken(secret),
		RedirectURIs: []string{"http://shop.local/cb"}, Scopes: []string{"openid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return u, c, secret
}

func TestStoreCRUD(t *testing.T) {
	svc := newTestService(t)
	s := svc.Store
	u, c, _ := seedUserAndClient(t, svc)
	if got, err := s.FindUserByUsername("alice"); err != nil || got.ID != u.ID {
		t.Fatalf("find by username: %v %+v", err, got)
	}
	if got, err := s.FindUserByFQID("alice@idm:s1.corp"); err != nil || got.ID != u.ID {
		t.Fatalf("find by fqid: %v", err)
	}
	if got, err := s.FindUserByEmail("alice@example.test"); err != nil || got.ID != u.ID {
		t.Fatalf("find by email: %v", err)
	}
	if _, err := s.CreateUser(User{ID: "x", FQID: "alice@idm:s1.corp", Username: "alice"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected conflict, got %v", err)
	}
	if got, err := s.FindClient(c.ClientID); err != nil || got.Name != "Shop" {
		t.Fatalf("find client: %v", err)
	}
	sess, err := svc.CreateSession(u, []string{"pwd"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.FindSession(sess.ID); err != nil || got.ACR != "aal1" {
		t.Fatalf("find session: %v", err)
	}
	if err := s.RevokeSession(sess.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FindSession(sess.ID); err == nil {
		t.Fatal("revoked session still valid")
	}
	if err := s.DisableUser(u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate("alice", "secret12345", ""); err == nil {
		t.Fatal("disabled user authenticated")
	}
	if err := s.Audit(AuditRecord{Actor: "admin", Action: "test"}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.AuditCount(); err != nil || n != 1 {
		t.Fatalf("audit count: %d %v", n, err)
	}
}

func TestOAuthCodeFlowAndRefresh(t *testing.T) {
	svc := newTestService(t)
	u, _, _ := seedUserAndClient(t, svc)
	verifier := "test-verifier-string-with-enough-entropy-1234567890"
	challenge := PKCEChallenge(verifier)
	req, err := svc.CreateAuthRequest("shop", "http://shop.local/cb", "s1", "n1", challenge, "openid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAuthRequest("shop", "http://evil.local/cb", "", "", challenge, "openid"); err == nil {
		t.Fatal("accepted unregistered redirect_uri")
	}
	sess, err := svc.CreateSession(u, []string{"pwd"})
	if err != nil {
		t.Fatal(err)
	}
	code, err := svc.IssueCode(req, u, sess)
	if err != nil {
		t.Fatal(err)
	}
	// Use a fresh code for the failed-verifier attempt; TakeAuthCode consumes
	// the code even when PKCE validation fails (as in the V authority).
	badCode, err := svc.IssueCode(req, u, sess)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ExchangeCode(badCode, "wrong", "shop", "http://shop.local/cb"); err == nil {
		t.Fatal("accepted wrong PKCE verifier")
	}
	resp, err := svc.ExchangeCode(code, verifier, "shop", "http://shop.local/cb")
	if err != nil {
		t.Fatal(err)
	}
	if resp.AccessToken == "" || resp.RefreshToken == "" || resp.IDToken != resp.AccessToken {
		t.Fatalf("unexpected token response %+v", resp)
	}
	if _, err := svc.ExchangeCode(code, verifier, "shop", "http://shop.local/cb"); err == nil {
		t.Fatal("authorization code reused")
	}
	info, err := svc.UserInfo(resp.AccessToken)
	if err != nil || info["sub"] != u.FQID || info["email_verified"] != true {
		t.Fatalf("userinfo: %+v %v", info, err)
	}
	rotated, err := svc.Refresh(resp.RefreshToken, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if rotated.RefreshToken == resp.RefreshToken {
		t.Fatal("refresh token did not rotate")
	}
	// Reuse of the old token must revoke the entire family.
	if _, err := svc.Refresh(resp.RefreshToken, "shop"); err == nil {
		t.Fatal("refresh token reuse accepted")
	}
	if _, err := svc.Refresh(rotated.RefreshToken, "shop"); err == nil {
		t.Fatal("rotated token in revoked family accepted")
	}
	if err := svc.Revoke("unknown-token"); err != nil {
		t.Fatal("revoke unknown token should be ignored")
	}
}

func TestTOTPEnrollmentAndAuth(t *testing.T) {
	svc := newTestService(t)
	u, _, _ := seedUserAndClient(t, svc)
	secret, err := svc.EnrollTOTP(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	code, err := TOTPCode(secret, nowUnix())
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ConfirmTOTP(u.ID, "000000"); err == nil {
		t.Fatal("invalid code confirmed")
	}
	if err := svc.ConfirmTOTP(u.ID, code); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate("alice", "secret12345", ""); err == nil {
		t.Fatal("MFA bypassed")
	}
	code, _ = TOTPCode(secret, nowUnix())
	if got, err := svc.Authenticate("alice", "secret12345", code); err != nil || got.ID != u.ID {
		t.Fatalf("authenticate with otp: %v", err)
	}
}

func TestMagicLinkFlow(t *testing.T) {
	svc := newTestService(t)
	u, _, _ := seedUserAndClient(t, svc)
	challenge := PKCEChallenge("verifier")
	req, err := svc.CreateAuthRequest("shop", "http://shop.local/cb", "s1", "", challenge, "openid")
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := svc.SendMagicLink("nobody@example.test", req.ID); err != nil || tok != "" {
		t.Fatalf("unknown email should return empty token: %q %v", tok, err)
	}
	tok, err := svc.SendMagicLink("alice@example.test", req.ID)
	if err != nil || tok == "" {
		t.Fatalf("magic link: %q %v", tok, err)
	}
	res, err := svc.ConsumeMagicLink(tok)
	if err != nil || res.RedirectURI != "http://shop.local/cb" || res.Code == "" {
		t.Fatalf("consume: %+v %v", res, err)
	}
	if _, err := svc.ConsumeMagicLink(tok); err == nil {
		t.Fatal("magic link reused")
	}
	_ = u
}
