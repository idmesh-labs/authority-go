// HTTP layer (net/http). Routes parse requests, call the service and render
// responses; all logic lives in service.go and federation.go.
package idmesh

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// App is the HTTP application state.
type App struct {
	Svc       *Service
	StartedAt int64
	Limiter   RateLimiter
}

// NewApp builds an HTTP application around a service.
func NewApp(svc *Service) *App {
	return &App{Svc: svc, StartedAt: time.Now().Unix()}
}

// Handler returns the HTTP router.
func (app *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", app.healthz)
	mux.HandleFunc("GET /readyz", app.readyz)
	mux.HandleFunc("GET /.well-known/identity-node.json", app.nodeMetadata)
	mux.HandleFunc("GET /.well-known/openid-configuration", app.oidcConfiguration)
	mux.HandleFunc("GET /oauth/jwks.json", app.jwks)
	mux.HandleFunc("GET /oauth/authorize", app.authorize)
	mux.HandleFunc("POST /oauth/login", app.login)
	mux.HandleFunc("GET /oauth/consent", app.consent)
	mux.HandleFunc("POST /oauth/consent", app.consentSubmit)
	mux.HandleFunc("POST /oauth/magic", app.magicRequest)
	mux.HandleFunc("GET /oauth/magic/verify", app.magicVerify)
	mux.HandleFunc("POST /oauth/token", app.token)
	mux.HandleFunc("GET /userinfo", app.userinfo)
	mux.HandleFunc("POST /oauth/revoke", app.revoke)
	mux.HandleFunc("GET /oauth/password-reset", app.passwordResetForm)
	mux.HandleFunc("POST /oauth/password-reset", app.passwordResetSubmit)

	mux.HandleFunc("GET /admin/v1/users", app.adminListUsers)
	mux.HandleFunc("POST /admin/v1/users", app.adminCreateUser)
	mux.HandleFunc("GET /admin/v1/users/{uid}", app.adminGetUser)
	mux.HandleFunc("PATCH /admin/v1/users/{uid}", app.adminUpdateUser)
	mux.HandleFunc("DELETE /admin/v1/users/{uid}", app.adminDeleteUser)
	mux.HandleFunc("POST /admin/v1/users/{uid}/password", app.adminUserPassword)
	mux.HandleFunc("GET /admin/v1/clients", app.adminListClients)
	mux.HandleFunc("POST /admin/v1/clients", app.adminCreateClient)
	mux.HandleFunc("GET /admin/v1/clients/{client_id}", app.adminGetClient)
	mux.HandleFunc("PATCH /admin/v1/clients/{client_id}", app.adminUpdateClient)
	mux.HandleFunc("DELETE /admin/v1/clients/{client_id}", app.adminDeleteClient)
	mux.HandleFunc("GET /admin/v1/peers", app.adminListPeers)
	mux.HandleFunc("POST /admin/v1/peers", app.adminAddPeer)
	mux.HandleFunc("GET /admin/v1/peers/{node_id}", app.adminGetPeer)
	mux.HandleFunc("PATCH /admin/v1/peers/{node_id}", app.adminUpdatePeer)
	mux.HandleFunc("DELETE /admin/v1/peers/{node_id}", app.adminDeletePeer)
	mux.HandleFunc("POST /admin/v1/peers/{node_id}/token", app.adminPeerToken)
	mux.HandleFunc("POST /admin/v1/peers/{node_id}/outbound-token", app.adminPeerOutboundToken)
	mux.HandleFunc("POST /admin/v1/users/{uid}/mfa", app.adminEnrollMFA)
	mux.HandleFunc("POST /admin/v1/users/{uid}/mfa/verify", app.adminConfirmMFA)

	mux.HandleFunc("GET /federation/v1/events", app.federationEvents)
	mux.HandleFunc("POST /federation/v1/events", app.federationPush)
	mux.HandleFunc("GET /federation/v1/keys", app.federationKeys)
	mux.HandleFunc("GET /federation/v1/links", app.federationLinks)
	mux.HandleFunc("POST /federation/v1/links", app.federationProposeLink)
	mux.HandleFunc("GET /federation/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		ServeWSStream(app.Svc, w, r)
	})
	return mux
}

type errorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

type statusResponse struct {
	Status  string `json:"status"`
	Storage string `json:"storage"`
}

type jwkResponse struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

type jwksResponse struct {
	Keys []jwkResponse `json:"keys"`
}

type nodeMetadataResponse struct {
	NodeID              string            `json:"node_id"`
	DisplayName         string            `json:"display_name"`
	Keys                []jwkResponse     `json:"keys"`
	EncryptionKeys      []jwkResponse     `json:"encryption_keys"`
	Endpoints           map[string]string `json:"endpoints"`
	MaxStalenessSeconds int64             `json:"max_staleness_seconds"`
}

type oidcConfigurationResponse struct {
	Issuer                        string   `json:"issuer"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint"`
	TokenEndpoint                 string   `json:"token_endpoint"`
	JwksURI                       string   `json:"jwks_uri"`
	UserinfoEndpoint              string   `json:"userinfo_endpoint"`
	ResponseTypesSupported        []string `json:"response_types_supported"`
	GrantTypesSupported           []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	ScopesSupported               []string `json:"scopes_supported"`
}

type createUserInput struct {
	Username    string         `json:"username"`
	DisplayName string         `json:"display_name"`
	Email       string         `json:"email"`
	Password    string         `json:"password"`
	Additional  map[string]any `json:"additional"`
}

type updateUserInput struct {
	DisplayName string         `json:"display_name"`
	Email       string         `json:"email"`
	Status      string         `json:"status"`
	Additional  map[string]any `json:"additional"`
}

type passwordInput struct {
	Mode     string `json:"mode"`
	Password string `json:"password"`
}

type clientResponse struct {
	ClientID     string   `json:"client_id"`
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
	Scopes       []string `json:"scopes"`
	RequireMFA   bool     `json:"require_mfa"`
	ClientSecret string   `json:"client_secret,omitempty"`
}

type createClientInput struct {
	ClientID     string   `json:"client_id"`
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
	Scopes       []string `json:"scopes"`
	RequireMFA   bool     `json:"require_mfa"`
}

type updateClientInput struct {
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
	Scopes       []string `json:"scopes"`
	RequireMFA   bool     `json:"require_mfa"`
}

type peerInput struct {
	NodeID        string `json:"node_id"`
	URL           string `json:"url"`
	Trust         string `json:"trust"`
	SyncMode      string `json:"sync_mode"`
	PushTransport string `json:"push_transport"`
	OutboundToken string `json:"outbound_token"`
}

type updatePeerInput struct {
	URL           string `json:"url"`
	Trust         string `json:"trust"`
	SyncMode      string `json:"sync_mode"`
	PushTransport string `json:"push_transport"`
	Status        string `json:"status"`
}

type peerDetailResponse struct {
	Peer
	HasToken bool `json:"has_token"`
}

type peerTokenResponse struct {
	PeerToken string `json:"peer_token"`
	ExpiresAt int64  `json:"expires_at"`
}

type totpEnrollment struct {
	Secret     string `json:"secret"`
	OtpauthURL string `json:"otpauth_url"`
}

type nodeKeysResponse struct {
	NodeID     string        `json:"node_id"`
	Signing    []jwkResponse `json:"signing"`
	Encryption []jwkResponse `json:"encryption"`
}

type accountLinkInput struct {
	A    string `json:"a"`
	B    string `json:"b"`
	Iat  string `json:"iat"`
	SigA string `json:"sig_a"`
	SigB string `json:"sig_b"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, errorResponse{Error: code, ErrorDescription: desc})
}

func writeText(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text)
}

func writeHTML(w http.ResponseWriter, status int, html string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, html)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (app *App) baseURL(r *http.Request) string {
	if app.Svc.Config.AdvertiseURL != "" {
		return strings.TrimRight(app.Svc.Config.AdvertiseURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + app.Svc.Config.Listen
}

func base64RawURLEncode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func publicJWK(key KeyPair) jwkResponse {
	return jwkResponse{
		Kty: "OKP", Crv: "Ed25519", X: base64RawURLEncode(key.PublicKey),
		Kid: key.KID, Alg: "EdDSA", Use: "sig",
	}
}

func encryptionJWK(pair EncryptionKeyPair) jwkResponse {
	x := base64RawURLEncode(pair.PublicKey)
	kid := "enc-"
	if len(x) >= 12 {
		kid += x[:12]
	} else {
		kid += x
	}
	return jwkResponse{Kty: "OKP", Crv: "X25519", X: x, Kid: kid, Alg: "ECDH-ES", Use: "enc"}
}

func requireAdmin(app *App, r *http.Request) bool {
	token := r.Header.Get("X-Admin-Token")
	return app.Svc.Config.AdminToken != "" && ConstantTimeEquals(token, app.Svc.Config.AdminToken)
}

func peerFromHeader(app *App, r *http.Request, scope string) (PeerToken, bool) {
	token, ok := BearerValue(r.Header.Get("Authorization"))
	if !ok {
		return PeerToken{}, false
	}
	pt, err := VerifyPeerToken(app.Svc.Store, token, scope)
	return pt, err == nil
}

func (app *App) healthz(w http.ResponseWriter, r *http.Request) {
	writeText(w, http.StatusOK, "ok")
}

func (app *App) readyz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, statusResponse{Status: "ok", Storage: "sqlite"})
}

func (app *App) nodeMetadata(w http.ResponseWriter, r *http.Request) {
	base := app.baseURL(r)
	encKeys := []jwkResponse{}
	if len(app.Svc.EncryptionKey.PublicKey) == 32 {
		encKeys = append(encKeys, encryptionJWK(app.Svc.EncryptionKey))
	}
	writeJSON(w, http.StatusOK, nodeMetadataResponse{
		NodeID:         app.Svc.Config.NodeID,
		DisplayName:    app.Svc.Config.NodeName,
		Keys:           []jwkResponse{publicJWK(app.Svc.Key)},
		EncryptionKeys: encKeys,
		Endpoints: map[string]string{
			"authorize": base + "/oauth/authorize",
			"token":     base + "/oauth/token",
			"jwks":      base + "/oauth/jwks.json",
			"userinfo":  base + "/userinfo",
			"events":    base + "/federation/v1/events",
			"stream":    strings.Replace(base, "http", "ws", 1) + "/federation/v1/stream",
			"links":     base + "/federation/v1/links",
		},
		MaxStalenessSeconds: 86400,
	})
}

func (app *App) oidcConfiguration(w http.ResponseWriter, r *http.Request) {
	base := app.baseURL(r)
	writeJSON(w, http.StatusOK, oidcConfigurationResponse{
		Issuer:                        app.Svc.Config.NodeID,
		AuthorizationEndpoint:         base + "/oauth/authorize",
		TokenEndpoint:                 base + "/oauth/token",
		JwksURI:                       base + "/oauth/jwks.json",
		UserinfoEndpoint:              base + "/userinfo",
		ResponseTypesSupported:        []string{"code"},
		GrantTypesSupported:           []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported: []string{"S256"},
		ScopesSupported:               []string{"openid", "profile", "email"},
	})
}

func (app *App) jwks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, jwksResponse{Keys: []jwkResponse{publicJWK(app.Svc.Key)}})
}

// --- authorization code flow ---

func loginPage(request AuthRequest, errorText string) string {
	errorHTML := ""
	if errorText != "" {
		errorHTML = `<p class="error">` + HTMLEscapeText(errorText) + `</p>`
	}
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign in</title>
<style>body{font-family:system-ui,sans-serif;max-width:360px;margin:10vh auto;padding:0 1rem}
input,button{width:100%;padding:.6rem;margin:.3rem 0;box-sizing:border-box}
.error{color:#b00020}</style></head><body>
<h1>Sign in</h1>` + errorHTML + `
<form method="post" action="/oauth/login">
<input type="hidden" name="request_id" value="` + HTMLEscapeText(request.ID) + `">
<input name="username" placeholder="Username" autocomplete="username" required>
<input name="password" type="password" placeholder="Password" autocomplete="current-password" required>
<input name="otp" placeholder="One-time code (if MFA)" inputmode="numeric">
<button type="submit">Continue</button>
</form>
<h2>Or use a magic link</h2>
<form method="post" action="/oauth/magic">
<input type="hidden" name="request_id" value="` + HTMLEscapeText(request.ID) + `">
<input name="email" type="email" placeholder="Email" autocomplete="email" required>
<button type="submit">Email me a sign-in link</button>
</form></body></html>`
}

func redirectWithCode(w http.ResponseWriter, r *http.Request, req AuthRequest, code string) {
	target := fmt.Sprintf("%s?code=%s&state=%s", req.RedirectURI, url.QueryEscape(code), url.QueryEscape(req.State))
	http.Redirect(w, r, target, http.StatusFound)
}

func (app *App) sessionFromCookie(r *http.Request) (Session, User, bool) {
	c, err := r.Cookie("idmesh_session")
	if err != nil {
		return Session{}, User{}, false
	}
	sess, err := app.Svc.Store.FindSession(c.Value)
	if err != nil {
		return Session{}, User{}, false
	}
	user, err := app.Svc.Store.FindUserByID(sess.UserID)
	if err != nil {
		return Session{}, User{}, false
	}
	return sess, user, true
}

func (app *App) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	state := q.Get("state")
	nonce := q.Get("nonce")
	challenge := q.Get("code_challenge")
	scope := q.Get("scope")
	if scope == "" {
		scope = "openid"
	}
	responseType := q.Get("response_type")
	if responseType == "" {
		responseType = "code"
	}
	if clientID == "" || redirectURI == "" || responseType != "code" {
		writeError(w, http.StatusBadRequest, "invalid_request", "client_id, redirect_uri and response_type=code are required")
		return
	}
	req, err := app.Svc.CreateAuthRequest(clientID, redirectURI, state, nonce, challenge, scope)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	// Existing authority session: issue the code without asking again.
	if sess, user, ok := app.sessionFromCookie(r); ok {
		code, err := app.Svc.IssueCode(req, user, sess)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		_ = app.Svc.Store.ConsumeAuthRequest(req.ID)
		redirectWithCode(w, r, req, code)
		return
	}
	writeHTML(w, http.StatusOK, loginPage(req, ""))
}

func (app *App) login(w http.ResponseWriter, r *http.Request) {
	if !app.Limiter.Allow("login:"+clientIP(r), app.Svc.Config.LoginRateLimit, 60) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, retry later")
		return
	}
	_ = r.ParseForm()
	req, err := app.Svc.Store.FindAuthRequest(r.PostFormValue("request_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "authorization request expired")
		return
	}
	user, err := app.Svc.Authenticate(r.PostFormValue("username"), r.PostFormValue("password"), r.PostFormValue("otp"))
	if err != nil {
		writeHTML(w, http.StatusOK, loginPage(req, err.Error()))
		return
	}
	amr := []string{"pwd"}
	if user.MFAEnabled {
		amr = []string{"pwd", "otp"}
	}
	sess, err := app.Svc.CreateSession(user, amr)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "idmesh_session", Value: sess.ID, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	_ = app.Svc.Store.Audit(AuditRecord{
		Actor: user.FQID, Action: "login", Target: req.ClientID, IP: clientIP(r), Outcome: "success",
	})
	target := "/oauth/consent?request_id=" + url.QueryEscape(req.ID)
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func consentPageHTML(req AuthRequest, client Client, username string) string {
	scopes := splitSpace(req.Scope)
	if len(scopes) == 0 || (len(scopes) == 1 && scopes[0] == "") {
		scopes = []string{"openid"}
	}
	var items strings.Builder
	for _, scope := range scopes {
		items.WriteString("<li><code>" + HTMLEscapeText(scope) + "</code></li>")
	}
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Authorize ` + HTMLEscapeText(client.Name) + `</title>
<style>body{font-family:system-ui,sans-serif;max-width:420px;margin:10vh auto;padding:0 1rem}
button{padding:.6rem 1rem;margin:.3rem .3rem .3rem 0}</style></head><body>
<h1>Continue to ` + HTMLEscapeText(client.Name) + `</h1>
<p>Signed in as <strong>` + HTMLEscapeText(username) + `</strong>.</p>
<p><code>` + HTMLEscapeText(client.ClientID) + `</code> is asking for:</p>
<ul>` + items.String() + `</ul>
<form method="post" action="/oauth/consent">
<input type="hidden" name="request_id" value="` + HTMLEscapeText(req.ID) + `">
<button name="decision" value="approve" type="submit">Approve</button>
<button name="decision" value="deny" type="submit">Deny</button>
</form></body></html>`
}

func (app *App) consent(w http.ResponseWriter, r *http.Request) {
	req, err := app.Svc.Store.FindAuthRequest(r.URL.Query().Get("request_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "authorization request expired")
		return
	}
	_, user, ok := app.sessionFromCookie(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "login_required", "sign in first")
		return
	}
	client, err := app.Svc.Store.FindClient(req.ClientID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client", "unknown client")
		return
	}
	writeHTML(w, http.StatusOK, consentPageHTML(req, client, user.Username))
}

func (app *App) consentSubmit(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	decision := r.PostFormValue("decision")
	if decision == "" {
		decision = "deny"
	}
	req, err := app.Svc.Store.FindAuthRequest(r.PostFormValue("request_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "authorization request expired")
		return
	}
	sess, user, ok := app.sessionFromCookie(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "login_required", "sign in first")
		return
	}
	if decision != "approve" {
		_ = app.Svc.Store.ConsumeAuthRequest(req.ID)
		target := fmt.Sprintf("%s?error=access_denied&state=%s", req.RedirectURI, url.QueryEscape(req.State))
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	code, err := app.Svc.IssueCode(req, user, sess)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	_ = app.Svc.Store.ConsumeAuthRequest(req.ID)
	redirectWithCode(w, r, req, code)
}

func (app *App) magicRequest(w http.ResponseWriter, r *http.Request) {
	if !app.Limiter.Allow("magic:"+clientIP(r), app.Svc.Config.MagicRateLimit, 60) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, retry later")
		return
	}
	_ = r.ParseForm()
	requestID := r.PostFormValue("request_id")
	if _, err := app.Svc.Store.FindAuthRequest(requestID); err == nil {
		if _, err := app.Svc.SendMagicLink(r.PostFormValue("email"), requestID); err != nil {
			fmt.Printf("idmesh: magic link delivery failed: %v\n", err)
		}
	}
	// Always the same answer, whether or not the address exists.
	writeHTML(w, http.StatusOK, "<p>If the address exists, a sign-in link has been sent.</p>")
}

func (app *App) magicVerify(w http.ResponseWriter, r *http.Request) {
	res, err := app.Svc.ConsumeMagicLink(r.URL.Query().Get("token"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_token", "magic link is invalid, expired or already used")
		return
	}
	target := fmt.Sprintf("%s?code=%s&state=%s", res.RedirectURI, url.QueryEscape(res.Code), url.QueryEscape(res.State))
	http.Redirect(w, r, target, http.StatusFound)
}

func (app *App) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	grantType := r.PostFormValue("grant_type")
	clientID := r.PostFormValue("client_id")
	var tokens TokenResponse
	var err error
	switch grantType {
	case "authorization_code":
		tokens, err = app.Svc.ExchangeCode(r.PostFormValue("code"), r.PostFormValue("code_verifier"),
			clientID, r.PostFormValue("redirect_uri"))
	case "refresh_token":
		tokens, err = app.Svc.Refresh(r.PostFormValue("refresh_token"), clientID)
	default:
		writeError(w, http.StatusBadRequest, "unsupported_grant_type", "expected authorization_code or refresh_token")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tokens)
}

func (app *App) userinfo(w http.ResponseWriter, r *http.Request) {
	token, ok := BearerValue(r.Header.Get("Authorization"))
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid_token", "missing bearer token")
		return
	}
	info, err := app.Svc.UserInfo(token)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_token", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (app *App) revoke(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if err := app.Svc.Revoke(r.PostFormValue("token")); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	writeText(w, http.StatusOK, "")
}

// --- admin API ---

func (app *App) adminListUsers(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	users, err := app.Svc.Store.ListUsers(100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	out := make([]map[string]any, 0, len(users))
	for _, u := range users {
		out = append(out, app.Svc.ProjectAdminUser(u))
	}
	writeJSON(w, http.StatusOK, out)
}

func (app *App) adminCreateUser(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	var input createUserInput
	if err := decodeJSONBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if input.Username == "" || input.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "username and password are required")
		return
	}
	hash, err := HashPassword(input.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	id, err := RandomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	additional := DefaultAdditional(input.Additional)
	if name, _ := additional["name"].(string); name == "" && input.DisplayName != "" {
		additional["name"] = input.DisplayName
	}
	u, err := app.Svc.Store.CreateUser(User{
		ID: id, FQID: input.Username + "@" + app.Svc.Config.NodeID,
		Username: input.Username, DisplayName: input.DisplayName, Email: input.Email,
		Status: "active", PasswordHash: hash, CreatedAt: time.Now().Unix(),
		Additional: additional,
	})
	if err != nil {
		writeError(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	payload, _ := json.Marshal(map[string]string{"fqid": u.FQID})
	_, _ = AppendEvent(app.Svc.Store, app.Svc.Key, app.Svc.Config.NodeID, "user.create", string(payload))
	_ = app.Svc.Store.Audit(AuditRecord{Actor: "admin", Action: "user.create", Target: u.FQID, Outcome: "success"})
	writeJSON(w, http.StatusOK, app.Svc.ProjectAdminUser(u))
}

func (app *App) adminGetUser(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	u, err := app.Svc.Store.FindUserByID(r.PathValue("uid"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, app.Svc.ProjectAdminUser(u))
}

func (app *App) adminUpdateUser(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	u, err := app.Svc.Store.FindUserByID(r.PathValue("uid"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	var input updateUserInput
	if err := decodeJSONBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	additional := DefaultAdditional(input.Additional)
	if name, _ := additional["name"].(string); name == "" && input.DisplayName != "" {
		additional["name"] = input.DisplayName
	}
	u.Additional = additional
	u.DisplayName = input.DisplayName
	u.Email = input.Email
	if input.Status == "active" || input.Status == "disabled" {
		u.Status = input.Status
	}
	updated, err := app.Svc.Store.UpdateUser(u)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	_ = app.Svc.Store.Audit(AuditRecord{Actor: "admin", Action: "user.update", Target: updated.FQID, Outcome: "success"})
	writeJSON(w, http.StatusOK, app.Svc.ProjectAdminUser(updated))
}

func (app *App) adminDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	u, err := app.Svc.Store.FindUserByID(r.PathValue("uid"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	if err := app.Svc.Store.DeleteUser(u.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	payload, _ := json.Marshal(map[string]string{"fqid": u.FQID})
	_, _ = AppendEvent(app.Svc.Store, app.Svc.Key, app.Svc.Config.NodeID, "user.delete", string(payload))
	_ = app.Svc.Store.Audit(AuditRecord{Actor: "admin", Action: "user.delete", Target: u.FQID, Outcome: "success"})
	writeJSON(w, http.StatusOK, statusResponse{Status: "ok", Storage: "sqlite"})
}

func (app *App) adminUserPassword(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	var input passwordInput
	if err := decodeJSONBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	uid := r.PathValue("uid")
	switch input.Mode {
	case "generate":
		password, err := app.Svc.GenerateUserPassword(uid)
		if err != nil {
			writeError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		_ = app.Svc.Store.Audit(AuditRecord{Actor: "admin", Action: "user.password.generate", Target: uid, Outcome: "success"})
		writeJSON(w, http.StatusOK, map[string]string{"password": password})
	case "reset_link":
		sent, err := app.Svc.SendPasswordReset(uid)
		if err != nil {
			writeError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"sent": sent})
	case "", "set":
		if err := app.Svc.SetUserPassword(uid, input.Password); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		_ = app.Svc.Store.Audit(AuditRecord{Actor: "admin", Action: "user.password.set", Target: uid, Outcome: "success"})
		writeJSON(w, http.StatusOK, statusResponse{Status: "ok", Storage: "sqlite"})
	default:
		writeError(w, http.StatusBadRequest, "invalid_request", "unknown password mode")
	}
}

func passwordResetPage(token, errorText string) string {
	errorHTML := ""
	if errorText != "" {
		errorHTML = `<p class="error">` + HTMLEscapeText(errorText) + `</p>`
	}
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Set a new password</title>
<style>body{font-family:system-ui,sans-serif;max-width:360px;margin:10vh auto;padding:0 1rem}
input,button{width:100%;padding:.6rem;margin:.3rem 0;box-sizing:border-box}.error{color:#b00020}</style></head><body>
<h1>Set a new password</h1>` + errorHTML + `
<form method="post" action="/oauth/password-reset">
<input type="hidden" name="token" value="` + HTMLEscapeText(token) + `">
<input name="password" type="password" placeholder="New password (min 8 characters)" required>
<button type="submit">Update password</button>
</form></body></html>`
}

func (app *App) passwordResetForm(w http.ResponseWriter, r *http.Request) {
	writeHTML(w, http.StatusOK, passwordResetPage(r.URL.Query().Get("token"), ""))
}

func (app *App) passwordResetSubmit(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	token := r.PostFormValue("token")
	password := r.PostFormValue("password")
	if err := app.Svc.ConsumePasswordReset(token, password); err != nil {
		writeHTML(w, http.StatusOK, passwordResetPage(token, err.Error()))
		return
	}
	writeHTML(w, http.StatusOK, `<p>Password updated. <a href="/oauth/authorize">Sign in</a></p>`)
}

func (app *App) adminListClients(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	clients, err := app.Svc.Store.ListClients()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	out := make([]clientResponse, 0, len(clients))
	for _, c := range clients {
		out = append(out, clientResponse{
			ClientID: c.ClientID, Name: c.Name, RedirectURIs: c.RedirectURIs,
			Scopes: c.Scopes, RequireMFA: c.RequireMFA,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (app *App) adminCreateClient(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	var input createClientInput
	if err := decodeJSONBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if input.ClientID == "" || len(input.RedirectURIs) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "client_id and redirect_uris are required")
		return
	}
	secret, err := RandomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	c, err := app.Svc.Store.CreateClient(Client{
		ClientID: input.ClientID, Name: input.Name, SecretHash: HashToken(secret),
		RedirectURIs: input.RedirectURIs, Scopes: input.Scopes, RequireMFA: input.RequireMFA,
	})
	if err != nil {
		writeError(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, clientResponse{
		ClientID: c.ClientID, Name: c.Name, RedirectURIs: c.RedirectURIs,
		Scopes: c.Scopes, RequireMFA: c.RequireMFA, ClientSecret: secret,
	})
}

func (app *App) adminGetClient(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	c, err := app.Svc.Store.FindClient(r.PathValue("client_id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, clientResponse{
		ClientID: c.ClientID, Name: c.Name, RedirectURIs: c.RedirectURIs,
		Scopes: c.Scopes, RequireMFA: c.RequireMFA,
	})
}

func (app *App) adminUpdateClient(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	c, err := app.Svc.Store.FindClient(r.PathValue("client_id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	var input updateClientInput
	if err := decodeJSONBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	c.Name = input.Name
	c.RedirectURIs = input.RedirectURIs
	c.Scopes = input.Scopes
	c.RequireMFA = input.RequireMFA
	updated, err := app.Svc.Store.UpdateClient(c)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, clientResponse{
		ClientID: updated.ClientID, Name: updated.Name, RedirectURIs: updated.RedirectURIs,
		Scopes: updated.Scopes, RequireMFA: updated.RequireMFA,
	})
}

func (app *App) adminDeleteClient(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	if err := app.Svc.Store.DeleteClient(r.PathValue("client_id")); err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	_ = app.Svc.Store.Audit(AuditRecord{Actor: "admin", Action: "client.delete", Target: r.PathValue("client_id"), Outcome: "success"})
	writeJSON(w, http.StatusOK, statusResponse{Status: "ok", Storage: "sqlite"})
}

func (app *App) adminListPeers(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	peers, err := app.Svc.Store.ListPeers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, peers)
}

func (app *App) adminAddPeer(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	var input peerInput
	if err := decodeJSONBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if input.NodeID == "" || input.URL == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "node_id and url are required")
		return
	}
	err := app.Svc.Store.UpsertPeer(Peer{
		NodeID: input.NodeID, URL: input.URL, Trust: defaultString(input.Trust, "full"),
		SyncMode:      defaultString(input.SyncMode, "both"),
		PushTransport: defaultString(input.PushTransport, "ws"),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	if input.OutboundToken != "" {
		if len(app.Svc.EncryptionKey.PublicKey) != 32 {
			writeError(w, http.StatusBadRequest, "invalid_request", "encryption key is not configured")
			return
		}
		sealed, err := EncryptPeerToken(app.Svc.EncryptionKey, input.OutboundToken)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		if err := app.Svc.Store.SetPeerOutboundToken(input.NodeID, sealed); err != nil {
			writeError(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: "ok", Storage: "sqlite"})
}

func peerDetail(store *Store, p Peer) peerDetailResponse {
	_, err := store.PeerOutboundToken(p.NodeID)
	return peerDetailResponse{Peer: p, HasToken: err == nil}
}

func (app *App) adminGetPeer(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	p, err := app.Svc.Store.FindPeer(r.PathValue("node_id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, peerDetail(app.Svc.Store, p))
}

func (app *App) adminUpdatePeer(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	cur, err := app.Svc.Store.FindPeer(r.PathValue("node_id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	var input updatePeerInput
	if err := decodeJSONBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	p := Peer{
		NodeID:        cur.NodeID,
		URL:           defaultString(input.URL, cur.URL),
		Trust:         defaultString(input.Trust, cur.Trust),
		SyncMode:      defaultString(input.SyncMode, cur.SyncMode),
		PushTransport: defaultString(input.PushTransport, cur.PushTransport),
		Status:        cur.Status,
	}
	if input.Status == "pending" || input.Status == "active" || input.Status == "disabled" {
		p.Status = input.Status
	}
	updated, err := app.Svc.Store.UpdatePeer(p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, peerDetail(app.Svc.Store, updated))
}

func (app *App) adminDeletePeer(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	nodeID := r.PathValue("node_id")
	if err := app.Svc.Store.RemovePeer(nodeID); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	_ = app.Svc.Store.Audit(AuditRecord{Actor: "admin", Action: "peer.delete", Target: nodeID, Outcome: "success"})
	writeJSON(w, http.StatusOK, statusResponse{Status: "ok", Storage: "sqlite"})
}

func (app *App) adminPeerToken(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	nodeID := r.PathValue("node_id")
	token, err := CreatePeerToken(app.Svc.Store, nodeID,
		[]string{"events:read", "events:write", "links:read", "keys:read"}, 3600)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, peerTokenResponse{PeerToken: token, ExpiresAt: time.Now().Unix() + 3600})
}

func (app *App) adminEnrollMFA(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	uid := r.PathValue("uid")
	user, err := app.Svc.Store.FindUserByID(uid)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	secret, err := app.Svc.EnrollTOTP(uid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	label := url.QueryEscape("idmesh:" + user.Username)
	writeJSON(w, http.StatusOK, totpEnrollment{
		Secret: secret, OtpauthURL: "otpauth://totp/" + label + "?secret=" + secret + "&issuer=idmesh",
	})
}

func (app *App) adminConfirmMFA(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	_ = r.ParseForm()
	if err := app.Svc.ConfirmTOTP(r.PathValue("uid"), r.PostFormValue("code")); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_code", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: "ok", Storage: "sqlite"})
}

func (app *App) adminPeerOutboundToken(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(app, r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "X-Admin-Token required")
		return
	}
	_ = r.ParseForm()
	token := r.PostFormValue("token")
	if token == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	if len(app.Svc.EncryptionKey.PublicKey) != 32 {
		writeError(w, http.StatusBadRequest, "invalid_request", "encryption key is not configured")
		return
	}
	sealed, err := EncryptPeerToken(app.Svc.EncryptionKey, token)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	if err := app.Svc.Store.SetPeerOutboundToken(r.PathValue("node_id"), sealed); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, statusResponse{Status: "ok", Storage: "sqlite"})
}

// --- federation ---

func eventJSON(e Event) string {
	payload := string(e.Payload)
	if payload == "" {
		payload = "{}"
	}
	b, _ := json.Marshal(struct {
		Seq     int64           `json:"seq"`
		Prev    string          `json:"prev"`
		Type    string          `json:"type"`
		Issuer  string          `json:"issuer"`
		Iat     string          `json:"iat"`
		Payload json.RawMessage `json:"payload"`
		Sig     string          `json:"sig"`
	}{e.Seq, e.Prev, e.Type, e.Issuer, e.Iat, json.RawMessage(payload), e.Sig})
	return string(b)
}

func (app *App) federationEvents(w http.ResponseWriter, r *http.Request) {
	if _, ok := peerFromHeader(app, r, "events:read"); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "valid peer token required")
		return
	}
	q := r.URL.Query()
	since, _ := strconv.ParseInt(q.Get("since"), 10, 64)
	limit, err := strconv.Atoi(defaultString(q.Get("limit"), "100"))
	if err != nil || limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	events, err := app.Svc.Store.EventsSince(since, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	items := make([]string, 0, len(events))
	for _, e := range events {
		items = append(items, eventJSON(e))
	}
	next := since
	if len(events) > 0 {
		next = events[len(events)-1].Seq
	}
	body := fmt.Sprintf(`{"events":[%s],"next":%d,"has_more":%t}`, strings.Join(items, ","), next, len(events) == limit)
	writeJSON(w, http.StatusOK, json.RawMessage(body))
}

func (app *App) federationPush(w http.ResponseWriter, r *http.Request) {
	pt, ok := peerFromHeader(app, r, "events:write")
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "valid peer token required")
		return
	}
	var wire WireEvent
	if err := decodeJSONBody(r, &wire); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := AcceptPeerEvent(app.Svc.Store, pt.PeerID, wire); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_event", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"seq": wire.Seq})
}

func (app *App) federationKeys(w http.ResponseWriter, r *http.Request) {
	if _, ok := peerFromHeader(app, r, "keys:read"); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "valid peer token required")
		return
	}
	writeJSON(w, http.StatusOK, nodeKeysResponse{
		NodeID:     app.Svc.Config.NodeID,
		Signing:    []jwkResponse{publicJWK(app.Svc.Key)},
		Encryption: []jwkResponse{},
	})
}

func (app *App) federationLinks(w http.ResponseWriter, r *http.Request) {
	if _, ok := peerFromHeader(app, r, "links:read"); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "valid peer token required")
		return
	}
	fqid := r.URL.Query().Get("fqid")
	if fqid == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "fqid is required")
		return
	}
	links, err := app.Svc.Store.LinksFor(fqid)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, links)
}

func (app *App) federationProposeLink(w http.ResponseWriter, r *http.Request) {
	pt, ok := peerFromHeader(app, r, "links:write")
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "valid peer token required")
		return
	}
	var input accountLinkInput
	if err := decodeJSONBody(r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	link, err := ProposeLink(app.Svc.Store, app.Svc.Key, app.Svc.Config.NodeID, pt.PeerID, AccountLink{
		A: input.A, B: input.B, Iat: input.Iat, SigA: input.SigA, SigB: input.SigB,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, link)
}

func decodeJSONBody(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("idmesh: empty JSON body")
		}
		return err
	}
	return nil
}

func defaultString(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
