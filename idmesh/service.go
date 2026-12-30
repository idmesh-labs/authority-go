// Authentication and OAuth2 service layer.
package idmesh

import (
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"
)

// Service bundles the store, the node key and the configuration.
type Service struct {
	Store          *Store
	Key            KeyPair
	Config         Config
	Notifiers      []Notifier
	Plugins        *PluginHost
	UserDataPlugin UserDataPlugin
	EncryptionKey  EncryptionKeyPair
}

// NewService builds a service with the console notifier and built-in auth methods.
func NewService(store *Store, key KeyPair, cfg Config) *Service {
	plugins := NewPluginHost()
	_ = plugins.RegisterAuthMethod(TotpMethod{})
	return &Service{
		Store:     store,
		Key:       key,
		Config:    cfg,
		Notifiers: []Notifier{ConsoleNotifier{}},
		Plugins:   plugins,
	}
}

// Notify delivers a message through every configured notifier. A failing
// notifier does not stop the others; failures are logged.
func (svc *Service) Notify(msg Message) {
	for _, n := range svc.Notifiers {
		if err := n.Send(msg); err != nil {
			log.Printf("idmesh: notifier %s failed: %v", n.Name(), err)
		}
	}
}

// TokenResponse is an OAuth token endpoint answer.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
}

// UserInfo is the answer of /userinfo.
type UserInfo struct {
	Sub           string `json:"sub"`
	Name          string `json:"name"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

// Authenticate verifies password (and second factor when enabled).
func (svc *Service) Authenticate(username, password, otp string) (User, error) {
	user, err := svc.Store.FindUserByUsername(username)
	if err != nil {
		return User{}, ErrInvalidPassword
	}
	if user.Status != "active" {
		return User{}, errors.New("idmesh: account disabled")
	}
	if !VerifyPassword(password, user.PasswordHash) {
		return User{}, ErrInvalidPassword
	}
	if user.MFAEnabled {
		if otp == "" {
			return User{}, errors.New("idmesh: second factor required")
		}
		method, err := svc.Plugins.AuthMethod(svc.Config.SecondFactor)
		if err != nil {
			return User{}, ErrPluginUnavailable
		}
		res, err := method.Verify(AuthContext{User: user, Response: AuthResponse{Code: otp}})
		if err != nil || !res.OK {
			return User{}, errors.New("idmesh: invalid second factor")
		}
	}
	return user, nil
}

// EnrollTOTP generates a TOTP secret for a user and stores it disabled until
// the first valid code confirms it.
func (svc *Service) EnrollTOTP(userID string) (string, error) {
	user, err := svc.Store.FindUserByID(userID)
	if err != nil {
		return "", err
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		return "", err
	}
	if err := svc.Store.SetMFA(user.ID, secret, false); err != nil {
		return "", err
	}
	return secret, nil
}

// ConfirmTOTP enables MFA after the user proves possession of the secret.
func (svc *Service) ConfirmTOTP(userID, code string) error {
	user, err := svc.Store.FindUserByID(userID)
	if err != nil {
		return err
	}
	if user.TOTPSecret == "" {
		return errors.New("idmesh: no TOTP enrollment in progress")
	}
	if !VerifyTOTP(user.TOTPSecret, code, 1) {
		return errors.New("idmesh: invalid TOTP code")
	}
	return svc.Store.SetMFA(user.ID, user.TOTPSecret, true)
}

// CreateSession records a browser session for a user.
func (svc *Service) CreateSession(user User, amr []string) (Session, error) {
	acr := "aal1"
	for _, m := range amr {
		if m == "otp" || m == "totp" {
			acr = "aal2"
			break
		}
	}
	id, err := RandomToken()
	if err != nil {
		return Session{}, err
	}
	now := time.Now().Unix()
	return svc.Store.CreateSession(Session{
		ID: id, UserID: user.ID, ACR: acr, AMR: amr,
		AuthTime: now, ExpiresAt: now + svc.Config.SessionTTLSeconds,
	})
}

// CreateAuthRequest validates the client and redirect URI and stores the
// pending authorization request.
func (svc *Service) CreateAuthRequest(clientID, redirectURI, state, nonce, challenge, scope string) (AuthRequest, error) {
	client, err := svc.Store.FindClient(clientID)
	if err != nil {
		return AuthRequest{}, errors.New("idmesh: unknown client")
	}
	found := false
	for _, uri := range client.RedirectURIs {
		if uri == redirectURI {
			found = true
			break
		}
	}
	if !found {
		return AuthRequest{}, errors.New("idmesh: invalid redirect_uri")
	}
	if challenge == "" {
		return AuthRequest{}, errors.New("idmesh: code_challenge is required")
	}
	id, err := RandomToken()
	if err != nil {
		return AuthRequest{}, err
	}
	return svc.Store.CreateAuthRequest(AuthRequest{
		ID: id, ClientID: clientID, RedirectURI: redirectURI, State: state,
		Nonce: nonce, CodeChallenge: challenge, Scope: scope,
		ExpiresAt: time.Now().Unix() + svc.Config.AuthRequestTTLSeconds,
	})
}

// IssueCode stores a one-time code bound to the request and the session.
func (svc *Service) IssueCode(req AuthRequest, user User, session Session) (string, error) {
	code, err := RandomToken()
	if err != nil {
		return "", err
	}
	err = svc.Store.CreateAuthCode(AuthCode{
		CodeHash: HashToken(code), UserID: user.ID, AuthRequestID: req.ID,
		ClientID: req.ClientID, RedirectURI: req.RedirectURI,
		CodeChallenge: req.CodeChallenge, SessionID: session.ID,
		Nonce: req.Nonce, Scope: req.Scope,
		ExpiresAt: time.Now().Unix() + svc.Config.CodeTTLSeconds,
	})
	return code, err
}

// ExchangeCode validates a code, its PKCE verifier, client and redirect URI.
func (svc *Service) ExchangeCode(code, verifier, clientID, redirectURI string) (TokenResponse, error) {
	stored, err := svc.Store.TakeAuthCode(HashToken(code))
	if err != nil {
		return TokenResponse{}, err
	}
	if stored.ClientID != clientID {
		return TokenResponse{}, errors.New("idmesh: client mismatch")
	}
	if stored.RedirectURI != redirectURI {
		return TokenResponse{}, errors.New("idmesh: redirect_uri mismatch")
	}
	if !ConstantTimeEquals(stored.CodeChallenge, PKCEChallenge(verifier)) {
		return TokenResponse{}, errors.New("idmesh: invalid code_verifier")
	}
	session, err := svc.Store.FindSession(stored.SessionID)
	if err != nil {
		return TokenResponse{}, err
	}
	user, err := svc.Store.FindUserByID(stored.UserID)
	if err != nil {
		return TokenResponse{}, err
	}
	client, err := svc.Store.FindClient(stored.ClientID)
	if err != nil {
		return TokenResponse{}, err
	}
	return svc.tokenResponse(user, client, session.ACR, session.AMR, stored.Nonce, stored.Scope, "")
}

func (svc *Service) tokenResponse(user User, client Client, acr string, amr []string, nonce, scope, familyID string) (TokenResponse, error) {
	base := BaseTokenClaims(user)
	extra := svc.projectUserData(UserDataContext{
		Surface: SurfaceToken, User: user, Base: base, ClientID: client.ClientID,
	})
	accessToken, err := IssueAccessToken(svc.Key, svc.Config.NodeID, user.FQID, client.ClientID,
		nonce, acr, amr, svc.Config.AccessTokenTTLSeconds, extra)
	if err != nil {
		return TokenResponse{}, err
	}
	refreshToken, err := RandomToken()
	if err != nil {
		return TokenResponse{}, err
	}
	if familyID == "" {
		familyID, err = RandomToken()
		if err != nil {
			return TokenResponse{}, err
		}
	}
	err = svc.Store.CreateRefreshToken(RefreshToken{
		TokenHash: HashToken(refreshToken), UserID: user.ID, ClientID: client.ClientID,
		FamilyID: familyID, ACR: acr, AMR: amr,
		ExpiresAt: time.Now().Unix() + svc.Config.RefreshTokenTTLSeconds,
	})
	if err != nil {
		return TokenResponse{}, err
	}
	return TokenResponse{
		AccessToken: accessToken, TokenType: "Bearer", ExpiresIn: svc.Config.AccessTokenTTLSeconds,
		RefreshToken: refreshToken, IDToken: accessToken, Scope: scope,
	}, nil
}

// Refresh rotates a refresh token. Reusing an already rotated token revokes
// the whole family.
func (svc *Service) Refresh(refreshToken, clientID string) (TokenResponse, error) {
	stored, err := svc.Store.FindRefreshToken(HashToken(refreshToken))
	if err != nil {
		return TokenResponse{}, err
	}
	if stored.Revoked {
		return TokenResponse{}, errors.New("idmesh: refresh token revoked")
	}
	if stored.ExpiresAt < time.Now().Unix() {
		return TokenResponse{}, errors.New("idmesh: refresh token expired")
	}
	if stored.ClientID != clientID {
		return TokenResponse{}, errors.New("idmesh: client mismatch")
	}
	if stored.RotatedTo != "" {
		_ = svc.Store.RevokeRefreshFamily(stored.FamilyID)
		return TokenResponse{}, errors.New("idmesh: refresh token reuse detected")
	}
	user, err := svc.Store.FindUserByID(stored.UserID)
	if err != nil {
		return TokenResponse{}, err
	}
	client, err := svc.Store.FindClient(stored.ClientID)
	if err != nil {
		return TokenResponse{}, err
	}
	resp, err := svc.tokenResponse(user, client, stored.ACR, stored.AMR, "", "", stored.FamilyID)
	if err != nil {
		return TokenResponse{}, err
	}
	if err := svc.Store.MarkRefreshRotated(stored.TokenHash, HashToken(resp.RefreshToken)); err != nil {
		return TokenResponse{}, err
	}
	return resp, nil
}

// Revoke invalidates a refresh token; unknown values are ignored (RFC 7009).
func (svc *Service) Revoke(token string) error {
	hash := HashToken(token)
	if _, err := svc.Store.FindRefreshToken(hash); err != nil {
		return nil
	}
	return svc.Store.RevokeRefreshToken(hash)
}

// UserInfo verifies an access token and returns the user's projected claims.
// The returned map always includes the signed token's sub, with all other
// fields coming from the user-data plugin (or the defaults).
func (svc *Service) UserInfo(accessToken string) (map[string]any, error) {
	claims, err := VerifyAccessToken(svc.Key, accessToken)
	if err != nil {
		return nil, err
	}
	user, err := svc.Store.FindUserByFQID(claims.Sub)
	if err != nil {
		return nil, err
	}
	base := BaseUserInfoClaims(user)
	out := svc.projectUserData(UserDataContext{
		Surface: SurfaceUserInfo, User: user, Base: base, ClientID: claims.Aud,
	})
	// Protocol invariant: sub comes from the verified token, never from a plugin.
	out["sub"] = claims.Sub
	return out, nil
}

// ProjectAdminUser returns the projected claims for the admin users API.
func (svc *Service) ProjectAdminUser(user User) map[string]any {
	base := BaseAdminUserClaims(user)
	out := svc.projectUserData(UserDataContext{
		Surface: SurfaceAdmin, User: user, Base: base,
	})
	// Protocol invariant: uid and fqid identify the stored record.
	out["uid"] = user.ID
	out["fqid"] = user.FQID
	return out
}

// SetUserPassword sets an explicit password for a user, revoking outstanding
// resets and refresh tokens.
func (svc *Service) SetUserPassword(userID, password string) error {
	if len(password) < 8 {
		return errors.New("idmesh: password must be at least 8 characters")
	}
	user, err := svc.Store.FindUserByID(userID)
	if err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	if err := svc.Store.SetPasswordHash(user.ID, hash); err != nil {
		return err
	}
	return svc.Store.RevokePasswordResets(user.ID)
}

// GenerateUserPassword creates a strong temporary password, stores its hash
// and returns the plaintext once.
func (svc *Service) GenerateUserPassword(userID string) (string, error) {
	user, err := svc.Store.FindUserByID(userID)
	if err != nil {
		return "", err
	}
	password, hash, err := GeneratePasswordHash()
	if err != nil {
		return "", err
	}
	if err := svc.Store.SetPasswordHash(user.ID, hash); err != nil {
		return "", err
	}
	return password, svc.Store.RevokePasswordResets(user.ID)
}

// SendPasswordReset issues a one-time reset link through the configured
// notifier. Returns false when the user has no email address.
func (svc *Service) SendPasswordReset(userID string) (bool, error) {
	user, err := svc.Store.FindUserByID(userID)
	if err != nil {
		return false, err
	}
	if user.Email == "" {
		return false, nil
	}
	token, err := RandomToken()
	if err != nil {
		return false, err
	}
	if err := svc.Store.CreatePasswordReset(HashToken(token), user.ID, time.Now().Unix()+900); err != nil {
		return false, err
	}
	link := fmt.Sprintf("%s/oauth/password-reset?token=%s", svc.BaseURL(), url.QueryEscape(token))
	svc.Notify(Message{
		Channel: "email", To: user.Email, Subject: "Reset your idmesh password",
		Body: "Open this link to set a new password (valid for 15 minutes): " + link,
	})
	return true, nil
}

// ConsumePasswordReset consumes a reset token and sets the new password.
func (svc *Service) ConsumePasswordReset(token, password string) error {
	if len(password) < 8 {
		return errors.New("idmesh: password must be at least 8 characters")
	}
	userID, err := svc.Store.TakePasswordReset(HashToken(token))
	if err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	if err := svc.Store.SetPasswordHash(userID, hash); err != nil {
		return err
	}
	return svc.Store.RevokePasswordResets(userID)
}

// BaseURL is the outside URL of this node.
func (svc *Service) BaseURL() string {
	if svc.Config.AdvertiseURL != "" {
		return strings.TrimRight(svc.Config.AdvertiseURL, "/")
	}
	return "http://" + svc.Config.Listen
}

// MagicResult is what the verify endpoint needs to redirect back.
type MagicResult struct {
	RedirectURI string
	State       string
	Code        string
}

// SendMagicLink creates a link and delivers it through the notifier.
// It returns "" when the email is unknown: callers must not reveal which case happened.
func (svc *Service) SendMagicLink(email, requestID string) (string, error) {
	user, err := svc.Store.FindUserByEmail(email)
	if err != nil {
		return "", nil
	}
	token, err := RandomToken()
	if err != nil {
		return "", err
	}
	if err := svc.Store.CreateMagicLink(MagicLink{
		TokenHash: HashToken(token), UserID: user.ID, AuthRequestID: requestID,
		ExpiresAt: time.Now().Unix() + svc.Config.MagicLinkTTLSeconds,
	}); err != nil {
		return "", err
	}
	link := fmt.Sprintf("%s/oauth/magic/verify?token=%s", svc.BaseURL(), url.QueryEscape(token))
	svc.Notify(Message{
		Channel: "email", To: user.Email, Subject: "Sign in to idmesh",
		Body: "Open this link to sign in: " + link,
	})
	return token, nil
}

// ConsumeMagicLink verifies and consumes a link, then issues an authorization code.
func (svc *Service) ConsumeMagicLink(token string) (MagicResult, error) {
	link, err := svc.Store.TakeMagicLink(HashToken(token))
	if err != nil {
		return MagicResult{}, err
	}
	req, err := svc.Store.FindAuthRequest(link.AuthRequestID)
	if err != nil {
		return MagicResult{}, err
	}
	user, err := svc.Store.FindUserByID(link.UserID)
	if err != nil {
		return MagicResult{}, err
	}
	session, err := svc.CreateSession(user, []string{"magic"})
	if err != nil {
		return MagicResult{}, err
	}
	code, err := svc.IssueCode(req, user, session)
	if err != nil {
		return MagicResult{}, err
	}
	if err := svc.Store.ConsumeAuthRequest(req.ID); err != nil {
		return MagicResult{}, err
	}
	return MagicResult{RedirectURI: req.RedirectURI, State: req.State, Code: code}, nil
}
