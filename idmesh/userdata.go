// Pluggable user-data projections.
//
// Every place where an authority exposes user details (/userinfo, the admin
// users API, and access-token JWT claims) passes the default claims through
// the configured UserDataPlugin. Operators can add, replace or remove fields
// per surface, in-process (by implementing UserDataPlugin) or out-of-process
// via an HTTP plugin configured with user_data_plugin_url.
package idmesh

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// UserDataSurface identifies where user details are being projected.
type UserDataSurface string

const (
	SurfaceUserInfo UserDataSurface = "userinfo"
	SurfaceToken    UserDataSurface = "token"
	SurfaceAdmin    UserDataSurface = "admin"
)

// UserDataContext is the input to a user-data plugin. Base contains the
// authority's default claims for the surface; User contains the stored user
// record (including any extra attributes); ClientID is non-empty for token
// and userinfo projections.
type UserDataContext struct {
	Surface  UserDataSurface `json:"surface"`
	User     User            `json:"user"`
	Base     map[string]any  `json:"base"`
	ClientID string          `json:"client_id,omitempty"`
	NodeID   string          `json:"node_id"`
}

// UserDataPlugin transforms the base user claims for a surface. Returning an
// empty map removes all claims; returning nil falls back to the base claims.
type UserDataPlugin interface {
	Name() string
	Project(ctx UserDataContext) (map[string]any, error)
}

// UserDataPluginTransport is the HTTP seam of the HTTP user-data plugin
// (mockable in tests).
type UserDataPluginTransport interface {
	Post(url string, headers map[string]string, body []byte) (int, []byte, error)
}

// NetUserDataPluginTransport posts with net/http.
type NetUserDataPluginTransport struct{ Client *http.Client }

func (t NetUserDataPluginTransport) Post(url string, headers map[string]string, body []byte) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, data, err
}

// HTTPUserDataPlugin delegates claim projection to an external HTTP service.
//
// Contract: POST <url> with
//
//	{ "surface": "userinfo"|"token"|"admin", "user": {...}, "base": {...},
//	  "client_id": "...", "node_id": "..." }
//
// and header X-Plugin-Secret (when configured). The service answers with a
// JSON object of claims to emit. A non-200 response or non-object body is an
// error.
type HTTPUserDataPlugin struct {
	URL          string
	SharedSecret string
	Transport    UserDataPluginTransport
}

func (p HTTPUserDataPlugin) Name() string { return "http-user-data" }

func (p HTTPUserDataPlugin) Project(ctx UserDataContext) (map[string]any, error) {
	body, err := json.Marshal(ctx)
	if err != nil {
		return nil, err
	}
	tr := p.Transport
	if tr == nil {
		tr = NetUserDataPluginTransport{}
	}
	headers := map[string]string{"Content-Type": "application/json"}
	if p.SharedSecret != "" {
		headers["X-Plugin-Secret"] = p.SharedSecret
	}
	status, data, err := tr.Post(p.URL, headers, body)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("idmesh: user data plugin returned HTTP %d", status)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed[0] != '{' {
		return nil, errors.New("idmesh: user data plugin returned a non-object body")
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("idmesh: invalid user data plugin response: %w", err)
	}
	return out, nil
}

// projectUserData applies the service's plugin (if any) to base claims.
// A failing plugin falls back to base claims and logs the error, so a plugin
// outage never blocks login or administration.
func (svc *Service) projectUserData(ctx UserDataContext) map[string]any {
	if svc.UserDataPlugin == nil {
		return ctx.Base
	}
	ctx.NodeID = svc.Config.NodeID
	claims, err := svc.UserDataPlugin.Project(ctx)
	if err != nil {
		logPluginError("user data", err)
		return ctx.Base
	}
	if claims == nil {
		return ctx.Base
	}
	return claims
}

func logPluginError(kind string, err error) {
	log.Printf("idmesh: %s plugin failed: %v", kind, err)
}

// BaseUserInfoClaims builds the default /userinfo claims for a user.
// `name` and arbitrary attributes live inside `additional`; `avatar` is also
// exposed flat for convenience.
func BaseUserInfoClaims(u User) map[string]any {
	return map[string]any{
		"sub":            u.FQID,
		"email":          u.Email,
		"email_verified": u.Email != "",
		"avatar":         u.AdditionalAvatar(),
		"additional":     UserAdditionalResponse(u),
	}
}

// BaseAdminUserClaims builds the default admin API projection for a user.
func BaseAdminUserClaims(u User) map[string]any {
	return map[string]any{
		"uid":         u.ID,
		"fqid":        u.FQID,
		"username":    u.Username,
		"email":       u.Email,
		"status":      u.Status,
		"mfa_enabled": u.MFAEnabled,
		"additional":  UserAdditionalResponse(u),
	}
}

// BaseTokenClaims builds the default JWT claims for a user (excluding the
// protocol fields iss/aud/exp/iat/jti/nonce/acr/amr, which are always set).
func BaseTokenClaims(u User) map[string]any {
	return map[string]any{
		"sub":                u.FQID,
		"email":              u.Email,
		"email_verified":     u.Email != "",
		"preferred_username": u.Username,
		"avatar":             u.AdditionalAvatar(),
		"additional":         UserAdditionalResponse(u),
	}
}
