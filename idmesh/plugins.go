// Auth-method plugin host. In-process plugins are trusted Go code; they are
// registered at startup and selected by configuration.
package idmesh

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
)

// AuthResponse is what a user submitted for a challenge.
type AuthResponse struct {
	Code string
}

// AuthContext is what a method sees while verifying a response.
type AuthContext struct {
	User     User
	Response AuthResponse
}

// AuthResult is the decision of a method.
type AuthResult struct {
	OK  bool     `json:"ok"`
	AMR []string `json:"amr"`
}

// AuthMethod is the plugin contract for an authentication method.
type AuthMethod interface {
	Name() string
	Verify(ctx AuthContext) (AuthResult, error)
}

// PluginHost holds the registered auth methods.
type PluginHost struct {
	mu      sync.RWMutex
	methods map[string]AuthMethod
}

// NewPluginHost returns an empty host.
func NewPluginHost() *PluginHost {
	return &PluginHost{methods: make(map[string]AuthMethod)}
}

// RegisterAuthMethod adds a method; duplicate names are rejected.
func (h *PluginHost) RegisterAuthMethod(m AuthMethod) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.methods[m.Name()]; ok {
		return fmt.Errorf("idmesh: auth method %q is already registered", m.Name())
	}
	h.methods[m.Name()] = m
	return nil
}

// AuthMethod finds a registered method by name.
func (h *PluginHost) AuthMethod(name string) (AuthMethod, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	m, ok := h.methods[name]
	if !ok {
		return nil, fmt.Errorf("idmesh: unknown auth method %q", name)
	}
	return m, nil
}

// Names lists registered methods sorted for stable output.
func (h *PluginHost) Names() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]string, 0, len(h.methods))
	for name := range h.methods {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// TotpMethod is the built-in second factor (RFC 6238).
type TotpMethod struct{}

func (m TotpMethod) Name() string { return "totp" }

func (m TotpMethod) Verify(ctx AuthContext) (AuthResult, error) {
	if VerifyTOTP(ctx.User.TOTPSecret, ctx.Response.Code, 1) {
		return AuthResult{OK: true, AMR: []string{"otp"}}, nil
	}
	return AuthResult{OK: false}, nil
}

// AuthPluginTransport is the HTTP seam of the auth plugin (mockable).
type AuthPluginTransport interface {
	Post(url string, headers map[string]string, body []byte) (int, []byte, error)
}

// NetAuthPluginTransport posts with net/http.
type NetAuthPluginTransport struct{ Client *http.Client }

func (t NetAuthPluginTransport) Post(url string, headers map[string]string, body []byte) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := t.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}

// AuthPluginRequest is the JSON sent to the plugin.
type AuthPluginRequest struct {
	FQID string `json:"fqid"`
	Code string `json:"code"`
}

// HttpAuthMethod calls an external auth service for a decision.
//
// Contract: POST <url> with {"fqid": "alice@s1.corp", "code": "123456"} and
// header X-Plugin-Secret. The plugin answers {"ok": true, "amr": ["http"]}.
type HttpAuthMethod struct {
	PluginName   string
	URL          string
	SharedSecret string
	Transport    AuthPluginTransport
}

func (m HttpAuthMethod) Name() string {
	if m.PluginName != "" {
		return m.PluginName
	}
	return "http"
}

func (m HttpAuthMethod) Verify(ctx AuthContext) (AuthResult, error) {
	body, err := json.Marshal(AuthPluginRequest{FQID: ctx.User.FQID, Code: ctx.Response.Code})
	if err != nil {
		return AuthResult{}, err
	}
	tr := m.Transport
	if tr == nil {
		tr = NetAuthPluginTransport{}
	}
	status, respBody, err := tr.Post(m.URL, map[string]string{
		"Content-Type":    "application/json",
		"X-Plugin-Secret": m.SharedSecret,
	}, body)
	if err != nil {
		return AuthResult{}, err
	}
	if status != http.StatusOK {
		return AuthResult{}, fmt.Errorf("idmesh: auth plugin returned HTTP %d", status)
	}
	var decision AuthResult
	if err := json.Unmarshal(respBody, &decision); err != nil {
		return AuthResult{}, err
	}
	return decision, nil
}

// ErrPluginUnavailable is used when no matching auth method is registered.
var ErrPluginUnavailable = errors.New("idmesh: second factor method unavailable")
