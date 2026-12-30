// Domain models of an idmesh authority.
package idmesh

import "encoding/json"

// User is a local account. FQID is `username@node_id`.
// Additional is a JSON object of user-defined attributes with the predefined
// keys "name" and "avatar" (empty string when unset).
type User struct {
	ID           string         `json:"-"`
	FQID         string         `json:"fqid"`
	Username     string         `json:"username"`
	DisplayName  string         `json:"-"` // legacy column, kept for DB compatibility
	Email        string         `json:"email"`
	Status       string         `json:"status"`
	PasswordHash string         `json:"-"`
	TOTPSecret   string         `json:"-"`
	MFAEnabled   bool           `json:"mfa_enabled"`
	CreatedAt    int64          `json:"-"`
	Additional   map[string]any `json:"additional"`
}

// AdditionalName returns the display name from Additional, falling back to
// the legacy display_name column.
func (u User) AdditionalName() string {
	if s, ok := u.Additional["name"].(string); ok && s != "" {
		return s
	}
	return u.DisplayName
}

// AdditionalAvatar returns the avatar URL or "" when unset.
func (u User) AdditionalAvatar() string {
	if s, ok := u.Additional["avatar"].(string); ok {
		return s
	}
	return ""
}

// DefaultAdditional returns the additional object with predefined name and
// avatar keys initialized, overridden by any keys in input.
func DefaultAdditional(input map[string]any) map[string]any {
	out := map[string]any{"name": "", "avatar": ""}
	for k, v := range input {
		out[k] = v
	}
	return out
}

// UserAdditionalResponse returns the additional object with predefined keys.
func UserAdditionalResponse(u User) map[string]any {
	return DefaultAdditional(u.Additional)
}

// Client is a relying system registered on this authority.
type Client struct {
	ClientID     string   `json:"client_id"`
	Name         string   `json:"name"`
	SecretHash   string   `json:"-"`
	RedirectURIs []string `json:"redirect_uris"`
	Scopes       []string `json:"scopes"`
	RequireMFA   bool     `json:"require_mfa"`
}

// Session is a browser session at this authority.
type Session struct {
	ID        string   `json:"-"`
	UserID    string   `json:"-"`
	ACR       string   `json:"acr"`
	AMR       []string `json:"amr"`
	AuthTime  int64    `json:"auth_time"`
	ExpiresAt int64    `json:"-"`
	Revoked   bool     `json:"-"`
}

// AuthRequest is a pending authorization code request.
type AuthRequest struct {
	ID            string `json:"-"`
	ClientID      string `json:"-"`
	RedirectURI   string `json:"-"`
	State         string `json:"-"`
	Nonce         string `json:"-"`
	CodeChallenge string `json:"-"`
	Scope         string `json:"-"`
	ExpiresAt     int64  `json:"-"`
	Consumed      bool   `json:"-"`
}

// AuthCode is a one-time authorization code (stored hashed).
type AuthCode struct {
	CodeHash      string
	UserID        string
	AuthRequestID string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	SessionID     string
	Nonce         string
	Scope         string
	ExpiresAt     int64
	Consumed      bool
}

// RefreshToken is a rotating refresh token family member (stored hashed).
type RefreshToken struct {
	TokenHash string
	UserID    string
	ClientID  string
	FamilyID  string
	ACR       string
	AMR       []string
	ExpiresAt int64
	Revoked   bool
	RotatedTo string
}

// MagicLink is a one-time email login link (stored hashed).
type MagicLink struct {
	TokenHash     string
	UserID        string
	AuthRequestID string
	ExpiresAt     int64
	Consumed      bool
}

// AccountLink associates two FQIDs. Both sides sign; status is `pending`
// until both signatures are present.
type AccountLink struct {
	A      string `json:"a"`
	B      string `json:"b"`
	Iat    string `json:"iat"`
	SigA   string `json:"sig_a"`
	SigB   string `json:"sig_b"`
	Status string `json:"status"`
}

// Event is one entry of the signed, hash-chained federation log.
type Event struct {
	Seq     int64           `json:"seq"`
	Issuer  string          `json:"issuer"`
	Type    string          `json:"type"`
	Iat     string          `json:"iat"`
	Payload json.RawMessage `json:"payload"`
	Prev    string          `json:"prev"`
	Hash    string          `json:"hash"`
	Sig     string          `json:"sig"`
}

// Peer is another authority this node trusts.
type Peer struct {
	NodeID        string `json:"node_id"`
	URL           string `json:"url"`
	Trust         string `json:"trust"`
	SyncMode      string `json:"sync_mode"`
	PushTransport string `json:"push_transport"`
	Status        string `json:"status"`
	LastSeen      int64  `json:"last_seen"`
}

// PeerToken authorizes a peer's connection (stored hashed).
type PeerToken struct {
	TokenHash string
	PeerID    string
	Scopes    []string
	ExpiresAt int64
	Revoked   bool
}

// AuditRecord is a security or admin action.
type AuditRecord struct {
	Actor   string
	Action  string
	Target  string
	IP      string
	Outcome string
	Detail  string
}
