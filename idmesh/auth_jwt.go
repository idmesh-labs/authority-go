// Signed tokens issued by an authority: JWS with Ed25519 (EdDSA).
package idmesh

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// AccessClaims are the claims of an idmesh access token. Extra holds
// user-defined claims produced by the user-data plugin.
type AccessClaims struct {
	Iss   string         `json:"iss"`
	Sub   string         `json:"sub"`
	Aud   string         `json:"aud"`
	Exp   int64          `json:"exp"`
	Iat   int64          `json:"iat"`
	Jti   string         `json:"jti"`
	Nonce string         `json:"nonce"`
	Acr   string         `json:"acr"`
	Amr   []string       `json:"amr"`
	Extra map[string]any `json:"-"`
}

// MarshalJSON emits protocol claims merged with any plugin-provided claims.
func (c AccessClaims) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, len(c.Extra)+9)
	for k, v := range c.Extra {
		m[k] = v
	}
	m["iss"] = c.Iss
	m["sub"] = c.Sub
	m["aud"] = c.Aud
	m["exp"] = c.Exp
	m["iat"] = c.Iat
	m["jti"] = c.Jti
	m["nonce"] = c.Nonce
	m["acr"] = c.Acr
	m["amr"] = c.Amr
	return json.Marshal(m)
}

// UnmarshalJSON parses protocol claims and retains any extra claims.
func (c *AccessClaims) UnmarshalJSON(data []byte) error {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	*c = AccessClaims{Extra: map[string]any{}}
	for k, v := range m {
		switch k {
		case "iss":
			c.Iss, _ = v.(string)
		case "sub":
			c.Sub, _ = v.(string)
		case "aud":
			c.Aud, _ = v.(string)
		case "exp":
			c.Exp, _ = numberInt64(v)
		case "iat":
			c.Iat, _ = numberInt64(v)
		case "jti":
			c.Jti, _ = v.(string)
		case "nonce":
			c.Nonce, _ = v.(string)
		case "acr":
			c.Acr, _ = v.(string)
		case "amr":
			if arr, ok := v.([]any); ok {
				for _, item := range arr {
					if s, ok := item.(string); ok {
						c.Amr = append(c.Amr, s)
					}
				}
			}
		default:
			c.Extra[k] = v
		}
	}
	return nil
}

func numberInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

// JwtHeader is the JOSE header of issued tokens.
type JwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// SignJWT signs claims and returns a compact JWS.
func SignJWT(key KeyPair, claims AccessClaims) (string, error) {
	header, err := json.Marshal(JwtHeader{Alg: "EdDSA", Typ: "JWT", Kid: key.KID})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(key.PrivateKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// IssueAccessToken builds and signs a short-lived access token. Extra claims
// (e.g. from the user-data plugin) are included in the signed payload, but
// protocol fields always take precedence.
func IssueAccessToken(key KeyPair, issuer, subject, audience, nonce, acr string, amr []string, ttlSeconds int64, extra map[string]any) (string, error) {
	now := time.Now().Unix()
	jti, err := RandomToken()
	if err != nil {
		return "", err
	}
	return SignJWT(key, AccessClaims{
		Iss:   issuer,
		Sub:   subject,
		Aud:   audience,
		Iat:   now,
		Exp:   now + ttlSeconds,
		Jti:   jti,
		Nonce: nonce,
		Acr:   acr,
		Amr:   amr,
		Extra: extra,
	})
}

// VerifyAccessToken checks the signature and expiry of a token issued by this node.
func VerifyAccessToken(key KeyPair, token string) (AccessClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return AccessClaims{}, errors.New("idmesh: malformed JWT")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(key.PublicKey, []byte(parts[0]+"."+parts[1]), sig) {
		return AccessClaims{}, errors.New("idmesh: invalid JWT signature")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return AccessClaims{}, errors.New("idmesh: malformed JWT header")
	}
	var header JwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return AccessClaims{}, errors.New("idmesh: malformed JWT header")
	}
	if header.Alg != "EdDSA" {
		return AccessClaims{}, errors.New("idmesh: unsupported JWT algorithm")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return AccessClaims{}, errors.New("idmesh: malformed JWT payload")
	}
	var claims AccessClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return AccessClaims{}, errors.New("idmesh: malformed JWT payload")
	}
	if claims.Exp < time.Now().Unix() {
		return AccessClaims{}, errors.New("idmesh: token expired")
	}
	return claims, nil
}

// JwksJSON publishes the node verification key.
func JwksJSON(key KeyPair) string {
	return `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"` + key.KID + `","use":"sig","alg":"EdDSA","x":"` +
		base64.RawURLEncoding.EncodeToString(key.PublicKey) + `"}]}`
}
