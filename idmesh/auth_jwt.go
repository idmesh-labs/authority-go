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

// AccessClaims are the claims of an idmesh access token.
type AccessClaims struct {
	Iss   string   `json:"iss"`
	Sub   string   `json:"sub"`
	Aud   string   `json:"aud"`
	Exp   int64    `json:"exp"`
	Iat   int64    `json:"iat"`
	Jti   string   `json:"jti"`
	Nonce string   `json:"nonce"`
	Acr   string   `json:"acr"`
	Amr   []string `json:"amr"`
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

// IssueAccessToken builds and signs a short-lived access token.
func IssueAccessToken(key KeyPair, issuer, subject, audience, nonce, acr string, amr []string, ttlSeconds int64) (string, error) {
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
