// Persistence for the authorization code flow and refresh tokens.
package idmesh

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// CreateAuthRequest stores a pending authorization request.
func (s *Store) CreateAuthRequest(req AuthRequest) (AuthRequest, error) {
	_, err := s.db.Exec(`INSERT INTO auth_requests (id, client_id, redirect_uri, state, nonce, code_challenge, scope, expires_at, consumed)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		req.ID, req.ClientID, req.RedirectURI, req.State, req.Nonce,
		req.CodeChallenge, req.Scope, req.ExpiresAt, boolInt(req.Consumed))
	return req, err
}

// FindAuthRequest returns a pending, unexpired request.
func (s *Store) FindAuthRequest(id string) (AuthRequest, error) {
	var req AuthRequest
	var consumed int
	err := s.db.QueryRow(`SELECT id, client_id, redirect_uri, state, nonce, code_challenge, scope, expires_at, consumed
		FROM auth_requests WHERE id = ? LIMIT 1;`, id).
		Scan(&req.ID, &req.ClientID, &req.RedirectURI, &req.State, &req.Nonce,
			&req.CodeChallenge, &req.Scope, &req.ExpiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthRequest{}, errors.New("idmesh: authorization request not found")
	}
	if err != nil {
		return AuthRequest{}, err
	}
	req.Consumed = intBool(consumed)
	if req.Consumed || req.ExpiresAt < time.Now().Unix() {
		return AuthRequest{}, errors.New("idmesh: authorization request expired")
	}
	return req, nil
}

// ConsumeAuthRequest marks a request as used.
func (s *Store) ConsumeAuthRequest(id string) error {
	_, err := s.db.Exec("UPDATE auth_requests SET consumed = 1 WHERE id = ?;", id)
	return err
}

// CreateAuthCode stores a hashed one-time code.
func (s *Store) CreateAuthCode(code AuthCode) error {
	_, err := s.db.Exec(`INSERT INTO auth_codes (code_hash, user_id, auth_request_id, client_id, redirect_uri, code_challenge, session_id, nonce, scope, expires_at, consumed)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		code.CodeHash, code.UserID, code.AuthRequestID, code.ClientID, code.RedirectURI,
		code.CodeChallenge, code.SessionID, code.Nonce, code.Scope, code.ExpiresAt, boolInt(code.Consumed))
	return err
}

// TakeAuthCode returns an unused, unexpired code and atomically consumes it.
func (s *Store) TakeAuthCode(codeHash string) (AuthCode, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return AuthCode{}, err
	}
	defer tx.Rollback()
	var code AuthCode
	var consumed int
	err = tx.QueryRow(`SELECT code_hash, user_id, auth_request_id, client_id, redirect_uri, code_challenge, session_id, nonce, scope, expires_at, consumed
		FROM auth_codes WHERE code_hash = ? LIMIT 1;`, codeHash).
		Scan(&code.CodeHash, &code.UserID, &code.AuthRequestID, &code.ClientID, &code.RedirectURI,
			&code.CodeChallenge, &code.SessionID, &code.Nonce, &code.Scope, &code.ExpiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthCode{}, errors.New("idmesh: invalid authorization code")
	}
	if err != nil {
		return AuthCode{}, err
	}
	code.Consumed = intBool(consumed)
	if code.Consumed {
		return AuthCode{}, errors.New("idmesh: authorization code already used")
	}
	if code.ExpiresAt < time.Now().Unix() {
		return AuthCode{}, errors.New("idmesh: authorization code expired")
	}
	if _, err := tx.Exec("UPDATE auth_codes SET consumed = 1 WHERE code_hash = ?;", codeHash); err != nil {
		return AuthCode{}, err
	}
	return code, tx.Commit()
}

// CreateRefreshToken stores a hashed refresh token.
func (s *Store) CreateRefreshToken(tok RefreshToken) error {
	_, err := s.db.Exec(`INSERT INTO refresh_tokens (token_hash, user_id, client_id, family_id, acr, amr, expires_at, revoked, rotated_to)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		tok.TokenHash, tok.UserID, tok.ClientID, tok.FamilyID, tok.ACR,
		strings.Join(tok.AMR, " "), tok.ExpiresAt, boolInt(tok.Revoked), tok.RotatedTo)
	return err
}

// FindRefreshToken returns a stored refresh token.
func (s *Store) FindRefreshToken(tokenHash string) (RefreshToken, error) {
	var tok RefreshToken
	var amr string
	var revoked int
	err := s.db.QueryRow(`SELECT token_hash, user_id, client_id, family_id, acr, amr, expires_at, revoked, rotated_to
		FROM refresh_tokens WHERE token_hash = ? LIMIT 1;`, tokenHash).
		Scan(&tok.TokenHash, &tok.UserID, &tok.ClientID, &tok.FamilyID, &tok.ACR,
			&amr, &tok.ExpiresAt, &revoked, &tok.RotatedTo)
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshToken{}, errors.New("idmesh: unknown refresh token")
	}
	if err != nil {
		return RefreshToken{}, err
	}
	tok.AMR = splitSpace(amr)
	tok.Revoked = intBool(revoked)
	return tok, nil
}

// MarkRefreshRotated records that a token was replaced by another one.
func (s *Store) MarkRefreshRotated(oldHash, newHash string) error {
	_, err := s.db.Exec("UPDATE refresh_tokens SET rotated_to = ? WHERE token_hash = ?;", newHash, oldHash)
	return err
}

// RevokeRefreshFamily revokes every token of a family (reuse detection).
func (s *Store) RevokeRefreshFamily(familyID string) error {
	_, err := s.db.Exec("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?;", familyID)
	return err
}

// RevokeRefreshToken revokes one refresh token.
func (s *Store) RevokeRefreshToken(tokenHash string) error {
	_, err := s.db.Exec("UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?;", tokenHash)
	return err
}
