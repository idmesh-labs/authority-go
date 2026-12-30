// Persistence for admin-initiated password resets.
package idmesh

import (
	"database/sql"
	"errors"
	"time"
)

// CreatePasswordReset stores a hashed one-time password reset token.
func (s *Store) CreatePasswordReset(tokenHash, userID string, expiresAt int64) error {
	_, err := s.db.Exec(`INSERT INTO password_resets (token_hash, user_id, expires_at, consumed)
		VALUES (?, ?, ?, 0);`, tokenHash, userID, expiresAt)
	return err
}

// TakePasswordReset atomically consumes an unused, unexpired reset token and
// returns the user id it belongs to.
func (s *Store) TakePasswordReset(tokenHash string) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var userID string
	var expiresAt int64
	var consumed int
	err = tx.QueryRow(`SELECT user_id, expires_at, consumed FROM password_resets WHERE token_hash = ? LIMIT 1;`, tokenHash).
		Scan(&userID, &expiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errors.New("idmesh: password reset not found")
	}
	if err != nil {
		return "", err
	}
	if intBool(consumed) {
		return "", errors.New("idmesh: password reset already used")
	}
	if expiresAt < time.Now().Unix() {
		return "", errors.New("idmesh: password reset expired")
	}
	if _, err := tx.Exec("UPDATE password_resets SET consumed = 1 WHERE token_hash = ?;", tokenHash); err != nil {
		return "", err
	}
	return userID, tx.Commit()
}

// RevokePasswordResets invalidates all outstanding resets for a user.
func (s *Store) RevokePasswordResets(userID string) error {
	_, err := s.db.Exec("UPDATE password_resets SET consumed = 1 WHERE user_id = ?;", userID)
	return err
}
