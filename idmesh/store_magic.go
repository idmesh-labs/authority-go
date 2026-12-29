// Persistence for magic-link logins.
package idmesh

import (
	"database/sql"
	"errors"
	"time"
)

// CreateMagicLink stores a hashed one-time login link.
func (s *Store) CreateMagicLink(link MagicLink) error {
	_, err := s.db.Exec(`INSERT INTO magic_links (token_hash, user_id, auth_request_id, expires_at, consumed)
		VALUES (?, ?, ?, ?, ?);`,
		link.TokenHash, link.UserID, link.AuthRequestID, link.ExpiresAt, boolInt(link.Consumed))
	return err
}

// TakeMagicLink returns an unused, unexpired link and consumes it atomically.
func (s *Store) TakeMagicLink(tokenHash string) (MagicLink, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return MagicLink{}, err
	}
	defer tx.Rollback()
	var link MagicLink
	var consumed int
	err = tx.QueryRow(`SELECT token_hash, user_id, auth_request_id, expires_at, consumed
		FROM magic_links WHERE token_hash = ? LIMIT 1;`, tokenHash).
		Scan(&link.TokenHash, &link.UserID, &link.AuthRequestID, &link.ExpiresAt, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return MagicLink{}, errors.New("idmesh: magic link not found")
	}
	if err != nil {
		return MagicLink{}, err
	}
	link.Consumed = intBool(consumed)
	if link.Consumed {
		return MagicLink{}, errors.New("idmesh: magic link already used")
	}
	if link.ExpiresAt < time.Now().Unix() {
		return MagicLink{}, errors.New("idmesh: magic link expired")
	}
	if _, err := tx.Exec("UPDATE magic_links SET consumed = 1 WHERE token_hash = ?;", tokenHash); err != nil {
		return MagicLink{}, err
	}
	return link, tx.Commit()
}
