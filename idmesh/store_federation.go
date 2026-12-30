// Persistence for the federation log and peers.
package idmesh

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

func stringsJoin(s []string) string { return strings.Join(s, " ") }

func scanEvent(scanner interface{ Scan(...any) error }) (Event, error) {
	var e Event
	var payload string
	err := scanner.Scan(&e.Seq, &e.Issuer, &e.Type, &e.Iat, &payload, &e.Prev, &e.Hash, &e.Sig)
	e.Payload = json.RawMessage(payload)
	return e, err
}

// InsertEvent appends a row and returns it with the assigned seq.
func (s *Store) InsertEvent(e Event) (Event, error) {
	payload := string(e.Payload)
	if payload == "" {
		payload = "{}"
	}
	res, err := s.db.Exec(`INSERT INTO events (issuer, type, iat, payload, prev, hash, sig)
		VALUES (?, ?, ?, ?, ?, ?, ?);`, e.Issuer, e.Type, e.Iat, payload, e.Prev, e.Hash, e.Sig)
	if err != nil {
		return Event{}, err
	}
	e.Seq, err = res.LastInsertId()
	e.Payload = json.RawMessage(payload)
	return e, err
}

// LastEvent returns the newest event, or ErrNotFound when the log is empty.
func (s *Store) LastEvent() (Event, error) {
	e, err := scanEvent(s.db.QueryRow(`SELECT seq, issuer, type, iat, payload, prev, hash, sig
		FROM events ORDER BY seq DESC LIMIT 1;`))
	if errors.Is(err, sql.ErrNoRows) {
		return Event{}, ErrNotFound
	}
	return e, err
}

// EventsSince returns up to `limit` events after a cursor.
func (s *Store) EventsSince(cursor int64, limit int) ([]Event, error) {
	rows, err := s.db.Query(`SELECT seq, issuer, type, iat, payload, prev, hash, sig
		FROM events WHERE seq > ? ORDER BY seq LIMIT ?;`, cursor, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpsertPeer inserts or updates a trusted peer.
func (s *Store) UpsertPeer(p Peer) error {
	if p.Trust == "" {
		p.Trust = "full"
	}
	if p.SyncMode == "" {
		p.SyncMode = "both"
	}
	if p.PushTransport == "" {
		p.PushTransport = "ws"
	}
	if p.Status == "" {
		p.Status = "pending"
	}
	_, err := s.db.Exec(`INSERT INTO peers (node_id, url, trust, sync_mode, push_transport, status, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET url = excluded.url, trust = excluded.trust,
		sync_mode = excluded.sync_mode, push_transport = excluded.push_transport, status = excluded.status;`,
		p.NodeID, p.URL, p.Trust, p.SyncMode, p.PushTransport, p.Status, p.LastSeen)
	return err
}

func scanPeer(scanner interface{ Scan(...any) error }) (Peer, error) {
	var p Peer
	err := scanner.Scan(&p.NodeID, &p.URL, &p.Trust, &p.SyncMode, &p.PushTransport, &p.Status, &p.LastSeen)
	return p, err
}

// ListPeers returns all peers.
func (s *Store) ListPeers() ([]Peer, error) {
	rows, err := s.db.Query(`SELECT node_id, url, trust, sync_mode, push_transport, status, last_seen
		FROM peers ORDER BY node_id;`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Peer
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// FindPeer returns one peer by node id.
func (s *Store) FindPeer(nodeID string) (Peer, error) {
	p, err := scanPeer(s.db.QueryRow(`SELECT node_id, url, trust, sync_mode, push_transport, status, last_seen
		FROM peers WHERE node_id = ? LIMIT 1;`, nodeID))
	if errors.Is(err, sql.ErrNoRows) {
		return Peer{}, ErrNotFound
	}
	return p, err
}

// UpdatePeer updates the mutable fields of an existing peer.
func (s *Store) UpdatePeer(p Peer) (Peer, error) {
	res, err := s.db.Exec(`UPDATE peers SET url = ?, trust = ?, sync_mode = ?, push_transport = ?, status = ? WHERE node_id = ?;`,
		p.URL, p.Trust, p.SyncMode, p.PushTransport, p.Status, p.NodeID)
	if err != nil {
		return Peer{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Peer{}, ErrNotFound
	}
	return s.FindPeer(p.NodeID)
}

// RemovePeer deletes a peer and revokes its tokens.
func (s *Store) RemovePeer(nodeID string) error {
	if _, err := s.db.Exec("DELETE FROM peers WHERE node_id = ?;", nodeID); err != nil {
		return err
	}
	_, err := s.db.Exec("UPDATE peer_tokens SET revoked = 1 WHERE peer_id = ?;", nodeID)
	return err
}

// CreatePeerToken stores a hashed peer credential.
func (s *Store) CreatePeerToken(tok PeerToken) error {
	_, err := s.db.Exec(`INSERT INTO peer_tokens (token_hash, peer_id, scopes, expires_at, revoked)
		VALUES (?, ?, ?, ?, ?);`,
		tok.TokenHash, tok.PeerID, stringsJoin(tok.Scopes), tok.ExpiresAt, boolInt(tok.Revoked))
	return err
}

// FindPeerToken returns a stored peer credential.
func (s *Store) FindPeerToken(tokenHash string) (PeerToken, error) {
	var tok PeerToken
	var scopes string
	var revoked int
	err := s.db.QueryRow(`SELECT token_hash, peer_id, scopes, expires_at, revoked FROM peer_tokens
		WHERE token_hash = ? LIMIT 1;`, tokenHash).
		Scan(&tok.TokenHash, &tok.PeerID, &scopes, &tok.ExpiresAt, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return PeerToken{}, errors.New("idmesh: unknown peer token")
	}
	if err != nil {
		return PeerToken{}, err
	}
	tok.Scopes = splitSpace(scopes)
	tok.Revoked = intBool(revoked)
	return tok, nil
}

// RevokePeerTokens revokes every token of a peer.
func (s *Store) RevokePeerTokens(peerID string) error {
	_, err := s.db.Exec("UPDATE peer_tokens SET revoked = 1 WHERE peer_id = ?;", peerID)
	return err
}

// LastPeerEvent returns the newest event received from an issuer.
func (s *Store) LastPeerEvent(issuer string) (Event, error) {
	e, err := scanEvent(s.db.QueryRow(`SELECT seq, issuer, type, iat, payload, prev, hash, sig FROM peer_events
		WHERE issuer = ? ORDER BY seq DESC LIMIT 1;`, issuer))
	if errors.Is(err, sql.ErrNoRows) {
		return Event{}, ErrNotFound
	}
	return e, err
}

// InsertPeerEvent stores a verified remote event.
func (s *Store) InsertPeerEvent(e Event) error {
	payload := string(e.Payload)
	if payload == "" {
		payload = "{}"
	}
	_, err := s.db.Exec(`INSERT INTO peer_events (issuer, seq, type, iat, payload, prev, hash, sig, received_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		e.Issuer, e.Seq, e.Type, e.Iat, payload, e.Prev, e.Hash, e.Sig, time.Now().Unix())
	return err
}

// PeerEventCount returns how many events were received from an issuer.
func (s *Store) PeerEventCount(issuer string) (int64, error) {
	var count int64
	err := s.db.QueryRow("SELECT COUNT(*) FROM peer_events WHERE issuer = ?;", issuer).Scan(&count)
	return count, err
}

// SetPeerOutboundToken stores the sealed token used to call a peer.
func (s *Store) SetPeerOutboundToken(nodeID, encryptedToken string) error {
	_, err := s.db.Exec("UPDATE peers SET outbound_token = ? WHERE node_id = ?;", encryptedToken, nodeID)
	return err
}

// PeerOutboundToken returns the sealed outbound token of a peer.
func (s *Store) PeerOutboundToken(nodeID string) (string, error) {
	var tok string
	err := s.db.QueryRow("SELECT outbound_token FROM peers WHERE node_id = ? LIMIT 1;", nodeID).Scan(&tok)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && tok == "") {
		return "", errors.New("idmesh: no outbound token for peer " + nodeID)
	}
	return tok, err
}

// PeerPushCursor is the last local event seq pushed to a peer.
func (s *Store) PeerPushCursor(nodeID string) (int64, error) {
	var seq int64
	err := s.db.QueryRow("SELECT push_cursor FROM peers WHERE node_id = ? LIMIT 1;", nodeID).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

// SetPeerPushCursor records how far a peer has been pushed.
func (s *Store) SetPeerPushCursor(nodeID string, seq int64) error {
	_, err := s.db.Exec("UPDATE peers SET push_cursor = ? WHERE node_id = ?;", seq, nodeID)
	return err
}

// UpsertLink inserts or updates an account link (ordered pair).
func (s *Store) UpsertLink(link AccountLink) error {
	_, err := s.db.Exec(`INSERT INTO links (a, b, iat, sig_a, sig_b, status)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(a, b) DO UPDATE SET iat = excluded.iat, sig_a = excluded.sig_a,
		sig_b = excluded.sig_b, status = excluded.status;`,
		link.A, link.B, link.Iat, link.SigA, link.SigB, link.Status)
	return err
}

// LinksFor returns every link where the FQID is on either side.
func (s *Store) LinksFor(fqid string) ([]AccountLink, error) {
	rows, err := s.db.Query(`SELECT a, b, iat, sig_a, sig_b, status FROM links
		WHERE a = ? OR b = ? ORDER BY iat;`, fqid, fqid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccountLink
	for rows.Next() {
		var l AccountLink
		if err := rows.Scan(&l.A, &l.B, &l.Iat, &l.SigA, &l.SigB, &l.Status); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// RemoveLink deletes a link in either direction.
func (s *Store) RemoveLink(a, b string) error {
	_, err := s.db.Exec(`DELETE FROM links WHERE (a = ? AND b = ?) OR (a = ? AND b = ?);`, a, b, b, a)
	return err
}
