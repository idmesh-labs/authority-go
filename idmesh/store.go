// SQLite persistence. Every external value is bound through database/sql
// placeholders; no string interpolation reaches SQL.
package idmesh

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

var (
	ErrNotFound = errors.New("idmesh: not found")
	ErrConflict = errors.New("idmesh: conflict")
)

// Store wraps the SQLite connection.
type Store struct {
	db *sql.DB
}

// OpenStore opens (or creates) the database and applies the schema.
func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}
	// A single handle avoids write contention on the WAL database.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
		"CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);",
	}
	statements := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY, fqid TEXT NOT NULL UNIQUE, username TEXT NOT NULL UNIQUE,
			display_name TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'active', password_hash TEXT NOT NULL DEFAULT '',
			totp_secret TEXT NOT NULL DEFAULT '', mfa_enabled INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL, additional TEXT NOT NULL DEFAULT '{}')`,
		`CREATE TABLE IF NOT EXISTS clients (
			client_id TEXT PRIMARY KEY, name TEXT NOT NULL, secret_hash TEXT NOT NULL DEFAULT '',
			redirect_uris TEXT NOT NULL DEFAULT '', scopes TEXT NOT NULL DEFAULT '',
			require_mfa INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY, user_id TEXT NOT NULL, acr TEXT NOT NULL DEFAULT 'aal1',
			amr TEXT NOT NULL DEFAULT '', auth_time INTEGER NOT NULL, expires_at INTEGER NOT NULL,
			revoked INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS auth_requests (
			id TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
			state TEXT NOT NULL DEFAULT '', nonce TEXT NOT NULL DEFAULT '',
			code_challenge TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS auth_codes (
			code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, auth_request_id TEXT NOT NULL,
			client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
			code_challenge TEXT NOT NULL DEFAULT '', session_id TEXT NOT NULL DEFAULT '',
			nonce TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS refresh_tokens (
			token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, client_id TEXT NOT NULL,
			family_id TEXT NOT NULL, acr TEXT NOT NULL DEFAULT 'aal1',
			amr TEXT NOT NULL DEFAULT '', expires_at INTEGER NOT NULL,
			revoked INTEGER NOT NULL DEFAULT 0, rotated_to TEXT NOT NULL DEFAULT '')`,
		`CREATE TABLE IF NOT EXISTS links (
			a TEXT NOT NULL, b TEXT NOT NULL, iat TEXT NOT NULL,
			sig_a TEXT NOT NULL DEFAULT '', sig_b TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending', PRIMARY KEY (a, b))`,
		`CREATE TABLE IF NOT EXISTS magic_links (
			token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, auth_request_id TEXT NOT NULL,
			expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS password_resets (
			token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL,
			expires_at INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS events (
			seq INTEGER PRIMARY KEY AUTOINCREMENT, issuer TEXT NOT NULL, type TEXT NOT NULL,
			iat TEXT NOT NULL, payload TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL,
			sig TEXT NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS peers (
			node_id TEXT PRIMARY KEY, url TEXT NOT NULL, trust TEXT NOT NULL DEFAULT 'full',
			sync_mode TEXT NOT NULL DEFAULT 'both', push_transport TEXT NOT NULL DEFAULT 'ws',
			status TEXT NOT NULL DEFAULT 'pending', last_seen INTEGER NOT NULL DEFAULT 0,
			outbound_token TEXT NOT NULL DEFAULT '', push_cursor INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS peer_events (
			issuer TEXT NOT NULL, seq INTEGER NOT NULL, type TEXT NOT NULL, iat TEXT NOT NULL,
			payload TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL, sig TEXT NOT NULL,
			received_at INTEGER NOT NULL, PRIMARY KEY (issuer, seq))`,
		`CREATE TABLE IF NOT EXISTS peer_tokens (
			token_hash TEXT PRIMARY KEY, peer_id TEXT NOT NULL, scopes TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS audit_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, actor TEXT NOT NULL,
			action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
			outcome TEXT NOT NULL DEFAULT 'success', detail TEXT NOT NULL DEFAULT '')`,
	}
	for _, stmt := range append(pragmas, statements...) {
		if _, err := s.db.Exec(stmt); err != nil {
			return err
		}
	}
	// Forward-only column migrations for databases created before the column.
	userRows, err := s.db.Query("PRAGMA table_info(users);")
	if err != nil {
		return err
	}
	userCols := map[string]bool{}
	for userRows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := userRows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			userRows.Close()
			return err
		}
		userCols[name] = true
	}
	userRows.Close()
	if !userCols["additional"] {
		if _, err := s.db.Exec("ALTER TABLE users ADD COLUMN additional TEXT NOT NULL DEFAULT '{}';"); err != nil {
			return err
		}
		if _, err := s.db.Exec("UPDATE users SET additional = json_object('name', display_name, 'avatar', '');"); err != nil {
			return err
		}
	}
	rows, err := s.db.Query("PRAGMA table_info(peers);")
	if err != nil {
		return err
	}
	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		cols[name] = true
	}
	rows.Close()
	if !cols["outbound_token"] {
		if _, err := s.db.Exec("ALTER TABLE peers ADD COLUMN outbound_token TEXT NOT NULL DEFAULT '';"); err != nil {
			return err
		}
	}
	if !cols["push_cursor"] {
		if _, err := s.db.Exec("ALTER TABLE peers ADD COLUMN push_cursor INTEGER NOT NULL DEFAULT 0;"); err != nil {
			return err
		}
	}
	var version int
	err = s.db.QueryRow("SELECT version FROM schema_version LIMIT 1;").Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = s.db.Exec("INSERT INTO schema_version (version) VALUES (1);")
	}
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func intBool(n int) bool {
	return n == 1
}

func splitSpace(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, " ")
}

const userColumns = `id, fqid, username, display_name, email, status, password_hash, totp_secret, mfa_enabled, created_at, additional`

func parseAdditional(raw string) map[string]any {
	var m map[string]any
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	return DefaultAdditional(m)
}

func scanUser(row *sql.Row) (User, error) {
	var u User
	var mfa int
	var rawAdditional string
	err := row.Scan(&u.ID, &u.FQID, &u.Username, &u.DisplayName, &u.Email,
		&u.Status, &u.PasswordHash, &u.TOTPSecret, &mfa, &u.CreatedAt, &rawAdditional)
	u.MFAEnabled = intBool(mfa)
	u.Additional = parseAdditional(rawAdditional)
	if u.AdditionalName() != u.DisplayName {
		u.DisplayName = u.AdditionalName()
	}
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

// CreateUser inserts a user, storing the additional attributes JSON object.
func (s *Store) CreateUser(u User) (User, error) {
	additional := DefaultAdditional(u.Additional)
	if name, _ := additional["name"].(string); name == "" && u.DisplayName != "" {
		additional["name"] = u.DisplayName
	}
	raw, err := json.Marshal(additional)
	if err != nil {
		return User{}, err
	}
	u.Additional = additional
	u.DisplayName = u.AdditionalName()
	_, err = s.db.Exec(`INSERT INTO users (id, fqid, username, display_name, email, status, password_hash, totp_secret, mfa_enabled, created_at, additional)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`,
		u.ID, u.FQID, u.Username, u.DisplayName, u.Email, u.Status,
		u.PasswordHash, u.TOTPSecret, boolInt(u.MFAEnabled), u.CreatedAt, string(raw))
	if err != nil {
		if isUniqueErr(err) {
			return User{}, ErrConflict
		}
		return User{}, err
	}
	return u, nil
}

func isUniqueErr(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unique")
}

func (s *Store) findUser(where string, arg string) (User, error) {
	return scanUser(s.db.QueryRow("SELECT "+userColumns+" FROM users WHERE "+where+" = ? LIMIT 1;", arg))
}

// FindUserByUsername returns a user or ErrNotFound.
func (s *Store) FindUserByUsername(username string) (User, error) {
	return s.findUser("username", username)
}

// FindUserByFQID returns a user or ErrNotFound.
func (s *Store) FindUserByFQID(fqid string) (User, error) {
	return s.findUser("fqid", fqid)
}

// FindUserByID returns a user or ErrNotFound.
func (s *Store) FindUserByID(id string) (User, error) {
	return s.findUser("id", id)
}

// FindUserByEmail returns the user owning an email address.
func (s *Store) FindUserByEmail(email string) (User, error) {
	return s.findUser("email", email)
}

// ListUsers returns users ordered by creation time.
func (s *Store) ListUsers(limit int) ([]User, error) {
	rows, err := s.db.Query("SELECT "+userColumns+" FROM users ORDER BY created_at DESC LIMIT ?;", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var mfa int
		var rawAdditional string
		if err := rows.Scan(&u.ID, &u.FQID, &u.Username, &u.DisplayName, &u.Email,
			&u.Status, &u.PasswordHash, &u.TOTPSecret, &mfa, &u.CreatedAt, &rawAdditional); err != nil {
			return nil, err
		}
		u.MFAEnabled = intBool(mfa)
		u.Additional = parseAdditional(rawAdditional)
		u.DisplayName = u.AdditionalName()
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetPasswordHash updates the password hash of a user.
func (s *Store) SetPasswordHash(userID, hash string) error {
	_, err := s.db.Exec("UPDATE users SET password_hash = ? WHERE id = ?;", hash, userID)
	return err
}

// SetMFA updates the TOTP secret and enabled flag.
func (s *Store) SetMFA(userID, secret string, enabled bool) error {
	_, err := s.db.Exec("UPDATE users SET totp_secret = ?, mfa_enabled = ? WHERE id = ?;", secret, boolInt(enabled), userID)
	return err
}

// DisableUser sets a user's status to disabled.
func (s *Store) DisableUser(userID string) error {
	_, err := s.db.Exec("UPDATE users SET status = 'disabled' WHERE id = ?;", userID)
	return err
}

// UpdateUser updates the mutable profile fields, additional JSON object and
// status of a user.
func (s *Store) UpdateUser(u User) (User, error) {
	additional := DefaultAdditional(u.Additional)
	if name, _ := additional["name"].(string); name == "" && u.DisplayName != "" {
		additional["name"] = u.DisplayName
	}
	raw, err := json.Marshal(additional)
	if err != nil {
		return User{}, err
	}
	u.Additional = additional
	u.DisplayName = u.AdditionalName()
	res, err := s.db.Exec(`UPDATE users SET display_name = ?, email = ?, status = ?, additional = ? WHERE id = ?;`,
		u.DisplayName, u.Email, u.Status, string(raw), u.ID)
	if err != nil {
		return User{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return User{}, ErrNotFound
	}
	return s.FindUserByID(u.ID)
}

// DeleteUser removes a user and revokes their sessions and tokens.
func (s *Store) DeleteUser(userID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		"DELETE FROM sessions WHERE user_id = ?;",
		"DELETE FROM refresh_tokens WHERE user_id = ?;",
		"DELETE FROM magic_links WHERE user_id = ?;",
		"DELETE FROM password_resets WHERE user_id = ?;",
		"DELETE FROM users WHERE id = ?;",
	} {
		if _, err := tx.Exec(stmt, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- clients ---

func scanClient(scanner interface{ Scan(...any) error }) (Client, error) {
	var c Client
	var redirects, scopes string
	var mfa int
	err := scanner.Scan(&c.ClientID, &c.Name, &c.SecretHash, &redirects, &scopes, &mfa)
	c.RedirectURIs = splitSpace(redirects)
	c.Scopes = splitSpace(scopes)
	c.RequireMFA = intBool(mfa)
	return c, err
}

// CreateClient inserts a relying system.
func (s *Store) CreateClient(c Client) (Client, error) {
	_, err := s.db.Exec(`INSERT INTO clients (client_id, name, secret_hash, redirect_uris, scopes, require_mfa)
		VALUES (?, ?, ?, ?, ?, ?);`,
		c.ClientID, c.Name, c.SecretHash, strings.Join(c.RedirectURIs, " "),
		strings.Join(c.Scopes, " "), boolInt(c.RequireMFA))
	if err != nil {
		if isUniqueErr(err) {
			return Client{}, ErrConflict
		}
		return Client{}, err
	}
	return c, nil
}

// FindClient returns a registered client.
func (s *Store) FindClient(clientID string) (Client, error) {
	c, err := scanClient(s.db.QueryRow(`SELECT client_id, name, secret_hash, redirect_uris, scopes, require_mfa
		FROM clients WHERE client_id = ? LIMIT 1;`, clientID))
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	return c, err
}

// UpdateClient updates the mutable fields of a client. The secret is unchanged.
func (s *Store) UpdateClient(c Client) (Client, error) {
	res, err := s.db.Exec(`UPDATE clients SET name = ?, redirect_uris = ?, scopes = ?, require_mfa = ? WHERE client_id = ?;`,
		c.Name, strings.Join(c.RedirectURIs, " "), strings.Join(c.Scopes, " "), boolInt(c.RequireMFA), c.ClientID)
	if err != nil {
		return Client{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Client{}, ErrNotFound
	}
	return s.FindClient(c.ClientID)
}

// DeleteClient removes a client and its pending authorization codes.
func (s *Store) DeleteClient(clientID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		"DELETE FROM auth_requests WHERE client_id = ?;",
		"DELETE FROM auth_codes WHERE client_id = ?;",
		"DELETE FROM clients WHERE client_id = ?;",
	} {
		if _, err := tx.Exec(stmt, clientID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListClients returns all clients.
func (s *Store) ListClients() ([]Client, error) {
	rows, err := s.db.Query(`SELECT client_id, name, secret_hash, redirect_uris, scopes, require_mfa
		FROM clients ORDER BY client_id;`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// --- sessions ---

// CreateSession inserts a session.
func (s *Store) CreateSession(sess Session) (Session, error) {
	_, err := s.db.Exec(`INSERT INTO sessions (id, user_id, acr, amr, auth_time, expires_at, revoked)
		VALUES (?, ?, ?, ?, ?, ?, ?);`,
		sess.ID, sess.UserID, sess.ACR, strings.Join(sess.AMR, " "),
		sess.AuthTime, sess.ExpiresAt, boolInt(sess.Revoked))
	return sess, err
}

// FindSession returns a session if it exists, is not revoked and not expired.
func (s *Store) FindSession(id string) (Session, error) {
	var sess Session
	var amr string
	var revoked int
	err := s.db.QueryRow(`SELECT id, user_id, acr, amr, auth_time, expires_at, revoked
		FROM sessions WHERE id = ? LIMIT 1;`, id).
		Scan(&sess.ID, &sess.UserID, &sess.ACR, &amr, &sess.AuthTime, &sess.ExpiresAt, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	sess.AMR = splitSpace(amr)
	sess.Revoked = intBool(revoked)
	if sess.Revoked || sess.ExpiresAt < time.Now().Unix() {
		return Session{}, errors.New("idmesh: session expired")
	}
	return sess, nil
}

// RevokeSession revokes a session.
func (s *Store) RevokeSession(id string) error {
	_, err := s.db.Exec("UPDATE sessions SET revoked = 1 WHERE id = ?;", id)
	return err
}

// --- audit ---

// Audit appends an audit record.
func (s *Store) Audit(r AuditRecord) error {
	if r.Outcome == "" {
		r.Outcome = "success"
	}
	_, err := s.db.Exec(`INSERT INTO audit_log (at, actor, action, target, ip, outcome, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?);`,
		time.Now().Unix(), r.Actor, r.Action, r.Target, r.IP, r.Outcome, r.Detail)
	return err
}

// AuditCount returns the number of audit records.
func (s *Store) AuditCount() (int64, error) {
	var count int64
	err := s.db.QueryRow("SELECT COUNT(*) FROM audit_log;").Scan(&count)
	return count, err
}
