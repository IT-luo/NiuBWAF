package store

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type ConsoleSession struct {
	Username, Role, CSRF string
	MustChange           bool
	Expires              time.Time
}

// Console sessions are shared by workers during a version handoff. The
// database stores a digest of the bearer cookie, not the cookie itself.
func (s *Store) SaveConsoleSession(scope, token string, session ConsoleSession, passwordHash string) error {
	return s.saveConsoleSession(scope, token, session, passwordHash, nil)
}

// SaveWallboardSession atomically allows one active display per console login,
// including when requests arrive at different workers during handoff.
func (s *Store) SaveWallboardSession(scope, token, consoleToken string, session ConsoleSession, passwordHash string) (bool, error) {
	owner := consoleSessionDigest("wallboard-owner:"+scope, consoleToken)
	err := s.saveConsoleSession(scope, token, session, passwordHash, owner[:])
	if errors.Is(err, sql.ErrNoRows) {
		active, err := s.HasOwnedWallboardSession(scope, consoleToken)
		if err == nil && !active {
			err = sql.ErrNoRows
		}
		return false, err
	}
	return err == nil, err
}

func (s *Store) saveConsoleSession(scope, token string, session ConsoleSession, passwordHash string, owner []byte) error {
	digest := consoleSessionDigest(scope, token)
	result, err := s.DB.Exec(`INSERT INTO console_sessions(token,username,role,csrf,must_change,expires,wallboard_owner)
		SELECT ?,?,?,?,?,?,?
		WHERE (?='admin' AND EXISTS (SELECT 1 FROM settings WHERE key='admin_pass' AND value=?)
			AND ?=COALESCE((SELECT value='on' FROM settings WHERE key='must_change_pass'),0))
		OR (?<>'admin' AND EXISTS (SELECT 1 FROM console_accounts
			WHERE username=? AND role=? AND password_hash=? AND enabled=1 AND must_change=?))
		ON CONFLICT(wallboard_owner) DO UPDATE SET token=excluded.token, username=excluded.username,
			role=excluded.role, csrf=excluded.csrf, must_change=excluded.must_change, expires=excluded.expires
		WHERE console_sessions.expires<=?`,
		digest[:], session.Username, session.Role, session.CSRF, session.MustChange, session.Expires.Unix(), owner,
		session.Username, passwordHash, session.MustChange,
		session.Username, session.Username, session.Role, passwordHash, session.MustChange, time.Now().Unix())
	return requireConsoleRow(result, err)
}

func (s *Store) migrateWallboardSessionOwners() error {
	if _, err := s.DB.Exec(`ALTER TABLE console_sessions ADD COLUMN wallboard_owner BLOB`); err != nil &&
		!strings.Contains(err.Error(), "duplicate column name: wallboard_owner") {
		return fmt.Errorf("迁移只读展示会话字段: %w", err)
	}
	if _, err := s.DB.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_console_sessions_wallboard_owner ON console_sessions(wallboard_owner)`); err != nil {
		return fmt.Errorf("创建只读展示会话索引: %w", err)
	}
	return nil
}

func (s *Store) ConsoleSession(scope, token string) (ConsoleSession, error) {
	digest := consoleSessionDigest(scope, token)
	var session ConsoleSession
	var expires int64
	err := s.DB.QueryRow(`SELECT username,role,csrf,must_change,expires FROM console_sessions
		WHERE token=? AND expires>?`, digest[:], time.Now().Unix()).
		Scan(&session.Username, &session.Role, &session.CSRF, &session.MustChange, &expires)
	session.Expires = time.Unix(expires, 0)
	return session, err
}

func (s *Store) DeleteConsoleSession(scope, token string) error {
	digest := consoleSessionDigest(scope, token)
	_, err := s.DB.Exec(`DELETE FROM console_sessions WHERE token=?`, digest[:])
	return err
}

func (s *Store) DeleteActiveConsoleSession(scope, token string) (bool, error) {
	digest := consoleSessionDigest(scope, token)
	result, err := s.DB.Exec(`DELETE FROM console_sessions WHERE token=? AND expires>?`, digest[:], time.Now().Unix())
	if err != nil {
		return false, err
	}
	deleted, err := result.RowsAffected()
	return deleted != 0, err
}

func (s *Store) HasOwnedWallboardSession(scope, consoleToken string) (bool, error) {
	owner := consoleSessionDigest("wallboard-owner:"+scope, consoleToken)
	var active bool
	err := s.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM console_sessions WHERE wallboard_owner=? AND expires>?)`,
		owner[:], time.Now().Unix()).Scan(&active)
	return active, err
}

func (s *Store) DeleteOwnedWallboardSession(scope, consoleToken string) error {
	owner := consoleSessionDigest("wallboard-owner:"+scope, consoleToken)
	_, err := s.DB.Exec(`DELETE FROM console_sessions WHERE wallboard_owner=?`, owner[:])
	return err
}

func (s *Store) RenewConsoleSession(scope, token string, now, expires time.Time) error {
	digest := consoleSessionDigest(scope, token)
	result, err := s.DB.Exec(`UPDATE console_sessions SET expires=MAX(expires, ?) WHERE token=? AND expires>?`,
		expires.Unix(), digest[:], now.Unix())
	return requireConsoleRow(result, err)
}

func (s *Store) PurgeConsoleSessions() error {
	_, err := s.DB.Exec(`DELETE FROM console_sessions WHERE expires<=?`, time.Now().Unix())
	return err
}

// A cold start gets a new random scope, so restoring an older database cannot
// resurrect login cookies cached before the restore.
func consoleSessionDigest(scope, token string) [sha256.Size]byte {
	// Prior versions issued 12-hour sessions. Require a fresh login when the idle policy is introduced.
	return sha256.Sum256([]byte("idle-v1\x00" + scope + "\x00" + token))
}
