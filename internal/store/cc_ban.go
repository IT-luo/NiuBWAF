package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const siteCCBanSchema = `CREATE TABLE IF NOT EXISTS site_cc_bans (
	site_id INTEGER NOT NULL,
	ip TEXT NOT NULL,
	request_id TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	PRIMARY KEY (site_id, ip)
)`

const siteCCBanRevisionSchema = `CREATE TABLE IF NOT EXISTS site_cc_ban_revision (
	slot INTEGER PRIMARY KEY CHECK(slot=1), revision INTEGER NOT NULL
)`

const siteCCBanReleaseSchema = `CREATE TABLE IF NOT EXISTS site_cc_ban_releases (
	site_id INTEGER NOT NULL, ip TEXT NOT NULL, revision INTEGER NOT NULL, released_at INTEGER NOT NULL,
	PRIMARY KEY (site_id, ip)
)`

const bumpSiteCCBanRevision = `BEGIN UPDATE site_cc_ban_revision SET revision=revision+1 WHERE slot=1; END`

// CCAutoBan is a site's policy for repeated rejections by its CC limiter.
type CCAutoBan struct {
	Mode          string `json:"mode"`
	WindowSeconds int    `json:"window_seconds"`
	Rejections    int    `json:"rejections"`
	BanSeconds    int    `json:"ban_seconds"`
}

func (c CCAutoBan) Validate(rate int) error {
	if c == (CCAutoBan{}) {
		return nil
	}
	if c.Mode != "off" && c.Mode != "observe" && c.Mode != "block" {
		return fmt.Errorf("CC 自动封禁模式无效")
	}
	if c.WindowSeconds < 1 || c.WindowSeconds > 300 || c.Rejections < 1 || c.Rejections > 1000 || c.BanSeconds < 1 || c.BanSeconds > 86400 {
		return fmt.Errorf("CC 自动封禁须设置 1–300 秒统计窗口、1–1000 次拒绝和 1–86400 秒封禁时长")
	}
	if c.Mode != "off" && rate <= 0 {
		return fmt.Errorf("启用 CC 自动封禁前须设置站点 CC 限频")
	}
	return nil
}

func (c CCAutoBan) Value() (driver.Value, error) {
	if c == (CCAutoBan{}) {
		return "", nil
	}
	data, err := json.Marshal(c)
	return string(data), err
}

func (c *CCAutoBan) Scan(value any) error {
	raw, ok := value.(string)
	if !ok {
		return fmt.Errorf("invalid CC auto-ban column type %T", value)
	}
	*c = CCAutoBan{}
	if raw == "" {
		return nil
	}
	return json.Unmarshal([]byte(raw), c)
}

type SiteCCBan struct {
	SiteID           int64     `json:"site_id"`
	Domain           string    `json:"domain"`
	IP               string    `json:"client_ip"`
	RequestID        string    `json:"req_id"`
	ExpiresAt        time.Time `json:"expires_at"`
	FirstRejectionAt time.Time `json:"-"`
	ObservedRevision int64     `json:"-"`
}

// ActivateSiteCCBan keeps any unexpired record, including its original request ID
// and expiry. Requests using a superseded site policy cannot start a new ban.
func (s *Store) ActivateSiteCCBan(ctx context.Context, proposed SiteCCBan, policy CCAutoBan, rate, burst int, now time.Time) (SiteCCBan, error) {
	active := proposed
	var expires int64
	firstRejection := proposed.FirstRejectionAt
	if firstRejection.IsZero() {
		firstRejection = now
	}
	err := s.DB.QueryRowContext(ctx, `INSERT INTO site_cc_bans(site_id,ip,request_id,expires_at)
		SELECT id,?,?,? FROM sites WHERE id=? AND enabled=1 AND cc_auto_ban=? AND cc_rate=? AND cc_burst=?
		AND NOT EXISTS (SELECT 1 FROM site_cc_ban_releases r
			WHERE r.site_id=sites.id AND r.ip=? AND r.revision>? AND r.released_at>=?)
		ON CONFLICT(site_id,ip) DO UPDATE SET
			request_id=CASE WHEN site_cc_bans.expires_at<=? THEN excluded.request_id ELSE site_cc_bans.request_id END,
			expires_at=CASE WHEN site_cc_bans.expires_at<=? THEN excluded.expires_at ELSE site_cc_bans.expires_at END
		RETURNING request_id,expires_at`, proposed.IP, proposed.RequestID, proposed.ExpiresAt.UnixMilli(),
		proposed.SiteID, policy, rate, burst, proposed.IP, proposed.ObservedRevision, firstRejection.UnixNano(), now.UnixMilli(), now.UnixMilli()).Scan(&active.RequestID, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return SiteCCBan{}, nil
	}
	if err != nil {
		return SiteCCBan{}, err
	}
	active.ExpiresAt = time.UnixMilli(expires)
	return active, nil
}

func (s *Store) SiteCCBanRevision() (int64, error) {
	var revision int64
	err := s.DB.QueryRow(`SELECT revision FROM site_cc_ban_revision WHERE slot=1`).Scan(&revision)
	return revision, err
}

type SiteCCBanSnapshot struct {
	Revision int64
	Active   []SiteCCBan
	Released []SiteCCBanRelease
}

type SiteCCBanRelease struct {
	SiteID     int64
	IP         string
	ReleasedAt time.Time
}

// The revision, active rows and releases come from one SQLite read snapshot.
// Release markers let a worker reset its counter even if an entire ban starts
// and ends between two polls.
func (s *Store) ReadSiteCCBanSnapshot(now time.Time, sinceRevision int64) (SiteCCBanSnapshot, error) {
	rows, err := s.DB.Query(`SELECT r.revision,b.site_id,b.ip,b.request_id,b.expires_at
		FROM site_cc_ban_revision r LEFT JOIN site_cc_bans b ON b.expires_at>? WHERE r.slot=1
		UNION ALL SELECT r.revision,d.site_id,d.ip,NULL,d.released_at
		FROM site_cc_ban_revision r CROSS JOIN site_cc_ban_releases d WHERE r.slot=1 AND d.revision>?`,
		now.UnixMilli(), sinceRevision)
	if err != nil {
		return SiteCCBanSnapshot{}, err
	}
	defer rows.Close()
	var snapshot SiteCCBanSnapshot
	for rows.Next() {
		var siteID, expires sql.NullInt64
		var ip, requestID sql.NullString
		if err := rows.Scan(&snapshot.Revision, &siteID, &ip, &requestID, &expires); err != nil {
			return SiteCCBanSnapshot{}, err
		}
		if !siteID.Valid {
			continue
		}
		if requestID.Valid {
			snapshot.Active = append(snapshot.Active, SiteCCBan{SiteID: siteID.Int64, IP: ip.String,
				RequestID: requestID.String, ExpiresAt: time.UnixMilli(expires.Int64)})
		} else {
			snapshot.Released = append(snapshot.Released, SiteCCBanRelease{SiteID: siteID.Int64, IP: ip.String,
				ReleasedAt: time.Unix(0, expires.Int64)})
		}
	}
	return snapshot, rows.Err()
}

func (s *Store) ListActiveSiteCCBans(ctx context.Context, now time.Time, ip string, limit, offset int) ([]SiteCCBan, error) {
	query := `SELECT b.site_id,s.domain,b.ip,b.request_id,b.expires_at
		FROM site_cc_bans b JOIN sites s ON s.id=b.site_id WHERE b.expires_at>?`
	args := []any{now.UnixMilli()}
	if ip != "" {
		query += ` AND b.ip=?`
		args = append(args, ip)
	}
	query += ` ORDER BY b.expires_at DESC,b.site_id,b.ip LIMIT ? OFFSET ?`
	rows, err := s.DB.QueryContext(ctx, query, append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	active := []SiteCCBan{}
	for rows.Next() {
		var ban SiteCCBan
		var expires int64
		if err := rows.Scan(&ban.SiteID, &ban.Domain, &ban.IP, &ban.RequestID, &expires); err != nil {
			return nil, err
		}
		ban.ExpiresAt = time.UnixMilli(expires)
		active = append(active, ban)
	}
	return active, rows.Err()
}

func (s *Store) ReleaseSiteCCBan(siteID int64, ip, requestID string, now time.Time) (bool, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	result, err := tx.Exec(`DELETE FROM site_cc_bans WHERE site_id=? AND ip=? AND request_id=? AND expires_at>?`,
		siteID, ip, requestID, now.UnixMilli())
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	if _, err := tx.Exec(`INSERT INTO site_cc_ban_releases(site_id,ip,revision,released_at)
		SELECT ?,?,revision,? FROM site_cc_ban_revision WHERE slot=1
		ON CONFLICT(site_id,ip) DO UPDATE SET revision=excluded.revision,released_at=excluded.released_at`, siteID, ip, time.Now().UnixNano()); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) PruneSiteCCBans(now time.Time) error {
	if _, err := s.DB.Exec(`DELETE FROM site_cc_bans WHERE expires_at<=?`, now.UnixMilli()); err != nil {
		return err
	}
	_, err := s.DB.Exec(`DELETE FROM site_cc_ban_releases WHERE released_at<=?`, now.Add(-5*time.Minute).UnixNano())
	return err
}
