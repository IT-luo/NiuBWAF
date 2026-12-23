package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

func (s *Store) ManagedCertificateAlertSites(ctx context.Context, certID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT s.id FROM managed_certificate_sites b
		JOIN sites s ON s.id=b.site_id AND s.domain=b.domain WHERE b.certificate_id=?`, certID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sites []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		sites = append(sites, id)
	}
	return sites, rows.Err()
}

// AlertAttackPeaks returns the largest count in any window ending in the given
// interval. Site zero represents the combined count in global mode.
func (s *Store) AlertAttackPeaks(ctx context.Context, firstEnd, end time.Time, window time.Duration, bySite bool) (map[int64]int, error) {
	since, until := firstEnd.Add(-window).Format(time.DateTime), end.Format(time.DateTime)
	query := `SELECT 0, ts, COUNT(*) FROM attack_logs WHERE ts BETWEEN ? AND ? AND status<>200 GROUP BY ts`
	if bySite {
		query = `SELECT site_id, ts, COUNT(*) FROM attack_logs WHERE ts BETWEEN ? AND ? AND site_id>0 AND status<>200 GROUP BY site_id, ts`
	}
	rows, err := s.DB.QueryContext(ctx, query, since, until)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make(map[int64]map[string]int)
	add := func(siteID int64, stamp string, n int) {
		if counts[siteID] == nil {
			counts[siteID] = make(map[string]int)
		}
		counts[siteID][stamp] += n
	}
	for rows.Next() {
		var siteID int64
		var stamp string
		var count int
		if err := rows.Scan(&siteID, &stamp, &count); err != nil {
			return nil, err
		}
		add(siteID, stamp, count)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if s.files != nil {
		if bySite {
			err = s.files.eachSiteAlertCount(ctx, since, until, add)
		} else {
			err = s.files.eachSummary(since, func(_ logSegment, summary *attackSummary) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				for stamp, count := range summary.seconds {
					if stamp >= since && stamp <= until {
						add(0, stamp, count)
					}
				}
				return nil
			})
		}
	}
	if err != nil {
		return nil, err
	}
	peaks := make(map[int64]int, len(counts))
	for siteID, seconds := range counts {
		peaks[siteID] = alertWindowPeak(seconds, firstEnd, window)
	}
	return peaks, nil
}

func alertWindowPeak(counts map[string]int, firstEnd time.Time, window time.Duration) int {
	type sample struct {
		at time.Time
		n  int
	}
	samples := make([]sample, 0, len(counts))
	for stamp, count := range counts {
		if at, err := time.ParseInLocation(time.DateTime, stamp, firstEnd.Location()); err == nil {
			samples = append(samples, sample{at: at, n: count})
		}
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i].at.Before(samples[j].at) })
	left, total, peak := 0, 0, 0
	for i, entry := range samples {
		total += entry.n
		// Several buckets may precede the first completed window.
		if i+1 < len(samples) && !samples[i+1].at.After(firstEnd) {
			continue
		}
		windowEnd := entry.at
		if windowEnd.Before(firstEnd) {
			windowEnd = firstEnd
		}
		cutoff := windowEnd.Add(-window)
		for left <= i && samples[left].at.Before(cutoff) {
			total -= samples[left].n
			left++
		}
		peak = max(peak, total)
	}
	return peak
}

const (
	AlertAttackSpike       = "attack_spike"
	AlertCertificateExpiry = "certificate_expiry"
	AlertAutoShield        = "auto_shield"
	AlertSubscriptionsMode = "subscriptions"
	alertDeliveryLimit     = 1000
)

var (
	ErrAlertSubscriptionInvalid  = errors.New("站点、事件或通知渠道无效")
	ErrAlertSubscriptionConflict = errors.New("该站点和事件已有订阅，或已达到订阅上限")
)

func AlertChannels() []string { return []string{"webhook", "dingtalk", "wecom"} }

func ValidAlertEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

type AlertSubscription struct {
	ID       int64    `json:"id"`
	SiteID   int64    `json:"site_id"`
	Event    string   `json:"event"`
	Channels []string `json:"channels"`
	Enabled  bool     `json:"enabled"`
}

type AlertDelivery struct {
	ID      int64   `json:"id"`
	SiteID  int64   `json:"site_id"`
	SiteIDs []int64 `json:"site_ids,omitempty"`
	Event   string  `json:"event"`
	Channel string  `json:"channel"`
	Result  string  `json:"result"`
	Reason  string  `json:"reason,omitempty"`
	Time    string  `json:"time"`
}

func (s *Store) migrateAlertSubscriptions() error {
	_, err := s.DB.Exec(`
		CREATE TABLE IF NOT EXISTS alert_subscriptions (
			id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, event TEXT NOT NULL,
			channels TEXT NOT NULL, enabled INTEGER NOT NULL, UNIQUE(site_id,event)
		);
		CREATE TRIGGER IF NOT EXISTS remove_site_alert_subscriptions AFTER DELETE ON sites
		BEGIN DELETE FROM alert_subscriptions WHERE site_id=OLD.id; END;
		CREATE TABLE IF NOT EXISTS alert_deliveries (
			id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, event TEXT NOT NULL,
			channel TEXT NOT NULL, result TEXT NOT NULL, reason TEXT NOT NULL, time TEXT NOT NULL
		);
	`)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(`ALTER TABLE alert_deliveries ADD COLUMN site_ids TEXT NOT NULL DEFAULT '[]'`)
	if err != nil && !strings.Contains(err.Error(), "duplicate column name: site_ids") {
		return err
	}
	return nil
}

func (s *Store) AlertRoutingMode() string {
	if s.GetSetting("alert_routing_mode") == AlertSubscriptionsMode {
		return AlertSubscriptionsMode
	}
	return "legacy"
}

func (s *Store) ListAlertSubscriptions() ([]AlertSubscription, error) {
	rows, err := s.DB.Query(`SELECT id,site_id,event,channels,enabled FROM alert_subscriptions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []AlertSubscription{}
	for rows.Next() {
		var item AlertSubscription
		var channels string
		if err := rows.Scan(&item.ID, &item.SiteID, &item.Event, &channels, &item.Enabled); err != nil {
			return nil, err
		}
		item.Channels = strings.Split(channels, ",")
		list = append(list, item)
	}
	return list, rows.Err()
}

func (s *Store) SaveAlertSubscription(item *AlertSubscription) error {
	candidate := *item
	if err := s.editAlertRoutes(func(tx *sql.Tx) error { return saveAlertSubscription(tx, &candidate) }); err != nil {
		return err
	}
	item.ID = candidate.ID
	return nil
}

func saveAlertSubscription(db configWriter, item *AlertSubscription) error {
	switch item.Event {
	case AlertAttackSpike, AlertCertificateExpiry, AlertAutoShield:
	default:
		return ErrAlertSubscriptionInvalid
	}
	validChannels := AlertChannels()
	if item.SiteID < 0 || len(item.Channels) == 0 || len(item.Channels) > len(validChannels) {
		return ErrAlertSubscriptionInvalid
	}
	selected := make(map[string]bool)
	for _, channel := range item.Channels {
		if selected[channel] || !slices.Contains(validChannels, channel) {
			return ErrAlertSubscriptionInvalid
		}
		selected[channel] = true
	}
	channels := strings.Join(item.Channels, ",")
	if item.SiteID != 0 {
		var exists bool
		if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM sites WHERE id=?)`, item.SiteID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrAlertSubscriptionInvalid
		}
	}
	if item.ID == 0 {
		res, err := db.Exec(`INSERT INTO alert_subscriptions (site_id,event,channels,enabled)
			SELECT ?,?,?,? WHERE (SELECT COUNT(*) FROM alert_subscriptions)<300
			AND (?=0 OR EXISTS(SELECT 1 FROM sites WHERE id=?)) ON CONFLICT(site_id,event) DO NOTHING`,
			item.SiteID, item.Event, channels, item.Enabled, item.SiteID, item.SiteID)
		if err := alertMutationResult(res, err, ErrAlertSubscriptionConflict); err != nil {
			return err
		}
		item.ID, err = res.LastInsertId()
		return err
	}
	var exists bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM alert_subscriptions WHERE id=?)`, item.ID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return sql.ErrNoRows
	}
	res, err := db.Exec(`UPDATE OR IGNORE alert_subscriptions SET site_id=?,event=?,channels=?,enabled=?
		WHERE id=? AND (?=0 OR EXISTS(SELECT 1 FROM sites WHERE id=?))`,
		item.SiteID, item.Event, channels, item.Enabled, item.ID, item.SiteID, item.SiteID)
	return alertMutationResult(res, err, ErrAlertSubscriptionConflict)
}

func (s *Store) DeleteAlertSubscription(id int64) error {
	return s.editAlertRoutes(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM alert_subscriptions WHERE id=?`, id)
		return alertMutationResult(res, err, sql.ErrNoRows)
	})
}

var ErrLastAlertRoute = errors.New("订阅模式至少需要一条有效告警订阅。请先添加可用订阅或切回原有通知模式")

// alertRoutes reports whether the persisted mode uses subscriptions and at
// least one enabled subscription has a valid configured HTTPS destination.
func alertRoutes(db configWriter) (active, usable bool, err error) {
	var mode string
	err = db.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='alert_routing_mode'),'')`).Scan(&mode)
	if err != nil || mode != AlertSubscriptionsMode {
		return false, false, err
	}
	for _, channel := range AlertChannels() {
		var endpoint string
		var enabled bool
		err := db.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key=?),''),
			EXISTS(SELECT 1 FROM alert_subscriptions WHERE enabled=1 AND instr(',' || channels || ',', ?) > 0)`,
			"alert_"+channel, ","+channel+",").Scan(&endpoint, &enabled)
		if err != nil {
			return true, false, err
		}
		if enabled && ValidAlertEndpoint(strings.TrimSpace(endpoint)) {
			return true, true, nil
		}
	}
	return true, false, nil
}

func checkAlertRoutes(db configWriter, requireUsable bool) error {
	if !requireUsable {
		return nil
	}
	active, usable, err := alertRoutes(db)
	if err == nil && active && !usable {
		return ErrLastAlertRoute
	}
	return err
}

func (s *Store) editAlertRoutes(edit func(*sql.Tx) error) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockRuntimeWriter(tx); err != nil {
		return err
	}
	_, usable, err := alertRoutes(tx)
	if err != nil {
		return err
	}
	if err := edit(tx); err != nil {
		return err
	}
	if err := checkAlertRoutes(tx, usable); err != nil {
		return err
	}
	return tx.Commit()
}

func alertMutationResult(res sql.Result, err, zero error) error {
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err == nil && changed == 0 {
		return zero
	}
	return err
}

// RecordAlertDelivery persists only structured result codes and never stores endpoint or payload data.
func (s *Store) RecordAlertDelivery(item AlertDelivery) error {
	switch item.Event {
	case AlertAttackSpike, AlertCertificateExpiry, AlertAutoShield, "test":
	default:
		item.Event = "inspection"
	}
	if !slices.Contains(AlertChannels(), item.Channel) {
		return ErrAlertSubscriptionInvalid
	}
	switch item.Reason {
	case "":
		item.Result = "delivered"
	case "not_configured":
		item.Result = "skipped"
	case "invalid_endpoint", "invalid_payload", "timeout", "request_failed", "http_error", "rejected":
		item.Result = "failed"
	default:
		item.Result, item.Reason = "failed", "request_failed"
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	siteIDs, err := json.Marshal(item.SiteIDs)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO alert_deliveries(site_id,event,channel,result,reason,time,site_ids) VALUES(?,?,?,?,?,?,?)`,
		item.SiteID, item.Event, item.Channel, item.Result, item.Reason, time.Now().UTC().Format(time.RFC3339), string(siteIDs)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM alert_deliveries WHERE id <=
		(SELECT id FROM alert_deliveries ORDER BY id DESC LIMIT 1 OFFSET ?)`, alertDeliveryLimit); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListAlertDeliveries(limit int) ([]AlertDelivery, error) {
	rows, err := s.DB.Query(`SELECT id,site_id,event,channel,result,reason,time,site_ids FROM alert_deliveries ORDER BY id DESC LIMIT ?`, max(1, min(limit, 100)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []AlertDelivery{}
	for rows.Next() {
		var item AlertDelivery
		var siteIDs string
		if err := rows.Scan(&item.ID, &item.SiteID, &item.Event, &item.Channel, &item.Result, &item.Reason, &item.Time, &siteIDs); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(siteIDs), &item.SiteIDs); err != nil {
			return nil, err
		}
		list = append(list, item)
	}
	return list, rows.Err()
}
