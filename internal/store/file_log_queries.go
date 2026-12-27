package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"niubwaf/internal/statefile"
)

type localLogs struct {
	attack    fileLog
	audit     fileLog
	summaryMu sync.Mutex
	summaries map[string]*attackSummary
	alertMu   sync.Mutex
	alerts    map[string]*fileAlertCounts
}

func openLocalLogs(dir string) (*localLogs, error) {
	attack, err := openFileLog(filepath.Join(dir, "attack"), 512<<20)
	if err != nil {
		return nil, err
	}
	audit, err := openFileLog(filepath.Join(dir, "audit"), 64<<20)
	if err != nil {
		return nil, err
	}
	attack.durable = true
	audit.durable = true
	return &localLogs{attack: attack, audit: audit, summaries: make(map[string]*attackSummary)}, nil
}

func (s *Store) setupFileLogs(dir string) error {
	if !s.fileWrites {
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
	}
	var err error
	s.files, err = openLocalLogs(dir)
	if err != nil {
		return err
	}
	if s.fileWrites {
		// Persist the audit and logs directory entries, including on first use.
		if err := errors.Join(statefile.SyncDirectory(dir), statefile.SyncDirectory(filepath.Dir(dir))); err != nil {
			return err
		}
	}
	streams := []struct {
		table string
		file  *fileLog
	}{{"attack_logs", &s.files.attack}, {"audit_logs", &s.files.audit}}
	for _, stream := range streams {
		if s.fileWrites {
			err := s.DB.QueryRow(`SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name=?),0)`, stream.table).Scan(&stream.file.floor)
			if err != nil {
				return err
			}
			continue
		}
		segments, err := stream.file.segments()
		if err != nil {
			return err
		}
		if len(segments) == 0 {
			continue
		}
		last, _, err := stream.file.lastEntry(segments[len(segments)-1])
		if err != nil {
			return err
		}
		// Keep collector cursors increasing when the next event is written by
		// SQLite. The reverse switch reads this same sequence as its ID floor.
		tx, err := s.DB.Begin()
		if err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE sqlite_sequence SET seq=MAX(seq, ?) WHERE name=?`, last, stream.table); err == nil {
			_, err = tx.Exec(`INSERT INTO sqlite_sequence(name,seq) SELECT ?,? WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name=?)`, stream.table, last, stream.table)
		}
		if err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) eachFileAttack(ctx context.Context, since string, visit func(*AttackLog) error) error {
	if s.files == nil {
		return nil
	}
	return scanLogFile(ctx, s.files.attack, since, func(item *AttackLog) error {
		if item.Ts < since {
			return nil
		}
		item.RedactQuery()
		return visit(item)
	})
}

// AttackByRequestID prefers a final event over a rule observation, even when
// a rule observation was written later for the same request.
func (s *Store) AttackByRequestID(ctx context.Context, id string) (AttackLog, error) {
	var local AttackLog
	err := s.eachFileAttack(ctx, "", func(item *AttackLog) error {
		if item.ReqID == id {
			if item.Status != 200 {
				local = *item
				return errStopLogScan
			}
			if local.ID == 0 {
				local = *item
			}
		}
		return nil
	})
	if err != nil {
		return local, err
	}
	var legacy AttackLog
	err = s.DB.QueryRowContext(ctx, `SELECT id, COALESCE(ts,''), COALESCE(domain,''), COALESCE(method,''),
		COALESCE(action,''), COALESCE(rule_id,0), COALESCE(status,0), COALESCE(msg,''), COALESCE(url,'')
		FROM attack_logs WHERE req_id=? ORDER BY CASE WHEN status=200 THEN 1 ELSE 0 END, id DESC LIMIT 1`, id).
		Scan(&legacy.ID, &legacy.Ts, &legacy.Domain, &legacy.Method, &legacy.Action, &legacy.RuleID, &legacy.Status, &legacy.Msg, &legacy.URL)
	legacy.RedactQuery()
	if local.ID != 0 && (errors.Is(err, sql.ErrNoRows) || (err == nil &&
		((local.Status != 200 && legacy.Status == 200) || ((local.Status == 200) == (legacy.Status == 200) && local.ID > legacy.ID)))) {
		return local, nil
	}
	return legacy, err
}

func matchFileAttacks(ip, domain, action string) func(*AttackLog) bool {
	var ipPattern, domainPattern *regexp.Regexp
	if ip != "" && net.ParseIP(ip) == nil {
		if strings.Trim(ip, "0123456789abcdefABCDEF.:") == "" {
			ipPattern = logLike(ip + "%")
		} else {
			ipPattern = logLike("%" + ip + "%")
		}
	}
	if domain != "" {
		if isFullHost(domain) {
			domain = strings.ToLower(domain)
		} else {
			domainPattern = logLike("%" + domain + "%")
		}
	}
	return func(item *AttackLog) bool {
		return (ip == "" || (ipPattern == nil && item.ClientIP == ip) || (ipPattern != nil && ipPattern.MatchString(item.ClientIP))) &&
			(domain == "" || (domainPattern == nil && item.Domain == domain) || (domainPattern != nil && domainPattern.MatchString(item.Domain))) &&
			(action == "" || item.Action == action)
	}
}

func logLike(pattern string) *regexp.Regexp {
	re, err := regexp.Compile("(?is)^" + strings.NewReplacer("%", ".*", "_", ".").Replace(regexp.QuoteMeta(pattern)) + "$")
	if err != nil {
		return regexp.MustCompile("a^")
	}
	return re
}

func (s *Store) mixedAttackPage(where string, args []any, ip, domain, action, from, to string, attackOnly bool, limit, offset int, countTotal bool, through *AttackLogIDs) ([]AttackLog, int, error) {
	list := []AttackLog{}
	match := matchFileAttacks(ip, domain, action)
	total := 0
	unfiltered := countTotal && ip == "" && domain == "" && action == "" && from == "" && to == ""
	if unfiltered {
		if err := s.files.eachSummary("", func(_ logSegment, summary *attackSummary) error {
			if attackOnly {
				total += summary.blocked
			} else {
				total += summary.total
			}
			return nil
		}); err != nil {
			return nil, 0, err
		}
		var legacyTotal int
		if err := s.DB.QueryRow(`SELECT COUNT(*) FROM attack_logs`+where, args...).Scan(&legacyTotal); err != nil {
			return nil, 0, err
		}
		total += legacyTotal
		if limit == 0 || offset >= total {
			return list, total, nil
		}
	}
	seen := 0
	err := s.walkMixedAttacks(context.Background(), where, args, from, true, func(item *AttackLog) bool {
		return (through == nil || item.ID <= through.File) && (from == "" || item.Ts >= from) &&
			(to == "" || item.Ts <= to) && (!attackOnly || item.Status != 200) && match(item)
	}, func(item *AttackLog) error {
		if seen >= offset && (limit < 0 || len(list) < limit) {
			list = append(list, *item)
		}
		seen++
		if (unfiltered || !countTotal) && len(list) == limit {
			return errStopLogScan
		}
		return nil
	})
	if !unfiltered {
		total = seen
	}
	return list, total, err
}

// Both streams are already ordered. Keep one SQLite row in memory while
// walking NDJSON so a switch of storage mode does not change paging or export.
func (s *Store) walkMixedAttacks(ctx context.Context, where string, args []any, since string, redactLegacy bool,
	matchFile func(*AttackLog) bool, visit func(*AttackLog) error) error {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,ts,site_id,domain,client_ip,country,method,url,action,rule_id,msg,severity,status,req_id,query_redacted
		FROM attack_logs`+where+` ORDER BY id DESC`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var pending *AttackLog
	advance := func() error {
		pending = nil
		if !rows.Next() {
			return rows.Err()
		}
		var item AttackLog
		if err := rows.Scan(&item.ID, &item.Ts, &item.SiteID, &item.Domain, &item.ClientIP, &item.Country,
			&item.Method, &item.URL, &item.Action, &item.RuleID, &item.Msg, &item.Severity, &item.Status, &item.ReqID, &item.QueryRedacted); err != nil {
			return err
		}
		if redactLegacy {
			item.RedactQuery()
		}
		pending = &item
		return nil
	}
	if err := advance(); err != nil {
		return err
	}
	stopped := false
	consume := func(item *AttackLog) error {
		err := visit(item)
		stopped = errors.Is(err, errStopLogScan)
		return err
	}
	err = s.eachFileAttack(ctx, since, func(item *AttackLog) error {
		if !matchFile(item) {
			return nil
		}
		for pending != nil && pending.ID > item.ID {
			if err := consume(pending); err != nil {
				return err
			}
			if err := advance(); err != nil {
				return err
			}
		}
		return consume(item)
	})
	if err != nil || stopped {
		return err
	}
	for pending != nil {
		if err := consume(pending); err != nil {
			if stopped {
				return nil
			}
			return err
		}
		if err := advance(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) clearFileAttacks() (int64, error) {
	if s.files == nil {
		return 0, nil
	}
	l := s.files.attack
	var removed int64
	err := l.locked(func() error {
		segments, err := l.segments()
		if err != nil {
			return err
		}
		for _, segment := range segments {
			var count int64
			if err := l.forward(segment, func([]byte) error { count++; return nil }); err != nil {
				return err
			}
			if err := os.Remove(filepath.Join(l.dir, segment.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			removed += count
		}
		return nil
	})
	return removed, err
}

func (s *Store) fileAuditAfter(id int64, limit int) ([]AuditLog, error) {
	list := []AuditLog{}
	if s.files == nil || limit == 0 {
		return list, nil
	}
	l := s.files.audit
	segments, err := l.segments()
	if err != nil {
		return nil, err
	}
	for i, segment := range segments {
		if i+1 < len(segments) && segments[i+1].id <= id {
			continue
		}
		err := l.forward(segment, func(data []byte) error {
			var entry AuditLog
			if err := json.Unmarshal(data, &entry); err != nil {
				return err
			}
			if entry.ID > id {
				list = append(list, entry)
			}
			if len(list) == limit {
				return errStopLogScan
			}
			return nil
		})
		if errors.Is(err, errStopLogScan) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return list, nil
}

func mergeAuditLogs(first, second []AuditLog, limit int, descending bool) []AuditLog {
	capacity := len(first) + len(second)
	if limit >= 0 {
		capacity = min(limit, capacity)
	}
	result := make([]AuditLog, 0, capacity)
	for (len(first) > 0 || len(second) > 0) && len(result) != limit {
		if len(second) == 0 || (len(first) > 0 && (first[0].ID > second[0].ID) == descending) {
			result = append(result, first[0])
			first = first[1:]
		} else {
			result = append(result, second[0])
			second = second[1:]
		}
	}
	return result
}
