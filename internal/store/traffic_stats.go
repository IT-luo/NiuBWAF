package store

import (
	"context"
	"database/sql"
	"log"
	"strings"
	"time"
)

type TrendPoint struct {
	Minute string `json:"minute"`
	Reqs   int64  `json:"reqs"`
	Blocks int64  `json:"blocks"`
}

// Install the rollup and backfill under one SQLite write transaction. Triggers
// also cover writes from an older worker during a rolling upgrade.
func (s *Store) initTrafficDaily() error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS traffic_daily(day TEXT PRIMARY KEY, reqs INTEGER NOT NULL, blocks INTEGER NOT NULL)`); err != nil {
		return err
	}
	var installed bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='traffic_daily_insert')`).Scan(&installed); err != nil {
		return err
	}
	if !installed {
		_, err = tx.Exec(`INSERT INTO traffic_daily SELECT substr(minute,1,10), COALESCE(SUM(reqs),0), COALESCE(SUM(blocks),0)
			FROM traffic GROUP BY substr(minute,1,10);
		CREATE TRIGGER traffic_daily_insert AFTER INSERT ON traffic BEGIN
			INSERT INTO traffic_daily VALUES(substr(new.minute,1,10),coalesce(new.reqs,0),coalesce(new.blocks,0))
			ON CONFLICT(day) DO UPDATE SET reqs=reqs+excluded.reqs, blocks=blocks+excluded.blocks;
		END;
		CREATE TRIGGER traffic_daily_update AFTER UPDATE ON traffic BEGIN
			UPDATE traffic_daily SET reqs=reqs-coalesce(old.reqs,0), blocks=blocks-coalesce(old.blocks,0) WHERE day=substr(old.minute,1,10);
			INSERT INTO traffic_daily VALUES(substr(new.minute,1,10),coalesce(new.reqs,0),coalesce(new.blocks,0))
			ON CONFLICT(day) DO UPDATE SET reqs=reqs+excluded.reqs, blocks=blocks+excluded.blocks;
		END;
		CREATE TRIGGER traffic_daily_delete AFTER DELETE ON traffic BEGIN
			UPDATE traffic_daily SET reqs=reqs-coalesce(old.reqs,0), blocks=blocks-coalesce(old.blocks,0) WHERE day=substr(old.minute,1,10);
		END;`)
		if err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.dailyStats = true
	return nil
}

type trendCacheEntry struct {
	hours   int
	since   string
	expires time.Time
	points  []TrendPoint
}

func (s *Store) Trend(hours int) ([]TrendPoint, error) {
	return s.TrendContext(context.Background(), hours)
}

func (s *Store) TrendContext(ctx context.Context, hours int) ([]TrendPoint, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	since := time.Now().Add(-time.Duration(hours) * time.Hour).Format("2006-01-02 15:04")
	s.trendMu.Lock()
	c := s.trendCache
	s.trendMu.Unlock()
	if c.hours == hours && c.since == since && time.Now().Before(c.expires) {
		return append([]TrendPoint{}, c.points...), nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT minute, SUM(reqs), SUM(blocks) FROM traffic WHERE minute>=? GROUP BY minute ORDER BY minute`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TrendPoint{}
	for rows.Next() {
		var p TrendPoint
		if err := rows.Scan(&p.Minute, &p.Reqs, &p.Blocks); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.trendMu.Lock()
	s.trendCache = trendCacheEntry{hours, since, time.Now().Add(time.Second), append([]TrendPoint{}, out...)}
	s.trendMu.Unlock()
	return out, nil
}

type Stats struct {
	Incomplete        bool   `json:"incomplete,omitempty"`
	TodayReqs         int64  `json:"today_reqs"`
	TodayBlocks       int64  `json:"today_blocks"`
	TotalReqs         int64  `json:"total_reqs"`
	TotalBlocks       int64  `json:"total_blocks"`
	DroppedAttackLogs uint64 `json:"dropped_attack_logs"`
}

func (s *Store) Stats() Stats { return s.StatsContext(context.Background()) }

func (s *Store) StatsContext(ctx context.Context) Stats {
	var st Stats
	now := time.Now()
	today := now.Format(time.DateOnly)
	tomorrow := now.AddDate(0, 0, 1).Format(time.DateOnly)
	// Reserve a connection before locking so a writer can return the last one.
	tx, snapshotErr := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if tx != nil {
		defer tx.Rollback()
	}
	addBatch := func(batch map[trafficKey]trafficVal) {
		for k, v := range batch {
			st.TotalReqs += v.reqs
			st.TotalBlocks += v.blocks
			if strings.HasPrefix(k.minute, today) {
				st.TodayReqs += v.reqs
				st.TodayBlocks += v.blocks
			}
		}
	}
	s.trafficStatsMu.RLock()
	if snapshotErr == nil {
		// The first read pins the WAL snapshot. Pair it with the memory
		// batches before permitting a flush to commit.
		var exists bool
		snapshotErr = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM traffic)`).Scan(&exists)
	}
	addBatch(s.flushingTraffic)
	s.tMu.Lock()
	addBatch(s.traffic)
	s.tMu.Unlock()
	s.trafficStatsMu.RUnlock()

	// The full history scan runs against the pinned snapshot without
	// blocking a writer from committing the batch captured above.
	if snapshotErr == nil {
		var persisted Stats
		query := `WITH today(reqs, blocks) AS (
		SELECT COALESCE(SUM(reqs),0), COALESCE(SUM(blocks),0) FROM traffic WHERE minute >= ? AND minute < ?
	), total(reqs, blocks) AS (
		SELECT COALESCE(SUM(reqs),0), COALESCE(SUM(blocks),0) FROM traffic
	)
	SELECT today.reqs, today.blocks, total.reqs, total.blocks FROM today CROSS JOIN total`
		if s.dailyStats {
			query = `SELECT COALESCE(SUM(reqs) FILTER (WHERE day>=?1 AND day<?2),0),
				COALESCE(SUM(blocks) FILTER (WHERE day>=?1 AND day<?2),0),
				COALESCE(SUM(reqs),0), COALESCE(SUM(blocks),0) FROM traffic_daily`
		}
		err := tx.QueryRowContext(ctx, query, today, tomorrow).
			Scan(&persisted.TodayReqs, &persisted.TodayBlocks, &persisted.TotalReqs, &persisted.TotalBlocks)
		snapshotErr = err
		if err == nil {
			st.TodayReqs += persisted.TodayReqs
			st.TodayBlocks += persisted.TodayBlocks
			st.TotalReqs += persisted.TotalReqs
			st.TotalBlocks += persisted.TotalBlocks
		}
	}
	if snapshotErr != nil {
		st.Incomplete = true
		log.Printf("流量统计不完整：%v", snapshotErr)
	}
	st.DroppedAttackLogs = s.StorageCounters().DroppedLogs()
	return st
}
