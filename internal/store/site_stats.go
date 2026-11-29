package store

import (
	"context"
	"database/sql"
	"time"
)

type SiteStats struct {
	Domain            string  `json:"domain"`
	Enabled           bool    `json:"enabled"`
	TodayReqs         int64   `json:"today_reqs"`
	TodayBlocks       int64   `json:"today_blocks"`
	PreviousMinuteQPS float64 `json:"previous_minute_qps"`
}

func (s *Store) SiteStats(ctx context.Context) ([]SiteStats, error) {
	return s.siteStatsAt(ctx, time.Now())
}

func (s *Store) siteStatsAt(ctx context.Context, now time.Time) ([]SiteStats, error) {
	const minute = "2006-01-02 15:04"
	today := now.Format("2006-01-02") + " 00:00"
	tomorrow := now.AddDate(0, 0, 1).Format("2006-01-02") + " 00:00"
	previous := now.Add(-time.Minute).Format(minute)
	// Query committed batches only. No locks on the request path or reads from
	// the attack logs are needed, in either log storage mode.
	rows, err := s.DB.QueryContext(ctx, `WITH totals AS (
		SELECT site_id,
			SUM(CASE WHEN minute >= :today THEN reqs ELSE 0 END) AS reqs,
			SUM(CASE WHEN minute >= :today THEN blocks ELSE 0 END) AS blocks,
			SUM(CASE WHEN minute = :previous THEN reqs ELSE 0 END) AS previous_reqs
		FROM traffic WHERE minute >= min(:today,:previous) AND minute < :tomorrow
		GROUP BY site_id
	)
	SELECT s.domain,COALESCE(s.enabled,0),COALESCE(t.reqs,0),COALESCE(t.blocks,0),COALESCE(t.previous_reqs,0)/60.0
	FROM sites s LEFT JOIN totals t ON t.site_id=s.id
	ORDER BY 3 DESC,4 DESC,s.domain`, sql.Named("today", today), sql.Named("previous", previous), sql.Named("tomorrow", tomorrow))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stats := []SiteStats{}
	for rows.Next() {
		var site SiteStats
		if err := rows.Scan(&site.Domain, &site.Enabled, &site.TodayReqs, &site.TodayBlocks, &site.PreviousMinuteQPS); err != nil {
			return nil, err
		}
		stats = append(stats, site)
	}
	return stats, rows.Err()
}
