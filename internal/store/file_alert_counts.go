package store

import (
	"context"
	"encoding/json"
	"time"
)

type fileAlertCounts struct {
	readBytes int64
	seconds   map[string]map[int64]int
}

// ClearSiteAttackAlertIndex releases the file index while site alerts are idle.
func (s *Store) ClearSiteAttackAlertIndex() {
	if s.files == nil {
		return
	}
	s.files.alertMu.Lock()
	s.files.alerts = nil
	s.files.alertMu.Unlock()
}

// Keep only segments that can overlap the alert window. Their counts are
// independent of dashboard statistics and advance with each complete line.
func (l *localLogs) eachSiteAlertCount(ctx context.Context, since, until string, visit func(int64, string, int)) error {
	l.alertMu.Lock()
	defer l.alertMu.Unlock()
	segments, err := l.attack.segments()
	if err != nil {
		return err
	}
	if l.alerts == nil {
		l.alerts = make(map[string]*fileAlertCounts)
	}
	retained := make(map[string]bool, len(segments))
	for i := len(segments) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return err
		}
		if i+1 < len(segments) && time.UnixMicro(segments[i+1].id).Local().Add(time.Second).Format(time.DateTime) < since {
			break
		}
		segment := segments[i]
		retained[segment.name] = true
		counts := l.alerts[segment.name]
		if counts == nil || counts.readBytes > segment.size {
			counts = &fileAlertCounts{seconds: make(map[string]map[int64]int)}
			l.alerts[segment.name] = counts
		}
		err := l.attack.forwardFrom(segment, counts.readBytes, func(line []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			var entry struct {
				Ts     string `json:"ts"`
				SiteID int64  `json:"site_id"`
				Status int    `json:"status"`
			}
			if err := json.Unmarshal(line, &entry); err != nil {
				return err
			}
			if entry.Status != 200 && entry.SiteID > 0 {
				if counts.seconds[entry.Ts] == nil {
					counts.seconds[entry.Ts] = make(map[int64]int)
				}
				counts.seconds[entry.Ts][entry.SiteID]++
			}
			counts.readBytes += int64(len(line))
			return nil
		})
		if err != nil {
			return err
		}
		for stamp, siteCounts := range counts.seconds {
			if stamp >= since && stamp <= until {
				for siteID, count := range siteCounts {
					visit(siteID, stamp, count)
				}
			}
		}
	}
	for name := range l.alerts {
		if !retained[name] {
			delete(l.alerts, name)
		}
	}
	return nil
}
