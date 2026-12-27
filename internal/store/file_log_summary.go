package store

import (
	"encoding/json"
	"strconv"
	"time"
)

const cachedLogSummaryKeys = 100_000

const (
	attackByIP = iota
	attackByRule
	attackByDomain
	attackByCountry
	attackCountDimensions
)

type attackSummary struct {
	readBytes int64
	total     int
	blocked   int
	earliest  string
	latest    string
	seconds   map[string]int
	scores    map[string]IPScore
	counts    [attackCountDimensions]map[string]int64
}

func newAttackSummary() *attackSummary {
	summary := &attackSummary{seconds: make(map[string]int), scores: make(map[string]IPScore)}
	for i := range summary.counts {
		summary.counts[i] = make(map[string]int64)
	}
	return summary
}

func (a *attackSummary) size() int {
	n := len(a.seconds) + len(a.scores)
	for _, counts := range a.counts {
		n += len(counts)
	}
	return n
}

func (a *attackSummary) add(item *AttackLog) {
	a.total++
	if item.Status == 200 {
		return
	}
	a.blocked++
	if a.earliest == "" || item.Ts < a.earliest {
		a.earliest = item.Ts
	}
	a.latest = max(a.latest, item.Ts)
	a.seconds[item.Ts]++
	addFileAttackScore(a.scores, item)
	rule, country := item.Msg, item.Country
	if rule == "" {
		rule = "规则" + strconv.Itoa(item.RuleID)
	}
	if country == "" {
		country = "未知"
	}
	a.counts[attackByIP][item.ClientIP]++
	a.counts[attackByRule][rule]++
	a.counts[attackByDomain][item.Domain]++
	a.counts[attackByCountry][country]++
}

func addFileAttackScore(scores map[string]IPScore, item *AttackLog) {
	if item.ClientIP == "" || item.Status == 200 {
		return
	}
	switch item.Action {
	case "waf", "resp", "semantic":
	default:
		return
	}
	weight := 1
	switch item.Severity {
	case "CRITICAL":
		weight = 3
	case "WARNING":
		weight = 2
	}
	mergeIPScore(scores, IPScore{IP: item.ClientIP, Score: weight, Count: 1, LastTs: item.Ts})
}

func mergeIPScore(scores map[string]IPScore, item IPScore) {
	value := scores[item.IP]
	value.IP = item.IP
	value.Score += item.Score
	value.Count += item.Count
	value.LastTs = max(value.LastTs, item.LastTs)
	scores[item.IP] = value
}

// Periodic dashboard, alert and reputation queries reuse summaries for sealed
// segments and decode only the new lines in a growing segment. The cache and
// reads are independent of the append lock and never hold the request queue.
func (l *localLogs) eachSummary(since string, visit func(logSegment, *attackSummary) error) error {
	l.summaryMu.Lock()
	defer l.summaryMu.Unlock()
	segments, err := l.attack.segments()
	if err != nil {
		return err
	}
	available := make(map[string]bool, len(segments))
	for _, segment := range segments {
		available[segment.name] = true
	}
	for name := range l.summaries {
		if !available[name] {
			delete(l.summaries, name)
		}
	}
	cached := 0
	for i := len(segments) - 1; i >= 0; i-- {
		segment := segments[i]
		summary := l.summaries[segment.name]
		if since != "" && i+1 < len(segments) && time.UnixMicro(segments[i+1].id).Local().Add(time.Second).Format(time.DateTime) < since {
			if summary != nil && cached+summary.size() <= cachedLogSummaryKeys {
				cached += summary.size()
			} else {
				delete(l.summaries, segment.name)
			}
			continue
		}
		if summary == nil || summary.readBytes > segment.size {
			summary = newAttackSummary()
		}
		err := l.attack.forwardFrom(segment, summary.readBytes, func(data []byte) error {
			var item AttackLog
			if err := json.Unmarshal(data, &item); err != nil {
				return err
			}
			summary.add(&item)
			summary.readBytes += int64(len(data))
			return nil
		})
		if err != nil {
			return err
		}
		if size := summary.size(); cached+size <= cachedLogSummaryKeys {
			l.summaries[segment.name] = summary
			cached += size
		} else {
			delete(l.summaries, segment.name)
		}
		if err := visit(segment, summary); err != nil {
			return err
		}
	}
	return nil
}

func (l *localLogs) scoresInRange(from, to string, scores map[string]IPScore) error {
	return l.eachSummary(from, func(segment logSegment, summary *attackSummary) error {
		if len(summary.scores) == 0 || summary.latest < from || summary.earliest > to {
			return nil
		}
		if summary.earliest >= from && summary.latest <= to {
			for _, score := range summary.scores {
				mergeIPScore(scores, score)
			}
			return nil
		}
		return l.attack.forward(segment, func(data []byte) error {
			var item AttackLog
			if err := json.Unmarshal(data, &item); err != nil {
				return err
			}
			if item.Ts >= from && item.Ts <= to {
				addFileAttackScore(scores, &item)
			}
			return nil
		})
	})
}
