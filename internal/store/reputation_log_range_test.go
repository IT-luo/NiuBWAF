package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestReputationLogRangeInBothStorageModes(t *testing.T) {
	for _, mode := range []string{LogStorageSQLite, LogStorageFile} {
		t.Run(mode, func(t *testing.T) {
			s, err := OpenWithLogStorage(filepath.Join(t.TempDir(), "test.db"), mode)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			const ip = "2001:db8::12"
			const from = "2026-12-11 03:00:00"
			const to = "2026-12-11 04:00:00"
			fixtures := []*AttackLog{
				{ClientIP: ip, Ts: "2026-12-11 02:59:59", Action: "waf", Severity: "CRITICAL", Status: 403},
				{ClientIP: ip, Ts: from, Action: "waf", Severity: "WARNING", Status: 403},
				{ClientIP: "2001:db8::13", Ts: from, Action: "waf", Severity: "WARNING", Status: 403},
				{ClientIP: ip, Ts: to, Action: "waf", Severity: "CRITICAL", Status: 403},
				{ClientIP: ip, Ts: "2026-12-11 04:00:01", Action: "waf", Severity: "CRITICAL", Status: 403},
			}
			if mode == LogStorageFile {
				if err := s.flushLogs(fixtures); err != nil {
					t.Fatal(err)
				}
			} else {
				for _, row := range fixtures {
					if _, err := s.DB.Exec(`INSERT INTO attack_logs(ts,site_id,domain,client_ip,country,method,url,action,rule_id,msg,severity,status,req_id)
						VALUES(?,1,'site.test',?,'','GET','/',?,0,'',?,?,'')`, row.Ts, row.ClientIP, row.Action, row.Severity, row.Status); err != nil {
						t.Fatal(err)
					}
				}
			}
			rows, total, err := s.QueryLogsInRange(ip, "", "", from, to, 1, 0, false)
			if err != nil || total != 2 || len(rows) != 1 || rows[0].Ts != to {
				t.Fatalf("unexpected page: %+v total=%d err=%v", rows, total, err)
			}
			var exported int
			err = s.EachLogInRange(context.Background(), ip, "", "", from, to, nil, func(row *AttackLog) error {
				exported++
				return nil
			})
			if err != nil || exported != 2 {
				t.Fatalf("unexpected export size: %d err=%v", exported, err)
			}
			scores, err := s.ScoreIPs(from, to, 5)
			if err != nil || len(scores) != 1 || scores[0] != (IPScore{IP: ip, Score: 5, Count: exported, LastTs: to}) {
				t.Fatalf("score must include both endpoints and match the evidence: %+v, err=%v", scores, err)
			}
			scores, err = s.ScoreIPs(fixtures[0].Ts, to, 8)
			if err != nil || len(scores) != 1 || scores[0].Score != 8 || scores[0].LastTs != to {
				t.Fatalf("summary must exclude events after the window: %+v, err=%v", scores, err)
			}
			snapshot, err := s.AttackLogSnapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			for offset, expected := range []string{to, from} {
				page, more, err := s.QueryLogsWithNext(ip, "", "", from, to, 1, offset, false, &snapshot)
				if err != nil || more != (offset == 0) || len(page) != 1 || page[0].Ts != expected {
					t.Fatalf("page %d: %+v, more=%v, err=%v", offset, page, more, err)
				}
				if offset == 0 {
					if mode == LogStorageFile {
						err = s.flushLogs([]*AttackLog{{ClientIP: ip, Ts: to, Status: 403}})
					} else {
						_, err = s.DB.Exec(`INSERT INTO attack_logs(ts,client_ip,action,status) VALUES(?,?,'waf',403)`, to, ip)
					}
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			const ccIP = "2001:db8::14"
			ccEvents := []*AttackLog{
				{ClientIP: ccIP, Ts: from, Status: 429, Action: "cc", Severity: "WARNING"},
				{ClientIP: ccIP, Ts: from, Status: 429, Action: "cc_ban", Severity: "WARNING"},
			}
			if err := s.flushLogs(ccEvents); err != nil {
				t.Fatal(err)
			}
			scores, err = s.ScoreIPs(from, to, 1)
			if err != nil {
				t.Fatal(err)
			}
			for _, score := range scores {
				if score.IP == ccIP {
					t.Fatalf("CC events leaked into global scoring: %+v", score)
				}
			}
		})
	}
}
