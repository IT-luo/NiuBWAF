package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFileLogRestartCleansInterruptedRotation(t *testing.T) {
	dir := t.TempDir()
	pending, err := os.CreateTemp(dir, ".segment-pending-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := pending.Close(); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(dir, ".segment-pending-notes")
	if err := os.WriteFile(keep, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openFileLog(dir, 64<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pending.Name()); !os.IsNotExist(err) {
		t.Fatalf("interrupted rotation left a pending segment: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal(err)
	}
}

func TestAttackLogsUseLocalFilesAndSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "niubwaf.db")
	s, err := OpenWithLogStorage(path, LogStorageFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LogAttack(&AttackLog{Domain: "example.test", URL: "/path?token=secret", ReqID: "request1", Status: 403, Action: "waf"}); err != nil {
		s.Close()
		t.Fatal(err)
	}
	s.Close()

	s, err = OpenWithLogStorage(path, LogStorageFile)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if n := s.countRows(t, "attack_logs"); n != 0 {
		t.Fatalf("new attack logs in SQLite: %d", n)
	}
	list, total, err := s.QueryLogs("", "example.test", "waf", 10, 0)
	if err != nil || total != 1 || len(list) != 1 || list[0].URL != "/path" || !list[0].QueryRedacted {
		t.Fatalf("query after restart = %+v, total=%d, err=%v", list, total, err)
	}
	files, err := filepath.Glob(filepath.Join(filepath.Dir(path), "logs", "attack", "*.ndjson"))
	if err != nil || len(files) != 1 {
		t.Fatalf("attack files = %v, err=%v", files, err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil || strings.Contains(string(data), "secret") || !strings.Contains(string(data), "request1") {
		t.Fatalf("persisted attack event not found or includes a secret, err=%v", err)
	}
}

func TestFileAuditKeepsExistingCollectorCursor(t *testing.T) {
	s := openFileLogStore(t)
	if _, err := s.DB.Exec(`INSERT INTO audit_logs(id,user,action,detail) VALUES(80,'admin','before','historical')`); err != nil {
		t.Fatal(err)
	}
	s.Audit("admin", "after", "new")
	if n := s.countRows(t, "audit_logs"); n != 1 {
		t.Fatalf("SQLite audit rows = %d, want the legacy row only", n)
	}
	rows, err := s.AuditAfter(80, 1)
	if err != nil || len(rows) != 1 || rows[0].ID <= 80 || rows[0].Action != "after" {
		t.Fatalf("audit after legacy cursor = %+v, err=%v", rows, err)
	}
}

func TestFileAttackReplayKeepsSiteIsolation(t *testing.T) {
	s := openFileLogStore(t)
	logs := []*AttackLog{
		{Ts: "2026-11-28 10:30:00", SiteID: 1, Domain: "same.example", ReqID: "allowed", Status: 403},
		{Ts: "2026-11-28 10:30:00", SiteID: 2, Domain: "same.example", ReqID: "excluded", Status: 403},
	}
	if err := s.flushLogs(logs); err != nil {
		t.Fatal(err)
	}
	if n := s.countRows(t, "attack_logs"); n != 0 {
		t.Fatalf("unexpected SQLite attack rows: %d", n)
	}
	var seen []string
	truncated, err := s.QueryContext(context.Background(), ReplayLogQuery{
		SiteID: 1, From: "2026-11-28 10:00:00", To: "2026-11-28 11:00:00", Limit: 1,
	}, func(l *AttackLog) error {
		seen = append(seen, l.ReqID)
		return nil
	})
	if err != nil || truncated || len(seen) != 1 || seen[0] != "allowed" {
		t.Fatalf("replay = %v, truncated=%t, err=%v", seen, truncated, err)
	}
}

func openFileLogStore(t *testing.T) *Store {
	t.Helper()
	s, err := OpenWithLogStorage(filepath.Join(t.TempDir(), "niubwaf.db"), LogStorageFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestFileAttackStatisticsIncludeLegacyHistory(t *testing.T) {
	s := openFileLogStore(t)
	now := time.Now().Format(time.DateTime)
	if _, err := s.DB.Exec(`INSERT INTO attack_logs(ts,client_ip,action,severity,status) VALUES(?, '192.0.2.1', 'waf', 'WARNING', 403)`, now); err != nil {
		t.Fatal(err)
	}
	if err := s.flushLogs([]*AttackLog{
		{Ts: now, ClientIP: "192.0.2.1", Action: "waf", Severity: "CRITICAL", Status: 403},
		{Ts: now, ClientIP: "192.0.2.1", Action: "waf", Severity: "CRITICAL", Status: 200},
	}); err != nil {
		t.Fatal(err)
	}
	if got := s.AttackCountSince(now); got != 2 {
		t.Fatalf("attack count = %d, want 2", got)
	}
	scores, err := s.ScoreIPs(now, now, 5)
	if err != nil || len(scores) != 1 || scores[0].Score != 5 || scores[0].Count != 2 {
		t.Fatalf("scores = %+v, err=%v", scores, err)
	}
	top, err := s.TopIPs(10)
	if err != nil || len(top) != 1 || top[0].Key != "192.0.2.1" || top[0].Count != 2 {
		t.Fatalf("top IPs = %+v, err=%v", top, err)
	}
	if err := s.flushLogs([]*AttackLog{{Ts: now, ClientIP: "192.0.2.1", Status: 429}}); err != nil {
		t.Fatal(err)
	}
	if got := s.AttackCountSince(now); got != 3 {
		t.Fatalf("attack count after another append = %d, want 3", got)
	}
	if got := s.AttackCountSince(time.Now().Add(time.Minute).Format(time.DateTime)); got != 0 {
		t.Fatalf("future attack count = %d, want 0", got)
	}
}

func TestConcurrentFileLogWritersRetainEveryEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "niubwaf.db")
	first, err := OpenWithLogStorage(path, LogStorageFile)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := OpenWithLogStorage(path, LogStorageFile)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	var wg sync.WaitGroup
	for _, writer := range []*Store{first, second} {
		wg.Go(func() {
			for i := 0; i < 20; i++ {
				if err := writer.flushLogs([]*AttackLog{{Status: 403}}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	rows, total, err := first.QueryLogs("", "", "", 40, 0)
	if err != nil || total != 40 || len(rows) != 40 {
		t.Fatalf("rows=%d, total=%d, err=%v", len(rows), total, err)
	}
	for i := 1; i < len(rows); i++ {
		if rows[i-1].ID <= rows[i].ID {
			t.Fatalf("non-descending event IDs at index %d", i)
		}
	}
}

func TestFileLogRecoversFromUnfinishedTail(t *testing.T) {
	s := openFileLogStore(t)
	long := strings.Repeat("x", logReadBlock/2)
	if err := s.flushLogs([]*AttackLog{{ReqID: "first", Msg: long}, {ReqID: "second", Msg: long}}); err != nil {
		t.Fatal(err)
	}
	segments, err := s.files.attack.segments()
	if err != nil || len(segments) != 1 {
		t.Fatalf("segments = %v, err=%v", segments, err)
	}
	path := filepath.Join(s.files.attack.dir, segments[0].name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"id":123,"req_id":"partial`); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.flushLogs([]*AttackLog{{ReqID: "last", Msg: long}}); err != nil {
		t.Fatal(err)
	}
	var ids []string
	err = s.EachLog("", "", "", func(item *AttackLog) error {
		ids = append(ids, item.ReqID)
		return nil
	})
	if err != nil || strings.Join(ids, ",") != "last,second,first" {
		t.Fatalf("complete records = %v, err=%v", ids, err)
	}
}

func TestExplicitSQLiteLogStorageWritesToDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "niubwaf.db")
	s, err := OpenWithLogStorage(path, LogStorageSQLite)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.flushLogs([]*AttackLog{{ReqID: "sqlite"}}); err != nil {
		t.Fatal(err)
	}
	s.Audit("admin", "example", "")
	if attacks, audits := s.countRows(t, "attack_logs"), s.countRows(t, "audit_logs"); attacks != 1 || audits != 1 {
		t.Fatalf("SQLite attacks=%d, audits=%d, want one of each", attacks, audits)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), "logs")); !os.IsNotExist(err) {
		t.Fatalf("SQLite mode should not create a log directory, stat error=%v", err)
	}
}

func TestSwitchingLogStoragePreservesRecentOrderAndAuditCursor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "niubwaf.db")
	var afterFirstFile int64
	for _, mode := range []string{LogStorageFile, LogStorageSQLite, LogStorageFile} {
		s, err := OpenWithLogStorage(path, mode)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.flushLogs([]*AttackLog{{ReqID: mode, Status: 403}}); err != nil {
			s.Close()
			t.Fatal(err)
		}
		s.Audit("admin", mode, "")
		if afterFirstFile == 0 {
			initial, err := s.AuditAfter(0, 1)
			if err != nil || len(initial) != 1 {
				s.Close()
				t.Fatalf("initial audit=%v, err=%v", initial, err)
			}
			afterFirstFile = initial[0].ID
		} else if mode == LogStorageSQLite {
			recent, err := s.RecentAttackLogs(2)
			if err != nil || len(recent) != 2 || recent[0].ReqID != "sqlite" || recent[1].ReqID != "file" {
				s.Close()
				t.Fatalf("history after switching to SQLite: %v, err=%v", recent, err)
			}
		}
		s.Close()
	}
	s, err := OpenWithLogStorage(path, LogStorageFile)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	items, total, err := s.QueryLogs("", "", "", 1, 1)
	if err != nil || total != 3 || len(items) != 1 || items[0].ReqID != "sqlite" {
		t.Fatalf("middle page = %v, total=%d, err=%v", items, total, err)
	}
	events, err := s.AuditAfter(afterFirstFile, 2)
	if err != nil || len(events) != 2 || events[0].Action != "sqlite" || events[1].Action != "file" || events[0].ID >= events[1].ID {
		t.Fatalf("audit cursor after switching modes twice = %v, err=%v", events, err)
	}
}

func TestLargeEventsStayWithinFileSegmentLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "niubwaf.db")
	s, err := OpenWithLogStorage(path, LogStorageFile)
	if err != nil {
		t.Fatal(err)
	}
	url := "/" + strings.Repeat("x", 512<<10)
	for i := 0; i < 35; i++ {
		if err := s.LogAttack(&AttackLog{ReqID: fmt.Sprintf("%012x", i), URL: url, Status: 403}); err != nil {
			s.Close()
			t.Fatal(err)
		}
	}
	s.Close()
	s, err = OpenWithLogStorage(path, LogStorageFile)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	segments, err := s.files.attack.segments()
	if err != nil || len(segments) < 2 {
		t.Fatalf("large records should rotate, segments=%v, err=%v", segments, err)
	}
	for _, segment := range segments {
		if segment.size > logSegmentSize {
			t.Fatalf("segment %s has %d bytes, limit is %d", segment.name, segment.size, logSegmentSize)
		}
	}
	page, total, err := s.QueryLogs("", "", "", 1, 0)
	if err != nil || total != 35 || len(page) != 1 || page[0].URL != url {
		t.Fatalf("large record count = %d, page size=%d, err=%v", total, len(page), err)
	}
}

func TestOpenSegmentCanBeRemovedWhileReading(t *testing.T) {
	path := filepath.Join(t.TempDir(), "segment.ndjson")
	if err := os.WriteFile(path, []byte("example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := openLogReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Remove(path); err != nil {
		t.Fatalf("retention should be able to remove a segment opened by a reader: %v", err)
	}
}

func BenchmarkAttackLogBatchStorage(b *testing.B) {
	for _, mode := range []string{LogStorageFile, LogStorageSQLite} {
		b.Run(mode, func(b *testing.B) {
			s, err := OpenWithLogStorage(filepath.Join(b.TempDir(), "niubwaf.db"), mode)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(s.Close)
			batch := make([]*AttackLog, 512)
			for i := range batch {
				batch[i] = &AttackLog{SiteID: 1, ClientIP: "192.0.2.1", Domain: "example.test", Country: "CN", Method: "GET", URL: "/index", Action: "waf", RuleID: 1, Msg: "test event", Severity: "WARNING", Status: 403, ReqID: fmt.Sprintf("%012x", i)}
			}
			for b.Loop() {
				if err := s.flushLogs(batch); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
