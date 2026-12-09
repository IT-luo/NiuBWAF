package proxy

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/store"
)

func TestAnalyticsUpgradeInterleavedFinalFlush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "analytics.db")
	open := func() *store.Store {
		s, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	first, second := open(), open()
	ts := hourOf(time.Now())
	legacy := func(n int) {
		if err := first.SaveAnalyticsHour(ts, fmt.Sprintf(`{"ts":%d,"req":%d}`, ts, n)); err != nil {
			t.Fatal(err)
		}
	}
	flush := func(a *Analytics) {
		t.Helper()
		if err := a.Persist(); err != nil {
			t.Fatal(err)
		}
	}
	record := func(a *Analytics, ip string) {
		a.Record(ReqStat{IP: ip, Host: "site", Blocked: true, Status: 403})
		a.Event(EvStat{IP: ip, Action: "waf", Status: 403, Country: "US", Lat: 39, Lon: -98})
	}
	legacy(10)
	a := NewAnalytics(first, nil)
	record(a, "a")
	flush(a)
	b := NewAnalytics(second, nil)
	record(b, "b")
	flush(b)
	record(a, "a")
	flush(a)
	legacy(12) // An unmodified old binary can still checkpoint its own original row.
	record(b, "b")
	flush(b)
	flush(a) // Late final flush, then duplicate final flush.
	flush(a)
	flush(b)
	for _, reader := range []*Analytics{b, NewAnalytics(open(), nil)} {
		s := reader.Snapshot(1)
		if s.Totals.Req != 16 || s.Totals.Blocked != 4 || s.Totals.UV != 2 || len(s.Hours) != 1 || s.Hours[0].Req != 16 || s.Hours[0].Modules["攻击防护"] != 4 || len(s.Arcs) != 1 || s.Arcs[0].Count != 4 {
			t.Fatalf("unexpected final snapshot: %+v", s)
		}
	}
}

func TestAnalyticsIdleRolloverRetention(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "idle.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	a := NewAnalytics(db, nil)
	now := a.cur.TS
	expired := now - (keepHours+1)*3600
	if err := db.SaveAnalyticsHour(expired, `{}`); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveAnalyticsWorker(expired, "gone", `{}`); err != nil {
		t.Fatal(err)
	}
	a.Event(EvStat{Status: 403, Action: "waf"})
	a.cur.TS -= 3600
	a.hist = []*hourBucket{newBucket(expired)}
	a.external = []*hourBucket{newBucket(expired)}
	for i := 0; i < 2; i++ {
		if err := a.Persist(); err != nil {
			t.Fatal(err)
		}
		if a.cur.TS != now || len(a.hist) != 1 || len(a.external) != 0 {
			t.Fatal("idle history was not rotated/pruned")
		}
		a.cur.TS -= 3600 // rotate an entirely idle hour on the next tick
	}
	var rows int
	err = db.EachAnalyticsPart(0, "", func(ts int64, data string, legacy bool) {
		rows++
		if legacy || ts != now-3600 || !strings.Contains(data, `"module":{`) {
			t.Errorf("unexpected part %d: %s", ts, data)
		}
	})
	if err != nil || rows != 1 {
		t.Fatalf("parts=%d err=%v", rows, err)
	}
}

func TestAnalyticsUpgradeUVOverlapAndFinalCheckpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.db")
	open := func() *store.Store {
		s, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	first, second := open(), open()
	defer second.Close()
	a, b := NewAnalytics(first, nil), NewAnalytics(second, nil)
	if err := first.SaveAnalyticsHour(a.cur.TS, fmt.Sprintf(`{"ts":%d,"uv":4}`, a.cur.TS)); err != nil {
		t.Fatal(err)
	}
	ip := "192.0.2.101"
	b.Record(ReqStat{IP: ip})
	if err := b.Persist(); err != nil {
		t.Fatal(err)
	}
	a.Record(ReqStat{IP: ip})
	a.Record(ReqStat{IP: "192.0.2.102"}) // completed during drain, after the last timer checkpoint
	p := &Proxy{Ana: a}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := p.FinishBackgroundJobs(ctx)
	first.Close()
	if err != nil {
		t.Fatal(err)
	}
	reader := NewAnalytics(second, nil)
	s := reader.Snapshot(1)
	if len(s.Hours) != 1 || s.Hours[0].UV != 6 || s.Totals.UV != 6 || s.Totals.Req != 3 {
		t.Fatalf("unexpected snapshot: %+v", s)
	}
	if err := second.EachAnalyticsPart(0, "", func(_ int64, data string, _ bool) {
		if strings.Contains(data, "192.0.2.") {
			t.Error("raw visitor IP in UV checkpoint")
		}
	}); err != nil {
		t.Fatal(err)
	}
	if uvHash(b.uvKey, b.cur.TS, ip) == uvHash(b.uvKey, b.cur.TS+3600, ip) {
		t.Fatal("hourly hash domain reused")
	}
}

func TestAnalyticsUVSampleBoundedUnion(t *testing.T) {
	var left, right, whole, union uvSet
	for i := 0; i < 50000; i++ {
		h := uvHash([]byte("test"), 3600, fmt.Sprint(i))
		whole.add(h)
		if i < 40000 {
			left.add(h)
		}
		if i >= 30000 {
			right.add(h)
		}
	}
	union.merge(left.sample())
	union.merge(right.sample())
	union.merge(left.sample())
	if len(union.ips) > uvSampleLimit || union.level == 0 || union.count() != whole.count() || union.count() < 45000 || union.count() > 55000 {
		t.Fatalf("sample size=%d count=%d whole=%d", len(union.ips), union.count(), whole.count())
	}
}

type failedCheckpoint struct {
	*store.Store
	afterCommit bool
	fail        bool
}

func (s *failedCheckpoint) SaveAnalyticsWorker(ts int64, worker, data string) error {
	if !s.fail || s.afterCommit {
		if err := s.Store.SaveAnalyticsWorker(ts, worker, data); err != nil {
			return err
		}
	}
	if s.fail {
		return errors.New("injected checkpoint failure")
	}
	return nil
}

func TestAnalyticsUpgradeRetrySealedCheckpoint(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprintf("afterCommit=%t", after), func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "retry.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(db.Close)
			st := &failedCheckpoint{Store: db, fail: true, afterCommit: after}
			a := NewAnalytics(st, nil)
			a.Record(ReqStat{Status: 200})
			a.cur.TS -= 3600
			a.Record(ReqStat{Status: 200})
			if err := a.Persist(); err == nil {
				t.Fatal("expected retry failure")
			}
			st.fail = false
			for i := 0; i < 2; i++ {
				if err := a.Persist(); err != nil {
					t.Fatal(err)
				}
			}
			s := NewAnalytics(db, nil).Snapshot(2)
			if len(s.Hours) != 2 || s.Hours[0].Req != 1 || s.Hours[1].Req != 1 || s.Totals.Req != 2 {
				t.Fatalf("after retry: %+v", s)
			}
		})
	}
}
