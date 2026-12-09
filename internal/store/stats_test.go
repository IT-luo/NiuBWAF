package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"modernc.org/sqlite"
)

func TestReviewIncompleteStats(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := &Store{DB: db}
	if !s.Stats().Incomplete {
		t.Fatal("missing traffic table reported as complete")
	}
}

var statsTestFunctionID atomic.Uint64

func TestStatsScanDoesNotHoldTrafficCommitLock(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var first sync.Once
	function := fmt.Sprintf("pause_traffic_scan_%d", statsTestFunctionID.Add(1))
	if err := sqlite.RegisterScalarFunction(function, 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		first.Do(func() {
			close(entered)
			<-release
		})
		return args[0], nil
	}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "stats.db")+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE saved(minute TEXT, site_id INTEGER, reqs INTEGER, blocks INTEGER);
		INSERT INTO saved VALUES ('2000-01-01 00:00', 1, 2, 1);
		CREATE VIEW traffic AS SELECT minute, site_id, ` + function + `(reqs) AS reqs, blocks FROM saved`); err != nil {
		t.Fatal(err)
	}
	s := &Store{DB: db, flushingTraffic: map[trafficKey]trafficVal{{"2000-01-01 00:01", 1}: {reqs: 3}}}
	read := make(chan Stats, 1)
	go func() { read <- s.Stats() }()
	released := false
	defer func() {
		if !released {
			close(release)
			<-read
		}
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("statistics scan did not start")
	}
	if !s.trafficStatsMu.TryLock() {
		t.Fatal("statistics scan still holds the traffic commit lock")
	}
	_, err = db.Exec(`UPDATE saved SET reqs = reqs + 3`)
	s.flushingTraffic = nil
	s.trafficStatsMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	released = true
	if got := <-read; got.TotalReqs != 5 || got.TotalBlocks != 1 {
		t.Fatalf("stats after concurrent commit = %+v", got)
	}
}

func TestStatsIncludesTrafficDuringFlush(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "traffic.db")+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE traffic (minute TEXT NOT NULL, site_id INTEGER NOT NULL, reqs INTEGER, blocks INTEGER, bytes INTEGER, PRIMARY KEY (minute, site_id))`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	writer, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	s := &Store{DB: db, traffic: make(map[trafficKey]trafficVal), fileWrites: true}
	s.AddTraffic(1, true, 0)
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		s.flush()
	}()
	defer func() {
		_, _ = writer.ExecContext(ctx, "ROLLBACK")
		<-flushed
	}()
	deadline := time.Now().Add(time.Second)
	for {
		s.tMu.Lock()
		idle := len(s.traffic) == 0
		s.tMu.Unlock()
		if idle {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("flush did not claim the pending batch")
		}
		time.Sleep(time.Millisecond)
	}
	s.AddTraffic(1, false, 0)
	want := Stats{TodayReqs: 2, TodayBlocks: 1, TotalReqs: 2, TotalBlocks: 1}
	if got := s.Stats(); got != want {
		t.Fatalf("during flush: got %+v, want %+v", got, want)
	}
	if _, err := writer.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	<-flushed
	if got := s.Stats(); got != want {
		t.Fatalf("after flush: got %+v, want %+v", got, want)
	}
}

func TestStatsIncludesPersistedAndBufferedTraffic(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE traffic (minute TEXT NOT NULL, site_id INTEGER NOT NULL, reqs INTEGER, blocks INTEGER, PRIMARY KEY (minute, site_id))`); err != nil {
		t.Fatal(err)
	}
	s := &Store{DB: db, traffic: make(map[trafficKey]trafficVal)}
	if got := s.Stats(); got != (Stats{}) {
		t.Fatalf("empty stats = %+v", got)
	}

	const minute = "2006-01-02 15:04"
	now := time.Now()
	today := now.Format(minute)
	yesterday := now.AddDate(0, 0, -1).Format(minute)
	if _, err := db.Exec(`INSERT INTO traffic (minute, site_id, reqs, blocks) VALUES (?, 1, 10, 2), (?, 1, 20, 3)`, today, yesterday); err != nil {
		t.Fatal(err)
	}
	s.traffic[trafficKey{today, 1}] = trafficVal{reqs: 3, blocks: 1}
	s.traffic[trafficKey{yesterday, 1}] = trafficVal{reqs: 4, blocks: 2}
	s.droppedAttackLogs.Store(5)
	got := s.Stats()
	if time.Now().Format(time.DateOnly) != now.Format(time.DateOnly) {
		t.Skip("local date changed during the test")
	}
	want := Stats{TodayReqs: 13, TodayBlocks: 3, TotalReqs: 37, TotalBlocks: 8, DroppedAttackLogs: 5}
	if got != want {
		t.Fatalf("stats = %+v, want %+v", got, want)
	}
}

func TestCanceledStatsDoesNotWaitForConnection(t *testing.T) {
	s := openHardening(t)
	s.DB.SetMaxOpenConns(1)
	conn, err := s.DB.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result := s.StatsContext(ctx); !result.Incomplete {
		t.Fatal("canceled query reported complete")
	}
}

func TestTrendContextReturnsWhenCanceledWithPoolExhausted(t *testing.T) {
	s := openHardening(t)
	s.DB.SetMaxOpenConns(1)
	conn, err := s.DB.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.TrendContext(ctx, 24); err != context.Canceled {
		t.Fatalf("trend error = %v, want context canceled", err)
	}
}
