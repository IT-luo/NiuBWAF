package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTrafficDailyMigrationAndMutations(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	s := &Store{DB: db}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE traffic(minute TEXT PRIMARY KEY, reqs INTEGER, blocks INTEGER); INSERT INTO traffic VALUES('2000-01-01 10:00',5,2)`)
	for i := 0; i < 2; i++ {
		if err := s.initTrafficDaily(); err != nil {
			t.Fatal(err)
		}
	}
	minute := time.Now().Format("2006-01-02 15:04")
	exec(`INSERT INTO traffic VALUES(?,3,1)`, minute)
	exec(`INSERT INTO traffic VALUES(?,1,0) ON CONFLICT(minute) DO UPDATE SET reqs=reqs+excluded.reqs`, minute)
	if got := s.Stats(); got != (Stats{TodayReqs: 4, TodayBlocks: 1, TotalReqs: 9, TotalBlocks: 3}) {
		t.Fatalf("after upsert: %+v", got)
	}
	exec(`DELETE FROM traffic WHERE minute < '2001'`)
	if got := s.Stats(); got.TotalReqs != 4 || got.TotalBlocks != 1 {
		t.Fatalf("after delete: %+v", got)
	}
	points, err := s.Trend(1)
	if err != nil || len(points) != 1 {
		t.Fatalf("trend: %v, %v", points, err)
	}
	points[0].Reqs = -1
	points, err = s.Trend(1)
	if err != nil || len(points) != 1 || points[0].Reqs != 4 {
		t.Fatalf("cached trend: %v, %v", points, err)
	}
}

func TestLogCapacityIncludesFileSegments(t *testing.T) {
	s, err := OpenWithLogStorage(filepath.Join(t.TempDir(), "capacity.db"), LogStorageFile)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := os.WriteFile(filepath.Join(s.files.attack.dir, "0000000000000000001.ndjson"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := s.LogCapacity()
	if err != nil || c.DatabaseBytes <= 0 || c.Attack.Bytes != 3 || c.Attack.Segments != 1 || c.Attack.QuotaBytes <= 0 || c.QueueCapacity != attackLogQueueSize || c.Mode != LogStorageFile {
		t.Fatalf("capacity: %+v, %v", c, err)
	}
}
