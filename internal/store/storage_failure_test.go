package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// Start workers explicitly so each failed transaction and retry is deterministic.
func failureStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stats.db")
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	s := &Store{DB: db, dbPath: path, traffic: make(map[trafficKey]trafficVal), logCh: make(chan *AttackLog, 2), stopCh: make(chan struct{}), doneCh: make(chan struct{}), settings: map[string]string{}}
	if err := s.migrate(); err != nil {
		t.Fatal(err)
	}
	if err := s.initTrafficDaily(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTrafficRetryWithNewPendingAndShutdown(t *testing.T) {
	for _, recoverDB := range []bool{true, false} {
		s := failureStore(t)
		if _, err := s.DB.Exec(`CREATE TRIGGER fail BEFORE INSERT ON traffic BEGIN SELECT RAISE(ABORT,'unavailable'); END`); err != nil {
			t.Fatal(err)
		}
		s.AddTraffic(1, true, 100)
		s.AddTraffic(1, false, 20)
		s.flush()
		s.AddTraffic(1, true, 30)
		if st := s.Stats(); st.Incomplete || st.TodayReqs != 3 || st.TotalReqs != 3 || st.TotalBlocks != 2 {
			t.Fatalf("pending and retry: %+v", st)
		}
		if recoverDB {
			if _, err := s.DB.Exec(`DROP TRIGGER fail`); err != nil {
				t.Fatal(err)
			}
		}
		go s.flushLoop()
		s.Close()
		c := s.StorageCounters()
		if !recoverDB {
			if c.TrafficFlushFailures != 4 || c.TrafficRetryFailure != 2 || c.TrafficLostRequests != 3 || c.TrafficRetrySuccess != 0 {
				t.Fatalf("shutdown loss: %+v", c)
			}
			continue
		}
		if c.TrafficFlushFailures != 1 || c.TrafficRetrySuccess != 1 || c.TrafficRetryFailure != 0 || c.TrafficLostRequests != 0 {
			t.Fatalf("shutdown recovery: %+v", c)
		}
		db, err := sql.Open("sqlite", s.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var reqs, blocks, b int
		if err := db.QueryRow(`SELECT sum(reqs),sum(blocks),sum(bytes) FROM traffic`).Scan(&reqs, &blocks, &b); err != nil || reqs != 3 || blocks != 2 || b != 150 {
			t.Fatalf("reopened: %d %d %d, %v", reqs, blocks, b, err)
		}
	}
}

func TestAttackLossReasonsAndCapacityMetadataFailure(t *testing.T) {
	for _, file := range []bool{false, true} {
		s := failureStore(t)
		s.fileWrites = file
		if file {
			logs, err := openLocalLogs(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			s.files = logs
			if err := os.Remove(logs.attack.dir); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(logs.attack.dir, []byte("unavailable"), 0600); err != nil {
				t.Fatal(err)
			}
		} else if _, err := s.DB.Exec(`DROP TABLE attack_logs`); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			s.LogAttack(&AttackLog{})
		}
		s.flushAttackBatch()
		s.dbPath = filepath.Join(t.TempDir(), "missing")
		c, err := s.LogCapacity()
		if err == nil || !c.MetadataIncomplete || c.QueueOverflow != 1 || c.Dropped != 3 || s.Stats().DroppedAttackLogs != 3 {
			t.Fatalf("loss snapshot: %+v, %v", c, err)
		}
		if file && (c.FileWriteFailures != 2 || c.DBWriteFailures != 0) || !file && (c.DBWriteFailures != 2 || c.FileWriteFailures != 0) {
			t.Fatalf("wrong backend: %+v", c)
		}
	}
}
