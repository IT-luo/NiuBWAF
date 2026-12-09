package store

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestShutdownAdmission(t *testing.T) {
	for _, mode := range []string{LogStorageSQLite, LogStorageFile} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "shutdown.db")
			s, err := OpenWithLogStorage(path, mode)
			if err != nil {
				t.Fatal(err)
			}
			write := func() error {
				s.AddTraffic(1, true, 1)
				return s.LogAttack(&AttackLog{Domain: "close.test"})
			}
			if err := write(); err != nil {
				t.Fatal(err)
			}
			// Hold the final flush open to model handlers outliving forced HTTP shutdown.
			s.flushMu.Lock()
			var wg sync.WaitGroup
			const concurrent = 32
			start := make(chan struct{})
			for i := 0; i < concurrent; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					if err := write(); err != nil && !errors.Is(err, os.ErrClosed) {
						t.Errorf("write: %v", err)
					}
				}()
			}
			close(start)
			go s.Close()
			<-s.stopCh
			err = write()
			s.flushMu.Unlock()
			s.Close()
			wg.Wait()
			if !errors.Is(err, os.ErrClosed) || !errors.Is(write(), os.ErrClosed) {
				t.Fatal("late writer admitted")
			}
			c := s.StorageCounters()
			if len(s.logCh) != 0 || c.ShutdownRejected < 2 || c.DroppedLogs() != c.ShutdownRejected || c.TrafficLostRequests < 2 {
				t.Fatalf("queue=%d counters=%+v", len(s.logCh), c)
			}
			reopened, err := OpenWithLogStorage(path, mode)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			var persisted uint64
			err = reopened.EachLog("", "", "", func(*AttackLog) error { persisted++; return nil })
			if err != nil || persisted+c.DroppedLogs() != concurrent+3 || uint64(reopened.Stats().TotalReqs)+c.TrafficLostRequests != concurrent+3 {
				t.Fatalf("persisted=%d counters=%+v err=%v", persisted, c, err)
			}
		})
	}
}
