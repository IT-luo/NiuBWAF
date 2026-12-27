package main

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows/svc"

	"niubwaf/internal/store"
)

func TestWindowsUpdateTaskXMLUsesUTF16(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "task.xml"))
	if err != nil {
		t.Fatal(err)
	}
	err = writeWindowsTaskXML(file, `C:\测试 & QA\helper.exe`, []string{"-service-update", `C:\Program Files\NiuBWAF\niubwaf.exe`})
	if err := errors.Join(err, file.Close()); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(body) < 2 || len(body)%2 != 0 || binary.LittleEndian.Uint16(body) != 0xfeff {
		t.Fatal("missing UTF-16 little-endian marker")
	}
	units := make([]uint16, 0, len(body)/2-1)
	for i := 2; i < len(body); i += 2 {
		units = append(units, binary.LittleEndian.Uint16(body[i:]))
	}
	doc := string(utf16.Decode(units))
	if !strings.Contains(doc, `encoding="UTF-16"`) || !strings.Contains(doc, `C:\测试 &amp; QA\helper.exe`) ||
		!strings.Contains(doc, `&#34;C:\Program Files\NiuBWAF\niubwaf.exe&#34;`) {
		t.Fatal("XML encoding or command quoting was lost")
	}
}

func newWindowsUpdateFixture(t *testing.T) (windowsUpdateTransaction, string) {
	t.Helper()
	dir := t.TempDir()
	tx := windowsUpdateTransaction{
		executable: filepath.Join(dir, "installed.exe"), backup: filepath.Join(dir, "previous.exe"),
		phaseFile: filepath.Join(dir, "update.state"), liveDB: filepath.Join(dir, "niubwaf.db"),
		snapshot: filepath.Join(dir, "before.db"), displaced: filepath.Join(dir, "failed.db"),
	}
	candidate := filepath.Join(dir, "candidate.exe")
	for path, body := range map[string]string{tx.executable: "previous", candidate: "candidate"} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sql.Open("sqlite", tx.liveDB)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("PRAGMA journal_mode=WAL; CREATE TABLE fixture(value TEXT); INSERT INTO fixture VALUES('original')")
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	return tx, candidate
}

func writeUpdateFixture(t *testing.T, path, value string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("UPDATE fixture SET value=?", value)
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
}

func readUpdateFixture(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var value string
	err = db.QueryRow("SELECT value FROM fixture").Scan(&value)
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestWindowsUpdateRecoversAfterPendingTimeout(t *testing.T) {
	for _, tc := range []struct {
		name         string
		lateStop     bool
		lateStart    bool
		stopDenied   bool
		restartFails bool
		wantResult   error
		wantStarts   int
	}{
		{name: "old service stopped late", lateStop: true, wantResult: errWindowsUpdateRolledBack, wantStarts: 1},
		{name: "old service could not restart", lateStop: true, restartFails: true, wantResult: errWindowsUpdateRollbackFailed, wantStarts: 1},
		{name: "candidate started late", lateStart: true, wantResult: errWindowsUpdateRolledBack, wantStarts: 2},
		{name: "stop rejected", stopDenied: true, wantStarts: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, candidate := newWindowsUpdateFixture(t)
			synctest.Test(t, func(t *testing.T) {
				state := svc.Running
				starts := 0
				var transitionAt time.Time
				update := windowsUpdateService{
					query: func() (svc.Status, error) {
						if !time.Now().Before(transitionAt) {
							switch state {
							case svc.StopPending:
								state = svc.Stopped
							case svc.StartPending:
								state = svc.Running
							}
						}
						return svc.Status{State: state}, nil
					},
					requestStop: func() error {
						if state != svc.Running {
							t.Fatalf("attempted stop in state %v", state)
						}
						if tc.stopDenied {
							return errors.New("stop rejected")
						}
						state = svc.Stopped
						if tc.lateStop {
							state = svc.StopPending
							transitionAt = time.Now().Add(50 * time.Second)
						}
						return nil
					},
					requestStart: func() error {
						if state != svc.Stopped {
							t.Fatalf("attempted start in state %v", state)
						}
						starts++
						if tc.restartFails {
							return errors.New("old version failed to restart")
						}
						state = svc.Running
						if tc.lateStart && starts == 1 {
							state = svc.StartPending
							transitionAt = time.Now().Add(50 * time.Second)
						}
						return nil
					},
				}
				err := tx.activate(candidate, update.stop, update.start, update.start)
				body, readErr := os.ReadFile(tx.executable)
				wantState := svc.Running
				if tc.restartFails {
					wantState = svc.Stopped
				}
				if err == nil || (tc.wantResult != nil && !errors.Is(err, tc.wantResult)) || readErr != nil || string(body) != "previous" || starts != tc.wantStarts || state != wantState {
					t.Fatalf("update=%v, executable=%q, read=%v, starts=%d, state=%v", err, body, readErr, starts, state)
				}
			})
		})
	}
}

func TestWindowsUpdateReplacesAndRestoresExecutable(t *testing.T) {
	for _, reject := range []bool{false, true} {
		tx, candidate := newWindowsUpdateFixture(t)
		stops, starts := 0, 0
		err := tx.activate(candidate, func() error {
			stops++
			return nil
		}, func() error {
			starts++
			return nil
		}, func() error {
			starts++
			writeUpdateFixture(t, tx.liveDB, "candidate write")
			if reject {
				return errors.New("candidate did not pass readiness checks")
			}
			return nil
		})
		want, calls := "candidate", 1
		if reject {
			want, calls = "previous", 2
		}
		body, readErr := os.ReadFile(tx.executable)
		if (err != nil) != reject || readErr != nil || string(body) != want || stops != calls || starts != calls {
			t.Fatalf("reject=%v: binary=%q, stop=%d/start=%d, update=%v, read=%v", reject, body, stops, starts, err, readErr)
		}
		if reject && !errors.Is(err, errWindowsUpdateRolledBack) {
			t.Fatalf("successful rollback was not reported: %v", err)
		}
		if reject && (readUpdateFixture(t, tx.liveDB) != "original" || readUpdateFixture(t, tx.displaced) != "candidate write") {
			t.Fatal("rollback did not restore old data and preserve the candidate's writes")
		}
		if !reject && (readUpdateFixture(t, tx.liveDB) != "candidate write" || readUpdateFixture(t, tx.snapshot) != "original") {
			t.Fatal("successful update changed or lost its database snapshot")
		}
	}
}

func TestWindowsUpdateResumesInterruptedRollback(t *testing.T) {
	tx, candidate := newWindowsUpdateFixture(t)
	if err := copyWindowsBinary(tx.executable, tx.backup); err != nil {
		t.Fatal(err)
	}
	if err := store.SnapshotDatabase(tx.liveDB, tx.snapshot); err != nil {
		t.Fatal(err)
	}
	if err := writeWindowsUpdateState(tx.phaseFile, windowsUpdateSwitching); err != nil {
		t.Fatal(err)
	}
	if err := replaceStoppedWindowsBinary(candidate, tx.executable); err != nil {
		t.Fatal(err)
	}
	writeUpdateFixture(t, tx.liveDB, "write before interruption")
	stop := func() error { return nil }
	phase, err := tx.phase()
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.recover(phase, stop, func() error { return errors.New("cannot start yet") }); !errors.Is(err, errWindowsUpdateRollbackFailed) {
		t.Fatalf("expected pending recovery, got %v", err)
	}
	phase, err = tx.phase()
	if err != nil || phase != windowsUpdateStopping {
		t.Fatalf("expected restart-only phase, got %q %v", phase, err)
	}
	writeUpdateFixture(t, tx.liveDB, "write after restoration")
	if err := tx.recover(phase, stop, func() error { return nil }); !errors.Is(err, errWindowsUpdateRolledBack) {
		t.Fatalf("recovery result: %v", err)
	}
	if readUpdateFixture(t, tx.liveDB) != "write after restoration" || readUpdateFixture(t, tx.displaced) != "write before interruption" {
		t.Fatal("repeated recovery overwrote data")
	}
}
