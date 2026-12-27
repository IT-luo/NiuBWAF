package api

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestListBackupsNewestFirstAcrossTimezones(t *testing.T) {
	a := &API{DataDir: t.TempDir()}
	if err := os.MkdirAll(a.backupDir(), 0700); err != nil {
		t.Fatal(err)
	}
	old, recent := "niubwaf-20261212-200000.db", "niubwaf-20261212-120500.db"
	for i, name := range []string{old, recent} {
		path := filepath.Join(a.backupDir(), name)
		if err := os.WriteFile(path, []byte("snapshot"), 0600); err != nil {
			t.Fatal(err)
		}
		at := time.Date(2026, 12, 12, 12, 5*i, 0, 0, time.UTC)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	response := httptest.NewRecorder()
	a.listBackups(response, httptest.NewRequest("GET", "/api/backups", nil))
	var rows []struct{ Name string }
	if err := json.Unmarshal(response.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Name != recent || rows[1].Name != old {
		t.Fatalf("expected most recent snapshot first, got %v", rows)
	}
}

func TestRunBackupPublishesDistinctReadableSnapshots(t *testing.T) {
	a := newReplayTestAPI(t)
	a.DataDir = t.TempDir()
	if err := a.Store.SetSetting("backup_test", "saved value"); err != nil {
		t.Fatal(err)
	}
	first, err := a.RunBackup()
	if err != nil {
		t.Fatal(err)
	}
	second, err := a.RunBackup()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("two snapshots received the same name: %s", first)
	}
	for _, name := range []string{first, second} {
		db, err := sql.Open("sqlite", filepath.Join(a.backupDir(), name))
		if err != nil {
			t.Fatal(err)
		}
		var value string
		err = db.QueryRow(`SELECT value FROM settings WHERE key='backup_test'`).Scan(&value)
		db.Close()
		if err != nil || value != "saved value" {
			t.Fatalf("backup %s value=%q, err=%v", name, value, err)
		}
	}
}

func TestRunBackupCleansUnpublishedSnapshotOnFailure(t *testing.T) {
	a := newReplayTestAPI(t)
	a.DataDir = t.TempDir()
	if err := a.Store.DB.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RunBackup(); err == nil {
		t.Fatal("backup unexpectedly succeeded with a closed source")
	}
	entries, err := os.ReadDir(a.backupDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != ".backup.lock" {
			t.Fatalf("failed backup left %s behind", entry.Name())
		}
	}
}
