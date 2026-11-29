package api

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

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
