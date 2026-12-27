package store

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestBackupRetentionAfterTimezoneChange(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	local := time.FixedZone("UTC+8", 8*60*60)
	var names []string
	for i := range 8 {
		created := start.Add(time.Duration(i) * time.Minute)
		label := created
		if i < 6 {
			label = created.In(local)
		}
		name := "niubwaf-" + label.Format("20060102-150405") + ".db"
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("snapshot"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, created, created); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := pruneBackups(dir, names[7]); err != nil {
		t.Fatal(err)
	}
	kept, err := BackupNames(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(kept, names[1:]) {
		t.Fatalf("kept %v, want the seven most recent snapshots %v", kept, names[1:])
	}
}

func TestBackupInterruptedWriter(t *testing.T) {
	const childDir = "NIUBWAF_TEST_PENDING_BACKUP_DIR"
	if dir := os.Getenv(childDir); dir != "" {
		err := withFileLock(filepath.Join(dir, ".backup.lock"), func() error {
			for _, suffix := range []string{"", "-journal", "-shm", "-wal"} {
				if err := os.WriteFile(filepath.Join(dir, ".backup-pending-123"+suffix), []byte("partial"), 0600); err != nil {
					return err
				}
			}
			fmt.Println("ready")
			_, err := io.Copy(io.Discard, os.Stdin)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	s := openHardening(t)
	for _, managed := range []bool{false, true} {
		t.Run(fmt.Sprintf("managed=%t", managed), func(t *testing.T) {
			dir := t.TempDir()
			keep := []string{"niubwaf-20261119-101429.db", ".backup-pending-notes", ".backup-pending-123.copy"}
			for _, name := range keep {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestBackupInterruptedWriter$")
			cmd.Env = append(os.Environ(), childDir+"="+dir)
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer cmd.Wait()
			defer cmd.Process.Kill()
			reader := bufio.NewScanner(stdout)
			if !reader.Scan() || reader.Text() != "ready" {
				t.Fatalf("child failed to stage backup: %q", reader.Text())
			}
			done := make(chan error, 1)
			go func() {
				if managed {
					_, err := s.CreateBackup(dir)
					done <- err
				} else {
					done <- s.Backup(filepath.Join(dir, "snapshot.db"))
				}
			}()
			select {
			case err := <-done:
				t.Fatalf("backup bypassed active writer: %v", err)
			case <-time.After(150 * time.Millisecond):
			}
			pending := filepath.Join(dir, ".backup-pending-123")
			if _, err := os.Stat(pending); err != nil {
				t.Fatalf("live backup removed: %v", err)
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			for _, suffix := range []string{"", "-journal", "-wal", "-shm"} {
				if _, err := os.Stat(pending + suffix); !os.IsNotExist(err) {
					t.Fatalf("orphan %q still present: %v", suffix, err)
				}
			}
			for _, name := range keep {
				if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(data) != "original" {
					t.Fatalf("changed %s: %q, %v", name, data, err)
				}
			}
		})
	}
}
