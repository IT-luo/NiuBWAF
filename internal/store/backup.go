package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"niubwaf/internal/statefile"
)

// Backup stages and checks a consistent SQLite snapshot before publishing it.
func (s *Store) Backup(dest string) error {
	return withBackupLock(filepath.Dir(dest), func() error { return s.backupLocked(dest) })
}

const pendingPrefix = ".backup-pending-"

// CreateTemp appends decimal digits. SQLite may also leave a sidecar on interruption.
var pendingBackupName = regexp.MustCompile(`^` + regexp.QuoteMeta(pendingPrefix) + `[0-9]+(-(journal|wal|shm))?$`)

func withBackupLock(dir string, fn func() error) error {
	return withFileLock(filepath.Join(dir, ".backup.lock"), func() error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.Type().IsRegular() && pendingBackupName.MatchString(entry.Name()) {
				if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
					return err
				}
			}
		}
		return fn()
	})
}

func (s *Store) backupLocked(dest string) error {
	dest, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	pending, err := os.CreateTemp(filepath.Dir(dest), pendingPrefix+"*")
	if err != nil {
		return err
	}
	path := pending.Name()
	defer os.Remove(path)
	if err := pending.Close(); err != nil {
		return err
	}
	if _, err := s.DB.Exec("VACUUM INTO ?", path); err != nil {
		return err
	}
	if err := verifyBackup(path); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	return statefile.Publish(path, dest)
}

func verifyBackup(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	uriPath := filepath.ToSlash(absolute)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	uri := url.URL{Scheme: "file", Path: uriPath, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return err
	}
	var result string
	err = db.QueryRow("PRAGMA quick_check").Scan(&result)
	if err := errors.Join(err, db.Close()); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("备份完整性检查失败: %s", result)
	}
	return nil
}

// CreateBackup serializes publication and retention across workers.
func (s *Store) CreateBackup(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if err := statefile.SyncDirectory(filepath.Dir(dir)); err != nil {
		return "", err
	}
	var name string
	err := withBackupLock(dir, func() error {
		candidate := "niubwaf-" + time.Now().Format("20060102-150405.000000000") + "-" + RandToken()[:12] + ".db"
		if err := s.backupLocked(filepath.Join(dir, candidate)); err != nil {
			return err
		}
		name = candidate
		if err := pruneBackups(dir, candidate); err != nil {
			log.Printf("清理旧数据库备份失败: %v", err)
		}
		return nil
	})
	return name, err
}

func pruneBackups(dir, latest string) error {
	names, err := BackupNames(dir)
	if err != nil {
		return err
	}
	remaining := len(names) - 7
	for _, name := range names {
		if remaining <= 0 {
			break
		}
		if name == latest {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		remaining--
	}
	return nil
}

// BackupNames lists published snapshots in filename order.
func BackupNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type().IsRegular() && strings.HasPrefix(name, "niubwaf-") && strings.HasSuffix(name, ".db") {
			names = append(names, name)
		}
	}
	return names, nil
}
