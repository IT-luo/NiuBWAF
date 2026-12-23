package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"modernc.org/sqlite"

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
	db, err := openSnapshotDatabase(path, "ro")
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

func openSnapshotDatabase(path, mode string) (*sql.DB, error) {
	uri, err := snapshotDatabaseURI(path, mode)
	if err != nil {
		return nil, err
	}
	return sql.Open("sqlite", uri)
}

func snapshotDatabaseURI(path, mode string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	uriPath := filepath.ToSlash(absolute)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	uri := url.URL{Scheme: "file", Path: uriPath, RawQuery: "mode=" + mode + "&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)"}
	return uri.String(), nil
}

// SnapshotDatabase captures a database without starting the store or migrating it.
func SnapshotDatabase(source, dest string) error {
	db, err := openSnapshotDatabase(source, "ro")
	if err != nil {
		return err
	}
	defer db.Close()
	return (&Store{DB: db}).Backup(dest)
}

// RestoreDatabase restores a verified snapshot while the service is stopped.
// Keep a verified copy of the displaced state. SQLite applies the restored
// pages transactionally, including when the live database uses WAL.
func RestoreDatabase(live, snapshot, preserved string) error {
	for _, path := range []string{live, snapshot, preserved} {
		if path == "" {
			return errors.New("database and backup paths are required")
		}
	}
	liveInfo, err := os.Stat(live)
	if err != nil {
		return err
	}
	snapshotInfo, err := os.Stat(snapshot)
	if err != nil {
		return err
	}
	if os.SameFile(liveInfo, snapshotInfo) {
		return errors.New("cannot restore the live database into itself")
	}
	if err := verifyBackup(snapshot); err != nil {
		return err
	}
	if info, err := os.Stat(preserved); errors.Is(err, os.ErrNotExist) {
		if err := SnapshotDatabase(live, preserved); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if os.SameFile(info, liveInfo) || os.SameFile(info, snapshotInfo) {
		return errors.New("recovery copy must use a separate file")
	} else if err := verifyBackup(preserved); err != nil {
		return err
	}
	source, err := snapshotDatabaseURI(snapshot, "ro")
	if err != nil {
		return err
	}
	db, err := openSnapshotDatabase(live, "rw")
	if err != nil {
		return err
	}
	conn, err := db.Conn(context.Background())
	if err != nil {
		return errors.Join(err, db.Close())
	}
	err = conn.Raw(func(driver any) error {
		restore, err := driver.(interface {
			NewRestore(string) (*sqlite.Backup, error)
		}).NewRestore(source)
		if err != nil {
			return err
		}
		_, err = restore.Step(-1)
		return errors.Join(err, restore.Finish())
	})
	if err := errors.Join(err, conn.Close(), db.Close()); err != nil {
		return err
	}
	return verifyBackup(live)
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

// BackupNames lists published snapshots oldest first. The local time in a
// filename can move backwards on a time zone change or daylight saving shift.
func BackupNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	modified := make(map[string]time.Time)
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasPrefix(name, "niubwaf-") || !strings.HasSuffix(name, ".db") {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue // Another worker pruned it while the console was listing backups.
		}
		if err != nil {
			return nil, err
		}
		names = append(names, name)
		modified[name] = info.ModTime()
	}
	// Keep ReadDir's filename order as a tie-breaker on coarse filesystems.
	slices.SortStableFunc(names, func(a, b string) int {
		return modified[a].Compare(modified[b])
	})
	return names, nil
}
