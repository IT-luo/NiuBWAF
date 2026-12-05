//go:build !windows

package statefile

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Publish makes a synced file visible at path without replacing existing state.
func Publish(temp, path string) error {
	if err := os.Link(temp, path); err != nil {
		return err
	}
	return SyncDirectory(filepath.Dir(path))
}

// Replace atomically selects the new state using a same-directory rename.
func Replace(temp, path string) error { return os.Rename(temp, path) }

// TryExclusiveLock holds an advisory lock until file is closed.
func TryExclusiveLock(file *os.File) (bool, error) {
	for {
		err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EWOULDBLOCK):
			return false, nil
		default:
			return err == nil, err
		}
	}
}

// SyncDirectory persists changes to directory entries.
func SyncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
