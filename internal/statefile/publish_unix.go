//go:build !windows

package statefile

import (
	"errors"
	"os"
	"path/filepath"
)

// Publish makes a synced file visible at path without replacing existing state.
func Publish(temp, path string) error {
	if err := os.Link(temp, path); err != nil {
		return err
	}
	return SyncDirectory(filepath.Dir(path))
}

// SyncDirectory persists changes to directory entries.
func SyncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
