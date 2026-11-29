//go:build !windows

package installstats

import (
	"errors"
	"os"
	"path/filepath"
)

func publishFile(temp, path string, replace bool) error {
	if replace {
		if err := os.Rename(temp, path); err != nil {
			return err
		}
	} else if err := os.Link(temp, path); err != nil {
		return err
	}
	return syncParent(path)
}

// Sync the directory entry before acknowledging a write to a reporter.
func syncParent(path string) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func isPublicationBusy(error) bool { return false }
