package statefile

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// Publish makes a synced file visible at path without replacing existing state.
func Publish(temp, path string) error {
	oldName, err := absoluteFilename(temp)
	if err != nil {
		return err
	}
	newName, err := absoluteFilename(path)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(oldName, newName, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return &os.LinkError{Op: "move", Old: temp, New: path, Err: err}
	}
	return nil
}

func absoluteFilename(path string) (*uint16, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	return windows.UTF16PtrFromString(absolute)
}

// Publish requests write-through for the move on Windows.
func SyncDirectory(_ string) error { return nil }
