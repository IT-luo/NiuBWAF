package statefile

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// TryExclusiveLock holds an advisory lock until file is closed.
func TryExclusiveLock(file *os.File) (bool, error) {
	err := windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return err == nil, err
}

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

// Replace atomically selects the new state using a same-directory move.
func Replace(temp, path string) error {
	oldName, err := absoluteFilename(temp)
	if err != nil {
		return err
	}
	newName, err := absoluteFilename(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(oldName, newName, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

// Publish requests write-through for the move on Windows.
func SyncDirectory(_ string) error { return nil }
