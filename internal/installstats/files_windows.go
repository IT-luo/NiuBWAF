package installstats

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func publishFile(temp, path string, replace bool) error {
	oldPath, err := filepath.Abs(temp)
	if err != nil {
		return err
	}
	newPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	oldName, err := windows.UTF16PtrFromString(oldPath)
	if err != nil {
		return err
	}
	newName, err := windows.UTF16PtrFromString(newPath)
	if err != nil {
		return err
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if replace {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	if err := windows.MoveFileEx(oldName, newName, flags); err != nil {
		return &os.LinkError{Op: "move", Old: temp, New: path, Err: err}
	}
	return nil
}

// The Windows publication requests write-through on the rename itself.
func syncParent(_ string) error { return nil }

func isPublicationBusy(err error) bool { return errors.Is(err, windows.ERROR_SHARING_VIOLATION) }
