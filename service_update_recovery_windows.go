package main

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"niubwaf/internal/statefile"
	"niubwaf/internal/store"
)

const (
	windowsUpdateTask      = "NiuBWAF-Program-Update"
	windowsUpdateStopping  = "stopping"
	windowsUpdateSwitching = "switching"
	windowsUpdateCommitted = "committed"
	windowsUpdateRestored  = "restored"
)

type windowsUpdateTransaction struct {
	executable, backup, phaseFile string
	liveDB, snapshot, displaced   string
}

func (t windowsUpdateTransaction) phase() (string, error) {
	body, err := os.ReadFile(t.phaseFile)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	switch string(body) {
	case windowsUpdateStopping, windowsUpdateSwitching, windowsUpdateCommitted, windowsUpdateRestored:
		return string(body), nil
	}
	return "", errors.New("invalid Windows update journal")
}

func (t windowsUpdateTransaction) activate(candidate string, stop, startOld, startNew func() error) error {
	// A prior helper may have been interrupted before recording its first phase.
	if err := removeIfPresent(t.backup); err != nil {
		return err
	}
	if err := copyWindowsBinary(t.executable, t.backup); err != nil {
		return err
	}
	if err := writeWindowsUpdateState(t.phaseFile, windowsUpdateStopping); err != nil {
		return err
	}
	if err := stop(); err != nil {
		return errors.Join(err, t.recover(windowsUpdateStopping, stop, startOld))
	}
	if err := store.SnapshotDatabase(t.liveDB, t.snapshot); err != nil {
		return errors.Join(err, t.recover(windowsUpdateStopping, stop, startOld))
	}
	if err := writeWindowsUpdateState(t.phaseFile, windowsUpdateSwitching); err != nil {
		return errors.Join(err, t.recover(windowsUpdateStopping, stop, startOld))
	}
	if err := replaceStoppedWindowsBinary(candidate, t.executable); err != nil {
		return errors.Join(err, t.recover(windowsUpdateSwitching, stop, startOld))
	}
	if err := startNew(); err != nil {
		return errors.Join(err, t.recover(windowsUpdateSwitching, stop, startOld))
	}
	if err := writeWindowsUpdateState(t.phaseFile, windowsUpdateCommitted); err != nil {
		return errors.Join(err, t.recover(windowsUpdateSwitching, stop, startOld))
	}
	return nil
}

func (t windowsUpdateTransaction) recover(phase string, stop, startOld func() error) error {
	if err := t.restore(phase, stop, startOld); err != nil {
		return errors.Join(errWindowsUpdateRollbackFailed, err)
	}
	return errWindowsUpdateRolledBack
}

func (t windowsUpdateTransaction) restore(phase string, stop, startOld func() error) error {
	if phase == windowsUpdateSwitching {
		if err := stop(); err != nil && !errors.Is(err, errLateWindowsStop) {
			return err
		}
		// Retain the source for retries if replacing the executable, restoring
		// SQLite or restarting the service is interrupted again.
		restore := t.backup + ".restore"
		if err := removeIfPresent(restore); err != nil {
			return err
		}
		defer os.Remove(restore)
		if err := copyWindowsBinary(t.backup, restore); err != nil {
			return err
		}
		if err := store.RestoreDatabase(t.liveDB, t.snapshot, t.displaced); err != nil {
			return err
		}
		if err := replaceStoppedWindowsBinary(restore, t.executable); err != nil {
			return err
		}
		// The old service can resume writes once the stopping phase is durable.
		// Further retries must not restore the snapshot over those writes.
		if err := writeWindowsUpdateState(t.phaseFile, windowsUpdateStopping); err != nil {
			return err
		}
	}
	if err := startOld(); err != nil {
		return err
	}
	return writeWindowsUpdateState(t.phaseFile, windowsUpdateRestored)
}

func removeIfPresent(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func writeWindowsUpdateState(path, value string) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".niubwaf-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(value)
	if err := errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return statefile.Replace(file.Name(), path)
}

func scheduleWindowsUpdate(helper string, args []string) error {
	if windowsUpdateTaskCommand("/Query", "/TN", windowsUpdateTask) == nil {
		return errors.New("已有 Windows 更新或恢复任务正在执行")
	}
	file, err := os.CreateTemp(filepath.Dir(helper), ".niubwaf-task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err := errors.Join(writeWindowsTaskXML(file, helper, args), file.Close()); err != nil {
		return err
	}
	if err := windowsUpdateTaskCommand("/Create", "/TN", windowsUpdateTask, "/XML", file.Name(), "/RU", "SYSTEM"); err != nil {
		return err
	}
	// A failed immediate launch is retried by the time trigger, including
	// if the originating WAF process exits while registering the task.
	_ = windowsUpdateTaskCommand("/Run", "/TN", windowsUpdateTask)
	return nil
}

func finishWindowsUpdateTask(helper string) error {
	if err := windowsUpdateTaskCommand("/Delete", "/TN", windowsUpdateTask, "/F"); err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(helper)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(path, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

func windowsUpdateTaskCommand(args ...string) error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, filepath.Join(system, "schtasks.exe"), args...)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("Windows update task %s: %w: %s", args[0], err, out)
	}
	return nil
}

func writeWindowsTaskXML(file *os.File, helper string, args []string) error {
	var document strings.Builder
	fmt.Fprintf(&document, `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <TimeTrigger><Repetition><Interval>PT1M</Interval></Repetition><StartBoundary>%s</StartBoundary><Enabled>true</Enabled></TimeTrigger>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
  </Triggers>
  <Principals><Principal id="System"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT22M</ExecutionTimeLimit></Settings>
    <Actions Context="System"><Exec><Command>`, time.Now().Add(time.Minute).Format(time.RFC3339))
	if err := xml.EscapeText(&document, []byte(helper)); err != nil {
		return err
	}
	document.WriteString("</Command><Arguments>")
	if err := xml.EscapeText(&document, []byte(windows.ComposeCommandLine(args))); err != nil {
		return err
	}
	document.WriteString("</Arguments></Exec></Actions></Task>\n")
	// schtasks imports XML with MSXML, which requires an explicit UTF-16
	// byte-order marker when reading a task from a file.
	encoded := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune(document.String())) {
		encoded = binary.LittleEndian.AppendUint16(encoded, unit)
	}
	_, err := file.Write(encoded)
	return err
}
