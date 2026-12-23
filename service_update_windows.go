package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"niubwaf/internal/programupdate"
	"niubwaf/internal/statefile"
)

var errWindowsUpdateRolledBack = errors.New("已恢复并启动旧版 Windows 服务")
var errWindowsUpdateRollbackFailed = errors.New("Windows 服务回滚失败")

func startWindowsServiceUpdate(source, target, digest, resultPath string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	resultPath, err = filepath.Abs(resultPath)
	if err != nil {
		return err
	}
	helper := strings.TrimSuffix(resultPath, ".result") + ".exe"
	if err := copyWindowsBinary(executable, helper); err != nil {
		return err
	}
	args := []string{"-service-update", executable, source, target, digest, resultPath}
	if feed := os.Getenv("NIUBWAF_TEST_RELEASE_FEED"); feed != "" {
		args = append(args, feed)
	}
	if err := scheduleWindowsUpdate(helper, args); err != nil {
		_ = os.Remove(helper)
		return err
	}
	return nil
}

func copyWindowsBinary(source, target string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err := errors.Join(err, out.Sync(), out.Close()); err != nil {
		_ = os.Remove(target)
		return err
	}
	return nil
}

func runWindowsServiceUpdate(args []string) (runErr error) {
	if len(args) != 5 && len(args) != 6 {
		return errors.New("invalid Windows update arguments")
	}
	if len(args) == 6 {
		// The release loader still requires a signed loopback HTTPS feed.
		if err := os.Setenv("NIUBWAF_TEST_RELEASE_FEED", args[5]); err != nil {
			return err
		}
	}
	executable, source, target, digest, resultPath := args[0], args[1], args[2], args[3], args[4]
	if !filepath.IsAbs(executable) || !filepath.IsAbs(resultPath) || !strings.HasSuffix(resultPath, ".result") {
		return errors.New("invalid Windows update paths")
	}
	base := strings.TrimSuffix(resultPath, ".result")
	helper, err := os.Executable()
	if err != nil || !strings.EqualFold(filepath.Clean(helper), filepath.Clean(base+".exe")) || strings.EqualFold(helper, executable) {
		return errors.New("Windows update must use its staged helper")
	}
	logFile, err := os.OpenFile(base+".exe.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer logFile.Close()
	transaction := windowsUpdateTransaction{
		executable: executable,
		backup:     filepath.Join(filepath.Dir(executable), filepath.Base(base)+".previous.exe"),
		phaseFile:  base + ".state", liveDB: filepath.Join(filepath.Dir(resultPath), "niubwaf.db"),
		snapshot: base + ".before.db", displaced: base + ".failed.db",
	}
	if _, err := os.Stat(resultPath); err == nil {
		return finishWindowsUpdateTask(helper)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	phase, err := transaction.phase()
	if err != nil {
		return err
	}
	defer func() {
		if runErr != nil {
			fmt.Fprintln(logFile, runErr)
		}
		state := "succeeded"
		switch {
		case errors.Is(runErr, errWindowsUpdateRollbackFailed):
			// Keep the scheduled task and journal. The next trigger retries recovery.
			return
		case errors.Is(runErr, errWindowsUpdateRolledBack):
			state = "rolled_back"
		case runErr != nil:
			state = "failed"
		}
		if err := writeWindowsUpdateState(resultPath, state); err != nil {
			runErr = errors.Join(runErr, err)
			return
		}
		_ = os.Remove(transaction.backup)
		_ = os.Remove(transaction.phaseFile)
		_ = os.Remove(base + ".ready")
		runErr = errors.Join(runErr, finishWindowsUpdateTask(helper))
	}()
	if phase == windowsUpdateCommitted {
		return nil
	}
	if phase == windowsUpdateRestored {
		return errWindowsUpdateRolledBack
	}
	defer func() {
		if phase != "" && runErr != nil && !errors.Is(runErr, errWindowsUpdateRolledBack) {
			runErr = errors.Join(errWindowsUpdateRollbackFailed, runErr)
		}
	}()
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(wafServiceName)
	if err != nil {
		return err
	}
	defer service.Close()
	config, err := service.Config()
	if err != nil {
		return err
	}
	command, err := windows.DecomposeCommandLine(config.BinaryPathName)
	if err != nil || len(command) < 3 || command[1] != "-service-run" ||
		!strings.EqualFold(filepath.Clean(command[0]), filepath.Clean(executable)) {
		return errors.New("configured service is not running the expected program")
	}
	update := windowsServiceControls(service)
	if phase != "" {
		return transaction.recover(phase, update.stop, update.start)
	}
	public, err := programupdate.ConsoleKey("", programUpdatePublicKey)
	if err != nil {
		return err
	}
	candidate, err := os.CreateTemp(filepath.Dir(executable), ".niubwaf-candidate-*.exe")
	if err != nil {
		return err
	}
	defer os.Remove(candidate.Name())
	if err := errors.Join(programupdate.PrepareWindows(source, public, version, target, digest, candidate),
		candidate.Sync(), candidate.Close()); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, candidate.Name(), "-version")
	probe.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	output, err := probe.Output()
	if err != nil || !bytes.Equal(bytes.TrimSpace(output), []byte("NiuB WAF "+target)) {
		return fmt.Errorf("candidate does not report version %s", target)
	}
	return transaction.activate(candidate.Name(), update.stop, update.start, func() error {
		return startVerifiedWindowsCandidate(service, base+".ready", target)
	})
}

func startVerifiedWindowsCandidate(service *mgr.Service, receipt, target string) error {
	if err := service.Start("-verify-update", receipt); err != nil {
		return err
	}
	if err := waitWindowsService(windowsServiceStatus(service), svc.Running); err != nil {
		return err
	}
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(service.Handle, windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &needed); err != nil {
		return err
	}
	if status.CurrentState != windows.SERVICE_RUNNING {
		return errors.New("candidate stopped before its readiness could be confirmed")
	}
	return verifyWindowsUpdateReceipt(receipt, target, status.ProcessId)
}

func verifyWindowsUpdateReceipt(path, target string, pid uint32) error {
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if pid == 0 || string(body) != fmt.Sprintf("%s\n%d\n", target, pid) {
		return errors.New("the Windows service did not confirm the expected version and process ID")
	}
	return nil
}

func windowsServiceControls(service *mgr.Service) windowsUpdateService {
	return windowsUpdateService{
		query: windowsServiceStatus(service),
		requestStop: func() error {
			_, err := service.Control(svc.Stop)
			return err
		},
		requestStart: func() error { return service.Start() },
	}
}

type windowsUpdateService struct {
	query        serviceStatusQuery
	requestStop  func() error
	requestStart func() error
}

func (s windowsUpdateService) start() error {
	status, err := s.query()
	if err != nil {
		return err
	}
	switch status.State {
	case svc.Running:
		return nil
	case svc.StartPending:
		return waitWindowsService(s.query, svc.Running)
	case svc.StopPending:
		if err := waitWindowsService(s.query, svc.Stopped); err != nil {
			return err
		}
	}
	if err := s.requestStart(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return waitWindowsService(s.query, svc.Running)
}

var errLateWindowsStop = errors.New("服务在停止等待超时后才退出")

// A timed out start can still finish. SCM cannot stop a starting service,
// and the updater must never replace its executable while it is in use.
func (s windowsUpdateService) settledState() (svc.State, error) {
	deadline := time.Now().Add(time.Minute)
	for {
		status, err := s.query()
		if err == nil && (status.State == svc.Stopped || status.State == svc.Running) {
			return status.State, nil
		}
		if !time.Now().Before(deadline) {
			return 0, errors.Join(errors.New("等待 Windows 服务恢复稳定状态超时"), err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (s windowsUpdateService) stop() error {
	state, err := s.settledState()
	if err != nil || state == svc.Stopped {
		return err
	}
	if err := s.requestStop(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return err
	}
	if err := waitWindowsService(s.query, svc.Stopped); err != nil {
		// The stop was accepted. Keep ownership until a late exit can be
		// recovered, or the bounded recovery window is exhausted.
		state, recoveryErr := s.settledState()
		if state == svc.Stopped {
			return errors.Join(errLateWindowsStop, err)
		}
		return errors.Join(err, recoveryErr)
	}
	return nil
}

func replaceStoppedWindowsBinary(source, target string) error {
	var err error
	for attempt := 0; attempt < 20; attempt++ {
		if err = statefile.Replace(source, target); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}
