package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const wafServiceName = "NiuBWAF"

func handleServiceCommand(args []string) bool {
	if len(args) == 0 || (args[0] != "service" && args[0] != "-service-run" && args[0] != "-service-update") {
		return false
	}
	var err error
	if args[0] == "-service-update" {
		err = runWindowsServiceUpdate(args[1:])
	} else if args[0] == "-service-run" {
		if len(args) < 2 {
			err = fmt.Errorf("服务启动目录缺失")
		} else if err = os.Chdir(args[1]); err == nil {
			os.Args = append([]string{os.Args[0]}, args[2:]...)
			err = svc.Run(wafServiceName, wafWindowsService{run: runWAF})
		}
	} else {
		err = manageWindowsService(args[1:])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return true
}

func manageWindowsService(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("用法: niubwaf service install [-- 启动参数] | start | stop | status | uninstall")
	}
	command := args[0]
	if command != "install" && command != "start" && command != "stop" && command != "status" && command != "uninstall" {
		return fmt.Errorf("未知服务命令 %q", command)
	}
	if command != "install" && len(args) != 1 {
		return fmt.Errorf("%s 不接受启动参数", command)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败，请使用管理员终端: %w", err)
	}
	defer m.Disconnect()
	if command == "install" {
		executable, err := os.Executable()
		if err != nil {
			return err
		}
		dir, err := os.Getwd()
		if err != nil {
			return err
		}
		flags := args[1:]
		if len(flags) > 0 && flags[0] == "--" {
			flags = flags[1:]
		}
		if err := validateWindowsServiceFlags(flags); err != nil {
			return err
		}
		service, err := m.CreateService(wafServiceName, filepath.Clean(executable), mgr.Config{
			DisplayName: "NiuB WAF", StartType: mgr.StartAutomatic,
		}, append([]string{"-service-run", dir}, flags...)...)
		if err != nil {
			return fmt.Errorf("注册 Windows 服务失败: %w", err)
		}
		defer service.Close()
		fmt.Println("已注册 NiuBWAF 服务，启动类型为自动")
		return nil
	}
	service, err := m.OpenService(wafServiceName)
	if err != nil {
		return err
	}
	defer service.Close()
	control := windowsServiceControls(service)
	switch command {
	case "status":
		state, err := control.query()
		if err != nil {
			return err
		}
		fmt.Printf("NiuBWAF: %s\n", windowsServiceState(state.State))
		return nil
	case "start":
		return control.start()
	case "stop", "uninstall":
		if err := control.stop(); err != nil && !errors.Is(err, errLateWindowsStop) {
			return err
		}
		if command == "uninstall" {
			return service.Delete()
		}
	}
	return nil
}

func validateWindowsServiceFlags(flags []string) error {
	for _, arg := range flags {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name, value, explicit := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		switch name {
		case "version", "help", "h", "check-ports", "geo-download", "geo-activate", "service-run":
			return fmt.Errorf("服务启动不支持一次性参数 %q", arg)
		case "hot-upgrade":
			enabled, err := strconv.ParseBool(value)
			if !explicit || err != nil || enabled {
				return fmt.Errorf("Windows 服务不支持 Linux 热升级参数 %q", arg)
			}
		}
	}
	return nil
}

func windowsServiceState(state svc.State) string {
	switch state {
	case svc.Running:
		return "运行中"
	case svc.Stopped:
		return "已停止"
	case svc.StartPending:
		return "正在启动"
	case svc.StopPending:
		return "正在停止"
	default:
		return fmt.Sprintf("状态 %d", state)
	}
}

type serviceStatusQuery func() (svc.Status, error)

// mgr.Service.Query omits the checkpoint and wait hint in x/sys v0.49.0.
func windowsServiceStatus(service *mgr.Service) serviceStatusQuery {
	return func() (svc.Status, error) {
		var status windows.SERVICE_STATUS
		err := windows.QueryServiceStatus(service.Handle, &status)
		return svc.Status{
			State:         svc.State(status.CurrentState),
			CheckPoint:    status.CheckPoint,
			WaitHint:      status.WaitHint,
			Win32ExitCode: status.Win32ExitCode,
		}, err
	}
}

func waitWindowsService(query serviceStatusQuery, want svc.State) error {
	const stallTimeout = 45 * time.Second
	start := time.Now()
	deadline := start.Add(2 * time.Minute)
	progressDeadline := start.Add(stallTimeout)
	pending := svc.StopPending
	if want == svc.Running {
		pending = svc.StartPending
	}
	var last svc.Status
	for {
		status, err := query()
		if err != nil {
			return err
		}
		if status.State == want {
			return nil
		}
		now := time.Now()
		if status.State == pending && (last.State != pending || status.CheckPoint > last.CheckPoint) {
			progressDeadline = now.Add(max(stallTimeout, time.Duration(status.WaitHint)*time.Millisecond))
		}
		last = status
		if (want == svc.Running && status.State == svc.Stopped) || !now.Before(progressDeadline) || !now.Before(deadline) {
			return fmt.Errorf("服务未到达目标状态 %s，当前%s，退出码 %d", windowsServiceState(want), windowsServiceState(status.State), status.Win32ExitCode)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

type wafWindowsService struct {
	run func(context.Context, func())
}

func (service wafWindowsService) Execute(args []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if len(args) >= 2 && args[1] == "-verify-update" {
		if len(args) != 3 || !filepath.IsAbs(args[2]) {
			return false, uint32(windows.ERROR_INVALID_PARAMETER)
		}
		ctx = context.WithValue(ctx, serviceUpdateProofKey{}, func(dataDir string) error {
			dir, err := filepath.Abs(dataDir)
			name, ok := strings.CutPrefix(filepath.Base(args[2]), ".windows-update-")
			number, suffix := strings.CutSuffix(name, ".ready")
			_, numberErr := strconv.ParseUint(number, 10, 64)
			if err != nil || !strings.EqualFold(dir, filepath.Dir(filepath.Clean(args[2]))) || !ok || !suffix || numberErr != nil {
				return errors.New("invalid Windows update readiness path")
			}
			return writeWindowsUpdateState(args[2], fmt.Sprintf("%s\n%d\n", version, os.Getpid()))
		})
	}
	status := svc.Status{State: svc.StartPending, CheckPoint: 1, WaitHint: 15000}
	changes <- status
	ready := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		service.run(ctx, func() { close(ready) })
	}()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			if status.State != svc.StopPending {
				return false, 1067 // ERROR_PROCESS_ABORTED
			}
			return false, 0
		case <-ready:
			ready = nil
			if status.State == svc.StartPending {
				status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
				changes <- status
			}
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				changes <- status
			case svc.Stop, svc.Shutdown:
				status = svc.Status{State: svc.StopPending, CheckPoint: 1, WaitHint: 15000}
				changes <- status
				cancel()
			}
		case <-ticker.C:
			if status.State == svc.StartPending || status.State == svc.StopPending {
				status.CheckPoint++
				changes <- status
			}
		}
	}
}
