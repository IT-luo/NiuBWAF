package main

import (
	_ "embed"
	"errors"
	"flag"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"niubwaf/internal/programupdate"
)

//go:embed deploy/niubwaf-program-update
var programUpdateScript string

//go:embed deploy/niubwaf-program-update.service
var programUpdateService string

//go:embed deploy/niubwaf-program-update@.service
var programUpdateConsoleService string

//go:embed deploy/niubwaf-program-update.timer
var programUpdateTimer string

var programUpdatePublicKey string

func runProgramUpdateCommand(args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	switch args[0] {
	case "program-update-dispatch":
		if runtime.GOOS != "linux" || os.Geteuid() != 0 || len(args) != 1 {
			return true, errors.New("program update dispatch requires Linux root")
		}
		return true, programupdate.DispatchConsoleJob(os.Getenv("NIUB_UPDATE_DB"))
	case "program-update":
		bootstrap := len(args) >= 2 && args[1] == "--bootstrap"
		if bootstrap && len(args) != 2 {
			return true, errors.New("program-update --bootstrap does not accept arguments")
		}
		if len(args) == 2 && (args[1] == "--has-console-setup" || args[1] == "--has-custom-update-path") {
			if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || programUpdatePublicKey == "" {
				return true, errors.New("build has no embedded Linux update key")
			}
			return true, nil
		}
		if len(args) == 2 && args[1] == "--help" {
			_, err := os.Stdout.WriteString("用法: niubwaf program-update [--check | --enable | --disable | --bootstrap | --recover | --setup-console [PUBLIC_KEY]]\n")
			return true, err
		}
		if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
			return true, errors.New("程序自动更新目前仅支持 Linux amd64 systemd 部署")
		}
		shellArgs := append([]string{"-c", strings.ReplaceAll(programUpdateScript, "\r\n", "\n"), "niubwaf program-update"}, args[1:]...)
		cmd := exec.Command("/bin/bash", shellArgs...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if len(args) == 3 && args[1] == "--setup-console" {
			if err := programupdate.CheckKey(args[2]); err != nil {
				return true, err
			}
		}
		cmd.Env = append(os.Environ(),
			"NIUB_UPDATE_EMBEDDED_PUBLIC_KEY="+programUpdatePublicKey,
			"NIUB_UPDATE_CONSOLE_SERVICE="+strings.ReplaceAll(programUpdateConsoleService, "\r\n", "\n"),
			"NIUB_UPDATE_EMBEDDED_SERVICE="+strings.ReplaceAll(programUpdateService, "\r\n", "\n"),
			"NIUB_UPDATE_EMBEDDED_TIMER="+strings.ReplaceAll(programUpdateTimer, "\r\n", "\n"),
		)
		if bootstrap {
			if !programupdate.ValidVersion(version) || programUpdatePublicKey == "" {
				return true, errors.New("bootstrap requires a signed stable Linux release")
			}
			if !programupdate.ValidDigest(os.Getenv("NIUB_UPDATE_BOOTSTRAP_DIGEST")) {
				return true, errors.New("bootstrap requires the installation archive SHA-256")
			}
			executable, err := os.Executable()
			if err != nil {
				return true, err
			}
			cmd.Env = append(cmd.Env, "NIUB_UPDATE_BOOTSTRAP_EXECUTABLE="+executable, "NIUB_UPDATE_BOOTSTRAP_VERSION="+version)
		}
		return true, cmd.Run()
	case "program-update-fetch":
		err := programupdate.RunFetch(args[1:], os.Stdout, os.Stderr)
		if errors.Is(err, flag.ErrHelp) {
			err = nil
		}
		return true, err
	default:
		return false, nil
	}
}
