package main

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestBootstrapIsDocumented(t *testing.T) {
	handled, err := runProgramUpdateCommand([]string{"program-update", "--bootstrap", "invalid"})
	if !handled || err == nil || !strings.Contains(err.Error(), "bootstrap") {
		t.Fatalf("bootstrap should reject unsupported arguments, got %v", err)
	}
	if runtime.GOOS != "linux" {
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProgramUpdateHelpProcess$")
	cmd.Env = append(os.Environ(), "NIUB_TEST_PROGRAM_UPDATE_HELP=1")
	body, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(body), "--bootstrap") {
		t.Fatalf("bootstrap missing from help: %s (%v)", body, err)
	}
}

func TestProgramUpdateHelpProcess(t *testing.T) {
	if os.Getenv("NIUB_TEST_PROGRAM_UPDATE_HELP") != "1" {
		return
	}
	if _, err := runProgramUpdateCommand([]string{"program-update", "--help"}); err != nil {
		t.Fatal(err)
	}
}
