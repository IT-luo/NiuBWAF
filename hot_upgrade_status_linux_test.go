package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestLinuxHotUpgradeRetiringLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Completed dummy processes let the loop's normal shutdown path run without
	// sending signals to any live process.
	completed := func() *os.Process {
		t.Helper()
		cmd := exec.Command("true")
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		return cmd.Process
	}
	var retiring upgradeRetirements
	for range upgradeRetiringLimit {
		retiring.add(&upgradeProcess{cmd: &exec.Cmd{Process: completed()}, done: make(chan struct{})})
	}
	retiring.alive[0].since = time.Now().Add(-5 * time.Second)
	retiring.alive[1].process.sample.Store(&upgradeConnectionSample{at: time.Now(), count: 0})
	status := retiring.snapshot()
	if !status.AtLimit() || status.Retiring[0].ElapsedSeconds < 5 || status.Retiring[0].OpenConnections != nil ||
		status.Retiring[1].OpenConnections == nil || *status.Retiring[1].OpenConnections != 0 {
		t.Fatalf("unexpected retirement status: %+v", status)
	}
	one, two := retiring.alive[0].process, retiring.alive[1].process
	active := &upgradeProcess{cmd: &exec.Cmd{Process: completed()}, done: make(chan struct{})}
	reload := make(chan os.Signal)
	launches := make(chan struct{}, 3)
	finished := make(chan error, 1)
	go func() {
		finished <- runUpgradeLoop(ctx, reload, active, &retiring, func() (*upgradeProcess, error) {
			launches <- struct{}{}
			return nil, errors.New("failed candidate")
		})
	}()
	// The second send synchronizes with completion of the first reload handler.
	for range 2 {
		select {
		case reload <- nil:
		case <-ctx.Done():
			t.Fatal("reload loop did not receive signal")
		}
	}
	select {
	case <-launches:
		t.Fatal("started a candidate at the retirement limit")
	default:
	}
	close(one.done)
	// The second reload may have already observed the exit. Either way, the
	// next reload must be accepted after the slot was released.
	select {
	case reload <- nil:
	case <-ctx.Done():
		t.Fatal("reload loop did not receive signal after retirement")
	}
	select {
	case <-launches:
	case <-ctx.Done():
		t.Fatal("reload was not admitted after a retiring worker exited")
	}
	cancel()
	close(two.done)
	close(active.done)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

func TestLinuxHotUpgradeLegacySupervisorStatus(t *testing.T) {
	if got := new(upgradeWorker).hotUpgradeStatus(context.Background()); got.State != "legacy_supervisor" {
		t.Fatalf("legacy supervisor status = %+v", got)
	}
}
