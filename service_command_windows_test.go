package main

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestWindowsServiceWaitTracksProgressAndHasHardLimit(t *testing.T) {
	for _, tc := range []struct {
		name     string
		progress bool
		stopsAt  time.Duration
		wantTime time.Duration
		wantErr  bool
	}{
		{"slow stop", true, 50 * time.Second, 50 * time.Second, false},
		{"stalled", false, time.Hour, 45 * time.Second, true},
		{"perpetual checkpoints", true, time.Hour, 2 * time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				query := func() (svc.Status, error) {
					elapsed := time.Since(start)
					if elapsed >= tc.stopsAt {
						return svc.Status{State: svc.Stopped}, nil
					}
					status := svc.Status{State: svc.StopPending, WaitHint: 15000, CheckPoint: 1}
					if tc.progress {
						status.CheckPoint += uint32(elapsed / (5 * time.Second))
					}
					return status, nil
				}
				err := waitWindowsService(query, svc.Stopped)
				if elapsed := time.Since(start); elapsed != tc.wantTime || (err != nil) != tc.wantErr {
					t.Fatalf("elapsed=%v, error=%v", elapsed, err)
				}
			})
		})
	}
}

func TestWindowsServiceCommandsWaitForOppositeTransition(t *testing.T) {
	for _, tc := range []struct {
		name             string
		initial, settled svc.State
		target           svc.State
	}{
		{name: "start while stopping", initial: svc.StopPending, settled: svc.Stopped, target: svc.Running},
		{name: "stop while starting", initial: svc.StartPending, settled: svc.Running, target: svc.Stopped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				state := tc.initial
				transitionAt := time.Now().Add(time.Second)
				requests := 0
				request := func() error {
					if state != tc.settled {
						t.Fatalf("issued control in state %v, want %v", state, tc.settled)
					}
					requests++
					state = tc.target
					return nil
				}
				control := windowsUpdateService{
					query: func() (svc.Status, error) {
						if state == tc.initial && !time.Now().Before(transitionAt) {
							state = tc.settled
						}
						return svc.Status{State: state}, nil
					},
					requestStart: request,
					requestStop:  request,
				}
				run := control.start
				if tc.target == svc.Stopped {
					run = control.stop
				}
				if err := run(); err != nil || requests != 1 || state != tc.target {
					t.Fatalf("control returned %v after %d requests, final state %v", err, requests, state)
				}
			})
		})
	}
}

func TestWindowsServiceRegistrationFlags(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags []string
		valid bool
	}{
		{name: "a directory named version", flags: []string{"-data", "version"}, valid: true},
		{name: "override Linux mode", flags: []string{"-hot-upgrade=false"}, valid: true},
		{name: "Linux mode", flags: []string{"-hot-upgrade"}},
		{name: "explicit Linux mode", flags: []string{"--hot-upgrade=true"}},
		{name: "one shot", flags: []string{"-check-ports"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateWindowsServiceFlags(tc.flags); (err == nil) != tc.valid {
				t.Fatalf("validateWindowsServiceFlags(%v) = %v, want valid=%v", tc.flags, err, tc.valid)
			}
		})
	}
}

func TestWindowsServiceFailsBeforeReady(t *testing.T) {
	service := wafWindowsService{run: func(context.Context, func()) {}}
	_, exit := service.Execute(nil, make(chan svc.ChangeRequest), make(chan svc.Status, 2))
	if exit == 0 {
		t.Fatal("service exited before readiness with a successful status")
	}
}

func TestWindowsServiceReportsReadyAndStops(t *testing.T) {
	changes := make(chan svc.Status, 4)
	requests := make(chan svc.ChangeRequest, 1)
	stopped := make(chan uint32, 1)
	service := wafWindowsService{run: func(ctx context.Context, ready func()) {
		ready()
		<-ctx.Done()
	}}
	go func() {
		_, exit := service.Execute(nil, requests, changes)
		stopped <- exit
	}()
	expect := func(state svc.State) {
		t.Helper()
		select {
		case status := <-changes:
			if status.State != state {
				t.Fatalf("service state = %d, want %d", status.State, state)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for state %d", state)
		}
	}
	expect(svc.StartPending)
	expect(svc.Running)
	requests <- svc.ChangeRequest{Cmd: svc.Stop}
	expect(svc.StopPending)
	select {
	case exit := <-stopped:
		if exit != 0 {
			t.Fatalf("service exit code = %d", exit)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("service failed to stop")
	}
}
