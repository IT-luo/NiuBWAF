package main

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"niubwaf/internal/service"
)

type maintenanceRecorder struct {
	cancelAfter string
	cancel      context.CancelFunc
	steps       []string
}

func TestSharedSettingsRetryPublicationAfterTransientFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		reads, publications := 0, 0
		done := watchSharedSettings(ctx, func() (bool, error) {
			reads++
			if reads == 2 {
				return false, errors.New("temporary read failure")
			}
			return reads == 1, nil
		}, func() error {
			publications++
			if publications == 1 {
				return errors.New("temporary publication failure")
			}
			return nil
		})
		synctest.Wait()
		for i, want := range []int{1, 1, 2, 2} {
			time.Sleep(5 * time.Second)
			synctest.Wait()
			if publications != want || reads != i+1 {
				t.Fatalf("poll %d: reads=%d, publications=%d, want %d publications", i+1, reads, publications, want)
			}
		}
		cancel()
		<-done
	})
}

func (r *maintenanceRecorder) record(step string) {
	r.steps = append(r.steps, step)
	if step == r.cancelAfter {
		r.cancel()
	}
}

func (r *maintenanceRecorder) GetSetting(string) string { return "30" }

func (r *maintenanceRecorder) CleanupLogs(int) error {
	r.record("logs")
	return nil
}

func (r *maintenanceRecorder) CreateBackup(string) (string, error) {
	r.record("backup")
	return "test", nil
}

func TestMaintenanceStopsBetweenSteps(t *testing.T) {
	steps := []string{"logs", "sessions", "backup"}
	for i, step := range steps {
		t.Run(step, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			recorder := &maintenanceRecorder{cancelAfter: step, cancel: cancel}
			done := runMaintenance(ctx, service.Maintenance{
				Store: recorder,
				PurgeSessions: func() error {
					recorder.record("sessions")
					return nil
				},
			})
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("maintenance did not stop")
			}
			if want := steps[:i+1]; !slices.Equal(recorder.steps, want) {
				t.Fatalf("ran %v, want %v", recorder.steps, want)
			}
		})
	}
}

func TestMaintenanceJoinsAllStartedTasks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var tasks serviceJoins
		tasks.track(nil)
		first, second := make(chan struct{}), make(chan struct{})
		tasks.track(first)
		tasks.track(second)
		joined := make(chan struct{})
		go func() { tasks.wait(); close(joined) }()
		close(first)
		synctest.Wait()
		select {
		case <-joined:
			t.Fatal("returned while second task was running")
		default:
		}
		close(second)
		<-joined
	})
}

func TestInheritedHTTPSAddressUsesActualPort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	worker := &upgradeWorker{listeners: []*upgradeListener{nil, {Listener: listener}}}
	got, err := inheritedHTTPSAddress(worker)
	if err != nil || got != listener.Addr().String() {
		t.Fatalf("inherited HTTPS address = %q, %v", got, err)
	}
	if _, err := inheritedHTTPSAddress(&upgradeWorker{listeners: []*upgradeListener{nil, nil}}); err == nil {
		t.Fatal("missing HTTPS listener was accepted")
	}
}

func TestLiveGeoFollowerBacksOffAndRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		start := time.Now()
		calls := make(chan time.Duration, 32)
		done := watchLiveGeoBundle(ctx, func() error {
			elapsed := time.Since(start)
			calls <- elapsed
			if elapsed < 15*time.Second {
				return errors.New("validation failed")
			}
			return nil
		})
		for _, want := range []time.Duration{0, time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second, 16 * time.Second} {
			if got := <-calls; got != want {
				t.Fatalf("attempt at %s, want %s", got, want)
			}
		}
		cancel()
		<-done
	})
}
