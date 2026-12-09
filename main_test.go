package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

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
