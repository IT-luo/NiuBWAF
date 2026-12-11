package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"niubwaf/internal/api"
)

const (
	upgradeStatusEnv     = "NIUBWAF_HOT_UPGRADE_STATUS"
	upgradeRetiringLimit = 2
	upgradeStatusTimeout = time.Second
)

type upgradeConnectionSample struct {
	count int64
	at    time.Time
}

func (p *upgradeProcess) readConnectionSamples(ready *os.File) {
	defer ready.Close()
	defer p.sample.Store(nil)
	var sample [8]byte
	for {
		if _, err := io.ReadFull(ready, sample[:]); err != nil {
			return
		}
		p.sample.Store(&upgradeConnectionSample{count: int64(binary.BigEndian.Uint64(sample[:])), at: time.Now()})
	}
}

type retiringUpgradeProcess struct {
	process *upgradeProcess
	since   time.Time
}

type upgradeRetirements struct {
	mu    sync.Mutex
	alive []retiringUpgradeProcess
}

func (r *upgradeRetirements) add(p *upgradeProcess) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alive = append(r.alive, retiringUpgradeProcess{process: p, since: time.Now()})
}

// live drops reaped workers before reporting status or making an admission decision.
func (r *upgradeRetirements) live() []retiringUpgradeProcess {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alive = slices.DeleteFunc(r.alive, func(p retiringUpgradeProcess) bool {
		select {
		case <-p.process.done:
			return true
		default:
			return false
		}
	})
	return slices.Clone(r.alive)
}

func (r *upgradeRetirements) processes() []*upgradeProcess {
	var processes []*upgradeProcess
	for _, p := range r.live() {
		processes = append(processes, p.process)
	}
	return processes
}

func (r *upgradeRetirements) snapshot() api.HotUpgradeStatus {
	live := r.live()
	now := time.Now()
	status := api.HotUpgradeStatus{State: "available", RetiringCount: len(live), RetiringLimit: upgradeRetiringLimit}
	for _, retiring := range live {
		worker := api.RetiringUpgradeWorker{
			PID: retiring.process.cmd.Process.Pid, ElapsedSeconds: int64(now.Sub(retiring.since) / time.Second),
		}
		if sample := retiring.process.sample.Load(); sample != nil && now.Sub(sample.at) <= 3*time.Second {
			worker.OpenConnections = &sample.count
		}
		status.Retiring = append(status.Retiring, worker)
	}
	return status
}

func (r *upgradeRetirements) listen(ctx context.Context) (string, func(), error) {
	// Use a private, short pathname that works even with a long data directory.
	dir, err := os.MkdirTemp("/tmp", "niubwaf-upgrade-")
	if err != nil {
		return "", nil, err
	}
	path := filepath.Join(dir, "status.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		os.Remove(dir)
		return "", nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.SetWriteDeadline(time.Now().Add(upgradeStatusTimeout))
			json.NewEncoder(conn).Encode(r.snapshot())
			conn.Close()
		}
	}()
	stopOnCancel := context.AfterFunc(ctx, func() { listener.Close() })
	return path, func() {
		stopOnCancel()
		listener.Close()
		<-done
		os.Remove(dir)
	}, nil
}

func (w *upgradeWorker) hotUpgradeStatus(ctx context.Context) api.HotUpgradeStatus {
	if w.statusAddress == "" {
		return api.HotUpgradeStatus{State: "legacy_supervisor"}
	}
	unavailable := api.HotUpgradeStatus{State: "unavailable"}
	ctx, cancel := context.WithTimeout(ctx, upgradeStatusTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", w.statusAddress)
	if err != nil {
		return unavailable
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var status api.HotUpgradeStatus
	if err := json.NewDecoder(io.LimitReader(conn, 4096)).Decode(&status); err != nil || status.State != "available" || status.RetiringLimit < 1 {
		return unavailable
	}
	return status
}
