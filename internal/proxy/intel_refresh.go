package proxy

import (
	"context"
	"encoding/json"
	"niubwaf/internal/background"
	"niubwaf/internal/statefile"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Manual and scheduled refreshes share a single writer per data source.
type intelRefresh struct {
	ctx    context.Context
	cancel context.CancelFunc
	writer sync.Mutex
	closed bool
	done   chan struct{}
	task   background.Task
}

func (r *intelRefresh) startLoop(ctx context.Context, name string, period time.Duration, refresh func()) {
	r.ctx, r.cancel = context.WithCancel(ctx)
	r.done = make(chan struct{})
	r.task = background.Open(ctx, name)
	go func() {
		defer close(r.done)
		ticker := time.NewTicker(period)
		defer ticker.Stop()
		refresh()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-ticker.C:
				refresh()
			}
		}
	}()
}

func (r *intelRefresh) Close() {
	if r.cancel != nil {
		r.cancel()
	}
	r.writer.Lock()
	r.closed = true
	r.task.Close()
	r.writer.Unlock()
	if r.done != nil {
		<-r.done
	}
}

func (r *intelRefresh) begin() bool {
	if !r.writer.TryLock() {
		return false
	}
	if r.closed || (r.ctx != nil && r.ctx.Err() != nil) {
		r.writer.Unlock()
		return false
	}
	return true
}

func (r *intelRefresh) context() context.Context {
	if r.ctx == nil {
		return context.Background()
	}
	return r.ctx
}

func writeIntelCache(path string, value any) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".intel-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(value)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = statefile.Replace(f.Name(), path); err != nil {
		return err
	}
	return statefile.SyncDirectory(dir)
}
