package background

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

func TestTaskGenerationAndCancellation(t *testing.T) {
	var r, other Registry
	ctx := r.Context(context.Background())
	old := Open(ctx, "cert.issue")
	old.Begin()
	old.End(ctx, errors.New("private-token"))
	next := Open(ctx, "cert.issue")
	old.Close()
	next.Begin()
	s := r.Snapshot()[0]
	if !s.Active || !s.Running || s.LastRun.IsZero() || s.LastError.IsZero() || !s.LastSuccess.IsZero() {
		t.Fatal(s)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	next.End(cancelled, nil)
	if !r.Snapshot()[0].LastSuccess.IsZero() {
		t.Fatal("cancel recorded as success")
	}
	next.Begin()
	next.End(ctx, nil)
	next.Close()
	s = r.Snapshot()[0]
	if s.Active || s.Running || s.LastSuccess.IsZero() || len(other.Snapshot()) != 0 {
		t.Fatal(s)
	}
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), "private-token") {
		t.Fatal("raw error exposed")
	}
}

func TestConcurrentSnapshots(t *testing.T) {
	var r Registry
	ctx := r.Context(context.Background())
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b", "c"} {
		wg.Go(func() {
			task := Open(ctx, name)
			defer task.Close()
			for range 100 {
				task.Begin()
				_ = r.Snapshot()
				task.End(ctx, nil)
			}
		})
	}
	wg.Wait()
	for i, s := range r.Snapshot() {
		if s.Active || s.Name != []string{"a", "b", "c"}[i] {
			t.Fatal(s)
		}
	}
}

func TestOneShotCompletionIsGenerationLocal(t *testing.T) {
	var registry Registry
	ctx := registry.Context(context.Background())
	first := Open(ctx, "install.report")
	first.Begin()
	first.End(ctx, nil)
	first.Complete()
	first.Close()
	if !registry.Snapshot()[0].Completed {
		t.Fatal("completion was lost on close")
	}
	next := Open(ctx, "install.report")
	next.Close()
	if registry.Snapshot()[0].Completed {
		t.Fatal("stopped generation inherited completion")
	}
}

func TestWaitingForWorkPreservesFailureHistory(t *testing.T) {
	var registry Registry
	ctx := registry.Context(context.Background())
	task := Open(ctx, "program.update-audit")
	task.Begin()
	task.End(ctx, context.DeadlineExceeded)
	before := registry.Snapshot()[0]
	task.WaitForWork()
	idle := registry.Snapshot()[0]
	if !idle.Waiting || idle.Running || idle.LastRun != before.LastRun || idle.LastError != before.LastError ||
		idle.ErrorKind != "timeout" || !idle.LastSuccess.IsZero() {
		t.Fatal(idle)
	}
	task.Begin()
	if next := registry.Snapshot()[0]; next.Waiting || !next.Running {
		t.Fatal(next)
	}
}
