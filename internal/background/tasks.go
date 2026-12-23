// Package background records worker-local recurring jobs. Owners keep control
// of scheduling, cancellation and joins (including hot-upgrade drains).
package background

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

type Status struct {
	Name        string    `json:"name"`
	Active      bool      `json:"active"`
	Running     bool      `json:"running"`
	Completed   bool      `json:"completed,omitempty"`
	Waiting     bool      `json:"waiting_for_work,omitempty"`
	LastRun     time.Time `json:"last_run"`
	LastSuccess time.Time `json:"last_success"`
	LastError   time.Time `json:"last_error"`
	ErrorKind   string    `json:"last_error_kind,omitempty"`
}

type Registry struct {
	mu   sync.Mutex
	jobs map[string]*Status
}

type contextKey struct{}

func (r *Registry) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, contextKey{}, r)
}

type Task struct {
	r *Registry
	s *Status
}

// Open starts one loop generation. A late completion from a retired
// generation can only modify its detached record.
func Open(ctx context.Context, name string) Task {
	r, _ := ctx.Value(contextKey{}).(*Registry)
	if r == nil {
		return Task{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.jobs == nil {
		r.jobs = make(map[string]*Status)
	}
	s := Status{Name: name, Active: true}
	if old := r.jobs[name]; old != nil {
		s.LastRun, s.LastSuccess, s.LastError = old.LastRun, old.LastSuccess, old.LastError
		s.ErrorKind = old.ErrorKind
	}
	r.jobs[name] = &s
	return Task{r, &s}
}

func (t Task) Close() {
	if t.r == nil {
		return
	}
	t.r.mu.Lock()
	t.s.Active, t.s.Running = false, false
	t.r.mu.Unlock()
}

// Complete records the successful terminal outcome of this generation.
func (t Task) Complete() {
	if t.r == nil {
		return
	}
	t.r.mu.Lock()
	t.s.Active, t.s.Running, t.s.Completed = false, false, true
	t.r.mu.Unlock()
}

// Begin is called by a serial loop immediately before each attempt. No raw
// error text, command output, URL, or configuration value enters the snapshot.
func (t Task) Begin() {
	if t.r == nil {
		return
	}
	t.r.mu.Lock()
	t.s.Running, t.s.LastRun = true, time.Now().UTC()
	t.s.Waiting = false
	t.r.mu.Unlock()
}

// WaitForWork records an empty queue without changing execution history.
func (t Task) WaitForWork() {
	if t.r == nil {
		return
	}
	t.r.mu.Lock()
	defer t.r.mu.Unlock()
	t.s.Waiting = true
}

func (t Task) End(ctx context.Context, err error) {
	if t.r == nil {
		return
	}
	t.r.mu.Lock()
	defer t.r.mu.Unlock()
	t.s.Running = false
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		t.s.LastError = time.Now().UTC()
		t.s.ErrorKind = "failed"
		if errors.Is(err, context.DeadlineExceeded) {
			t.s.ErrorKind = "timeout"
		}
	} else {
		t.s.LastSuccess = time.Now().UTC()
	}
}

func (r *Registry) Snapshot() []Status {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Status, 0, len(r.jobs))
	for _, s := range r.jobs {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
