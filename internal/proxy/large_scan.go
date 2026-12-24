package proxy

import (
	"context"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
)

const (
	largeScanThreshold   = 64 << 10
	largeScanMinWeight   = 256 << 10
	largeScanBudget      = 2 << 20
	largeScanWait        = 22 * time.Second
	largeScanQueueBudget = 8 << 20
	largeScanQueueMin    = 512 << 10
	largeScanReadAhead   = 3 << 20
)

// The read-ahead limit bounds buffered large bodies. A separate scan limit
// controls when a buffered request can start a WAF transaction.
type largeScanQueue struct {
	init      sync.Once
	active    *semaphore.Weighted
	waiting   *semaphore.Weighted
	readAhead *semaphore.Weighted
}

func (q *largeScanQueue) initialize() {
	q.init.Do(func() {
		q.active = semaphore.NewWeighted(largeScanBudget)
		q.waiting = semaphore.NewWeighted(largeScanQueueBudget)
		q.readAhead = semaphore.NewWeighted(largeScanReadAhead)
	})
}

// Wait on the declared bytes before allocating a body buffer. The caller
// already reserved its bytes in the general budget, bounding this wait queue.
func (q *largeScanQueue) acquireReadAhead(ctx context.Context, size int64, wait time.Duration) func() {
	q.initialize()
	if ctx.Err() != nil {
		return nil
	}
	if !q.readAhead.TryAcquire(size) {
		deadline, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		if q.readAhead.Acquire(deadline, size) != nil {
			return nil
		}
	}
	return func() { q.readAhead.Release(size) }
}

func (q *largeScanQueue) acquire(ctx context.Context, size int64, wait time.Duration) func() {
	weight := max(size, largeScanMinWeight)
	if weight > largeScanBudget || ctx.Err() != nil {
		return nil
	}
	q.initialize()
	if !q.active.TryAcquire(weight) {
		queued := max(size, largeScanQueueMin)
		if !q.waiting.TryAcquire(queued) {
			return nil
		}
		defer q.waiting.Release(queued)
		deadline, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		if q.active.Acquire(deadline, weight) != nil {
			return nil
		}
	}
	return sync.OnceFunc(func() { q.active.Release(weight) })
}
