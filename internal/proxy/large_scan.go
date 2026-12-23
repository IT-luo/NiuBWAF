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
)

// Waiting requests hold only the already-buffered body, counted against the
// proxy's raw-body limit. Only admitted requests start a WAF transaction.
type largeScanQueue struct {
	init    sync.Once
	active  *semaphore.Weighted
	waiting *semaphore.Weighted
}

func (q *largeScanQueue) acquire(ctx context.Context, size int64, wait time.Duration) func() {
	weight := max(size, largeScanMinWeight)
	if weight > largeScanBudget || ctx.Err() != nil {
		return nil
	}
	q.init.Do(func() {
		q.active = semaphore.NewWeighted(largeScanBudget)
		q.waiting = semaphore.NewWeighted(largeScanQueueBudget)
	})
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
