package proxy

import (
	"container/list"
	"sync"
	"sync/atomic"
	"time"
)

// limiterShards 分片数，取 2 的幂便于取模分散热点
const limiterShards = 64

type bucket struct {
	tokens float64
	last   time.Time
}

type limiterShard struct {
	mu            sync.Mutex
	buckets       map[string]*bucket
	shields       map[string]*list.Element
	observing     list.List
	activeShields list.List
	ccBans        map[ccBanKey]*ccBanState
	activeCCBans  map[ccBanAddress]ccActiveBan
	ccBanTracking list.List
	ccBanWriteMu  sync.Mutex // Orders durable mutations and their cache updates.
}

// Limiter 分片令牌桶限流器：key 按 FNV-1a 哈希散列到独立分片，各自持锁，
// 避免单一全局互斥锁在高并发下成为串行化瓶颈。
type Limiter struct {
	shards        [limiterShards]limiterShard
	ccBansMu      sync.RWMutex // Serializes durable snapshots with activations and releases.
	ccBanRevision atomic.Int64
	ccActiveCount atomic.Int64
}

func NewLimiter() *Limiter {
	l := &Limiter{}
	for i := range l.shards {
		l.shards[i].buckets = map[string]*bucket{}
	}
	return l
}

func shardIndex(key string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return h % limiterShards
}

// Allow 令牌桶限流：rate 每秒补充令牌数，burst 桶容量
func (l *Limiter) Allow(key string, rate, burst int) bool {
	if rate <= 0 {
		return true
	}
	if burst <= 0 {
		burst = rate
	}
	sh := &l.shards[shardIndex(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	now := time.Now()
	b, ok := sh.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(burst), last: now}
		sh.buckets[key] = b
	}
	return b.allow(now, rate, burst)
}

func (b *bucket) allow(now time.Time, rate, burst int) bool {
	b.tokens += now.Sub(b.last).Seconds() * float64(rate)
	b.last = now
	if b.tokens > float64(burst) {
		b.tokens = float64(burst)
	}
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

func (l *Limiter) gc() {
	now := time.Now()
	cutoff := now.Add(-10 * time.Minute)
	for i := range l.shards {
		sh := &l.shards[i]
		sh.mu.Lock()
		for k, b := range sh.buckets {
			if b.last.Before(cutoff) {
				delete(sh.buckets, k)
			}
		}
		for key, state := range sh.ccBans {
			if key.policy.retired.Load() || (!state.until.IsZero() && !now.Before(state.until)) ||
				(len(state.window) > 0 && state.window[len(state.window)-1].Before(cutoff)) {
				sh.removeCCBan(key, state)
			}
		}
		for key, ban := range sh.activeCCBans {
			if !now.Before(ban.until) {
				delete(sh.activeCCBans, key)
				l.ccActiveCount.Add(-1)
			}
		}
		for _, item := range sh.shields {
			state := item.Value.(*autoShieldState)
			if state.last.Before(cutoff) && state.canEvict(now) {
				sh.removeShield(item)
			}
		}
		sh.mu.Unlock()
	}
}
