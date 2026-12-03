package proxy

import (
	"container/list"
	"sync/atomic"
	"time"

	"niubwaf/internal/engine"
)

const (
	shieldWindow         = engine.AutoShieldWindowSeconds * time.Second
	shieldTriggerWindows = 3
	maxShieldsPerShard   = 1024
	maxObserversPerShard = 1024
)

type shieldRuleVersion struct {
	policy  engine.AutoShieldPolicy
	retired atomic.Bool
}

type autoShieldState struct {
	key          string
	rule         *shieldRuleVersion
	windowStart  time.Time
	last         time.Time
	count        int
	hotWindows   int
	quietWindows int
	holdUntil    time.Time
	bucket       bucket
}

func (s *autoShieldState) canEvict(now time.Time) bool {
	quiet := time.Duration(s.rule.policy.QuietSeconds) * time.Second
	return s.holdUntil.IsZero() || (!now.Before(s.holdUntil) && now.Sub(s.last) >= quiet+shieldWindow)
}

func (shard *limiterShard) removeShield(item *list.Element) {
	state := item.Value.(*autoShieldState)
	delete(shard.shields, state.key)
	if state.holdUntil.IsZero() {
		shard.observing.Remove(item)
	} else {
		shard.activeShields.Remove(item)
	}
}

func (shard *limiterShard) addShieldObserver(state *autoShieldState) {
	if shard.observing.Len() >= maxObserversPerShard {
		item := shard.observing.Back()
		shard.removeShield(item)
	}
	shard.shields[state.key] = shard.observing.PushFront(state)
}

func (l *Limiter) purgeRetiredShields() {
	for i := range l.shards {
		shard := &l.shards[i]
		shard.mu.Lock()
		for _, item := range shard.shields {
			if item.Value.(*autoShieldState).rule.retired.Load() {
				shard.removeShield(item)
			}
		}
		shard.mu.Unlock()
	}
}

func (l *Limiter) allowAutoShield(key string, rule *shieldRuleVersion, now time.Time) bool {
	allowed, _ := l.checkAutoShield(key, rule, now)
	return allowed
}

func (l *Limiter) checkAutoShield(key string, rule *shieldRuleVersion, now time.Time) (allowed, activated bool) {
	shard := &l.shards[shardIndex(key)]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	// A request holding the previous site snapshot cannot recreate its retired state.
	if rule.retired.Load() {
		return true, false
	}
	if shard.shields == nil {
		shard.shields = make(map[string]*list.Element)
	}
	item := shard.shields[key]
	if item != nil && item.Value.(*autoShieldState).rule != rule {
		shard.removeShield(item)
		item = nil
	}
	if item == nil {
		shard.addShieldObserver(&autoShieldState{key: key, rule: rule, windowStart: now})
		item = shard.shields[key]
	}
	state := item.Value.(*autoShieldState)
	wasActive := !state.holdUntil.IsZero()
	if now.Before(state.last) {
		now = state.last
	}
	state.last = now
	state.advance(now)
	isActive := !state.holdUntil.IsZero()
	switch {
	case isActive && !wasActive:
		shard.observing.Remove(item)
		// Only a client that reached the trigger can replace an active entry.
		if shard.activeShields.Len() >= maxShieldsPerShard {
			shard.removeShield(shard.activeShields.Back())
		}
		shard.shields[key] = shard.activeShields.PushFront(state)
	case !isActive && wasActive:
		shard.activeShields.Remove(item)
		shard.addShieldObserver(state)
	case isActive:
		shard.activeShields.MoveToFront(item)
	default:
		shard.observing.MoveToFront(item)
	}
	// Saturate once the largest threshold is reached. Attempts denied below still count.
	policy := rule.policy
	if state.count < policy.Trigger {
		state.count++
	}
	if !isActive {
		return true, false
	}
	burst := policy.Burst
	if burst == 0 {
		burst = policy.Rate
	}
	if state.bucket.last.IsZero() {
		state.bucket = bucket{tokens: float64(burst), last: now}
	}
	return state.bucket.allow(now, policy.Rate, burst), !wasActive
}

func (s *autoShieldState) advance(now time.Time) {
	elapsed := int(now.Sub(s.windowStart) / shieldWindow)
	if elapsed < 1 {
		return
	}
	completedAt := s.windowStart.Add(shieldWindow)
	policy := s.rule.policy
	s.windowStart = s.windowStart.Add(time.Duration(elapsed) * shieldWindow)
	if s.holdUntil.IsZero() {
		if s.count >= policy.Trigger {
			s.hotWindows++
		} else {
			s.hotWindows = 0
		}
		if s.hotWindows == shieldTriggerWindows {
			s.holdUntil = completedAt.Add(time.Duration(policy.HoldSeconds) * time.Second)
			s.quietWindows = elapsed - 1
		}
		if elapsed > 1 {
			s.hotWindows = 0
		}
	} else {
		if s.count <= policy.Recover {
			s.quietWindows++
		} else {
			s.quietWindows = 0
		}
		// Windows between the last observed window and the current one had no requests.
		s.quietWindows += elapsed - 1
	}
	if !now.Before(s.holdUntil) && s.quietWindows >= policy.QuietSeconds/engine.AutoShieldWindowSeconds {
		s.holdUntil = time.Time{}
		s.bucket = bucket{}
		s.hotWindows, s.quietWindows = 0, 0
	}
	s.count = 0
}
