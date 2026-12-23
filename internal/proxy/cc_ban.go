package proxy

import (
	"container/list"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"niubwaf/internal/store"
)

const (
	ccBanEntriesPerShard = 256
	ccBanSyncInterval    = 500 * time.Millisecond
)

// A policy version prevents requests already in flight during a configuration
// change from repopulating the counters of the new policy.
type ccBanPolicy struct {
	store.CCAutoBan
	siteID      int64
	rate, burst int
	retired     atomic.Bool
}

type ccBanKey struct {
	policy *ccBanPolicy
	ip     netip.Addr
}

type ccBanAddress struct {
	siteID int64
	ip     netip.Addr
}

type ccActiveBan struct {
	until     time.Time
	requestID string
}

type ccBanState struct {
	window       []time.Time
	tracked      *list.Element
	until        time.Time
	pendingSince time.Time
}

func ccBanShardIndex(siteID int64, ip netip.Addr) uint32 {
	return shardIndex(ip.String() + "|" + strconv.FormatInt(siteID, 10))
}

func (s *limiterShard) removeCCBan(key ccBanKey, state *ccBanState) {
	if state.tracked != nil {
		s.ccBanTracking.Remove(state.tracked)
	}
	delete(s.ccBans, key)
}

func (l *Limiter) ccBanUntil(siteID int64, ip netip.Addr, now time.Time) time.Time {
	if l.ccActiveCount.Load() == 0 {
		return time.Time{}
	}
	s := &l.shards[ccBanShardIndex(siteID, ip)]
	s.mu.Lock()
	defer s.mu.Unlock()
	address := ccBanAddress{siteID, ip}
	ban, exists := s.activeCCBans[address]
	if !exists {
		return time.Time{}
	}
	if !now.Before(ban.until) {
		delete(s.activeCCBans, address)
		l.ccActiveCount.Add(-1)
		return time.Time{}
	}
	return ban.until
}

// noteCCRejection returns the current ban end, and whether this request
// crossed the threshold. Observation mode reports at most once per window.
func (l *Limiter) noteCCRejection(key ccBanKey, requestID string, now time.Time,
	activate func(ccBanKey, store.SiteCCBan, time.Time) (store.SiteCCBan, error)) (time.Time, bool) {
	s := &l.shards[ccBanShardIndex(key.policy.siteID, key.ip)]
	state, until, observed := l.recordCCRejection(s, key, now)
	if state == nil {
		return until, observed
	}
	return l.commitCCBan(s, key, state, requestID, now, activate)
}

func (l *Limiter) recordCCRejection(s *limiterShard, key ccBanKey, now time.Time) (*ccBanState, time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	address := ccBanAddress{key.policy.siteID, key.ip}
	if ban, ok := s.activeCCBans[address]; ok {
		if now.Before(ban.until) {
			return nil, ban.until, false
		}
		delete(s.activeCCBans, address)
		l.ccActiveCount.Add(-1)
	}
	if key.policy.retired.Load() {
		return nil, time.Time{}, false
	}
	state := s.ccBans[key]
	if state != nil && !state.pendingSince.IsZero() {
		return nil, time.Time{}, false
	}
	if state != nil && !state.until.IsZero() {
		if now.Before(state.until) {
			return nil, time.Time{}, false
		}
		s.removeCCBan(key, state)
		state = nil
	}
	if state == nil {
		if len(s.ccBans)+len(s.activeCCBans) >= ccBanEntriesPerShard {
			for address, active := range s.activeCCBans {
				if !now.Before(active.until) {
					delete(s.activeCCBans, address)
					l.ccActiveCount.Add(-1)
					break
				}
			}
		}
		if len(s.ccBans)+len(s.activeCCBans) >= ccBanEntriesPerShard {
			if oldest := s.ccBanTracking.Back(); oldest != nil {
				oldKey := oldest.Value.(ccBanKey)
				s.removeCCBan(oldKey, s.ccBans[oldKey])
			} else {
				for oldKey, old := range s.ccBans {
					if oldKey.policy.retired.Load() || (old.pendingSince.IsZero() && !now.Before(old.until)) {
						s.removeCCBan(oldKey, old)
						break
					}
				}
			}
			if len(s.ccBans)+len(s.activeCCBans) >= ccBanEntriesPerShard {
				return nil, time.Time{}, false // Keep active bans when the shard is full.
			}
		}
		state = &ccBanState{tracked: s.ccBanTracking.PushFront(key)}
		if s.ccBans == nil {
			s.ccBans = make(map[ccBanKey]*ccBanState)
		}
		s.ccBans[key] = state
	}
	// Requests can reach this lock in a different order from their timestamps.
	if n := len(state.window); n > 0 && state.window[n-1].After(now) {
		now = state.window[n-1]
	}
	window := time.Duration(key.policy.WindowSeconds) * time.Second
	cutoff := now.Add(-window)
	for len(state.window) > 0 && !state.window[0].After(cutoff) {
		state.window = state.window[1:]
	}
	state.window = append(state.window, now)
	s.ccBanTracking.MoveToFront(state.tracked)
	if len(state.window) < key.policy.Rejections {
		return nil, time.Time{}, false
	}
	if key.policy.Mode == "observe" {
		state.window = nil
		state.until = now.Add(window)
		return nil, time.Time{}, true
	}
	s.ccBanTracking.Remove(state.tracked)
	state.tracked = nil
	state.pendingSince = now
	return state, time.Time{}, false
}

func (l *Limiter) commitCCBan(s *limiterShard, key ccBanKey, state *ccBanState, requestID string, now time.Time,
	activate func(ccBanKey, store.SiteCCBan, time.Time) (store.SiteCCBan, error)) (time.Time, bool) {
	l.ccBansMu.RLock()
	defer l.ccBansMu.RUnlock()
	s.ccBanWriteMu.Lock()
	defer s.ccBanWriteMu.Unlock()
	s.mu.Lock()
	stillPending := s.ccBans[key] == state && !key.policy.retired.Load()
	var firstRejection time.Time
	if stillPending {
		now = state.pendingSince
		firstRejection = state.window[0]
	}
	s.mu.Unlock()
	if !stillPending {
		return l.ccBanUntil(key.policy.siteID, key.ip, now), false
	}

	proposed := store.SiteCCBan{SiteID: key.policy.siteID, IP: key.ip.String(), RequestID: requestID,
		ExpiresAt:        now.Add(time.Duration(key.policy.BanSeconds) * time.Second),
		FirstRejectionAt: firstRejection, ObservedRevision: l.ccBanRevision.Load()}
	ban, err := activate(key, proposed, now)
	if err != nil {
		log.Printf("写入站点 CC 封禁失败（站点 ID %d）: %v", key.policy.siteID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ccBans[key] == state {
		if err != nil && !key.policy.retired.Load() {
			state.pendingSince = time.Time{}
			state.window = nil
			state.tracked = s.ccBanTracking.PushFront(key)
			state.until = now.Add(time.Second)
		} else {
			s.removeCCBan(key, state)
		}
	}
	if ban.RequestID == "" {
		return time.Time{}, false
	}
	address := ccBanAddress{key.policy.siteID, key.ip}
	if s.activeCCBans == nil {
		s.activeCCBans = make(map[ccBanAddress]ccActiveBan)
	}
	if _, exists := s.activeCCBans[address]; !exists {
		l.ccActiveCount.Add(1)
	}
	s.activeCCBans[address] = ccActiveBan{requestID: ban.RequestID, until: ban.ExpiresAt}
	return ban.ExpiresAt, ban.RequestID == requestID
}

func (p *Proxy) activateSiteCCBan(key ccBanKey, proposed store.SiteCCBan, now time.Time) (store.SiteCCBan, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	policy := key.policy
	return p.Store.ActivateSiteCCBan(ctx, proposed, policy.CCAutoBan, policy.rate, policy.burst, now)
}

// Refresh under the same lock used by live activations and releases, so a
// database snapshot cannot overwrite a change made by this worker.
func (p *Proxy) refreshSiteCCBans() error {
	l := p.Limiter
	if l == nil {
		return nil
	}
	revision, err := p.Store.SiteCCBanRevision()
	if err != nil || revision == l.ccBanRevision.Load() {
		return err
	}
	l.ccBansMu.Lock()
	defer l.ccBansMu.Unlock()
	sinceRevision := l.ccBanRevision.Load()
	if revision == sinceRevision {
		return nil
	}
	snapshot, err := p.Store.ReadSiteCCBanSnapshot(time.Now(), sinceRevision)
	if err != nil {
		return err
	}
	var byShard [limiterShards]map[ccBanAddress]ccActiveBan
	for _, ban := range snapshot.Active {
		ip, err := netip.ParseAddr(ban.IP)
		if err != nil {
			return fmt.Errorf("站点 %d 的 CC 封禁 IP 无效: %w", ban.SiteID, err)
		}
		key := ccBanAddress{ban.SiteID, ip}
		idx := ccBanShardIndex(key.siteID, key.ip)
		if byShard[idx] == nil {
			byShard[idx] = make(map[ccBanAddress]ccActiveBan)
		}
		byShard[idx][key] = ccActiveBan{requestID: ban.RequestID, until: ban.ExpiresAt}
	}
	var releases [limiterShards]map[ccBanAddress]time.Time
	for _, release := range snapshot.Released {
		ip, err := netip.ParseAddr(release.IP)
		if err != nil {
			return fmt.Errorf("站点 %d 的 CC 解封 IP 无效: %w", release.SiteID, err)
		}
		key := ccBanAddress{release.SiteID, ip}
		idx := ccBanShardIndex(key.siteID, key.ip)
		if releases[idx] == nil {
			releases[idx] = make(map[ccBanAddress]time.Time)
		}
		releases[idx][key] = release.ReleasedAt
	}
	for i := range l.shards {
		s := &l.shards[i]
		s.mu.Lock()
		active := byShard[i]
		for key, state := range s.ccBans {
			address := ccBanAddress{key.policy.siteID, key.ip}
			_, wasActive := s.activeCCBans[address]
			_, isActive := active[address]
			if key.policy.retired.Load() || wasActive || isActive {
				s.removeCCBan(key, state)
				continue
			}
			if releasedAt := releases[i][address]; !releasedAt.IsZero() && len(state.window) > 0 && !state.window[0].After(releasedAt) {
				if !state.pendingSince.IsZero() {
					s.removeCCBan(key, state)
					continue
				}
				for len(state.window) > 0 && !state.window[0].After(releasedAt) {
					state.window = state.window[1:]
				}
			}
		}
		l.ccActiveCount.Add(int64(len(active) - len(s.activeCCBans)))
		s.activeCCBans = active
		s.mu.Unlock()
	}
	l.ccBanRevision.Store(snapshot.Revision)
	return nil
}

func (p *Proxy) UnbanSiteCC(siteID int64, ip netip.Addr, requestID string) (bool, error) {
	return p.Limiter.releaseCCBan(siteID, ip, requestID, p.Store.ReleaseSiteCCBan)
}

func (l *Limiter) releaseCCBan(siteID int64, ip netip.Addr, requestID string,
	release func(int64, string, string, time.Time) (bool, error)) (bool, error) {
	l.ccBansMu.RLock()
	defer l.ccBansMu.RUnlock()
	s := &l.shards[ccBanShardIndex(siteID, ip)]
	s.ccBanWriteMu.Lock()
	defer s.ccBanWriteMu.Unlock()
	released, err := release(siteID, ip.String(), requestID, time.Now())
	if err != nil {
		return false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	address := ccBanAddress{siteID, ip}
	if ban, exists := s.activeCCBans[address]; exists && (released || ban.requestID == requestID) {
		delete(s.activeCCBans, address)
		l.ccActiveCount.Add(-1)
	}
	if released {
		for key, state := range s.ccBans {
			if key.policy.siteID == siteID && key.ip == ip {
				s.removeCCBan(key, state)
			}
		}
	}
	return released, nil
}

func ccBanReason(policy *ccBanPolicy, until time.Time) string {
	trigger := fmt.Sprintf("%d 秒内 CC 限频拒绝达到 %d 次", policy.WindowSeconds, policy.Rejections)
	if until.IsZero() {
		return "CC 封禁观察：" + trigger
	}
	return "站点 CC 临时封禁：" + trigger + "，到期时间 " + until.Format("2006-01-02 15:04:05 MST")
}

func writeCCBanResponse(w http.ResponseWriter, until time.Time) {
	seconds := max(1, int((time.Until(until)+time.Second-1)/time.Second))
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-NiuB-WAF", "blocked")
	http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
}
