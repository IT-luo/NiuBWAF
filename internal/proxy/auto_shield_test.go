package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/engine"
	"niubwaf/internal/store"
)

func TestAutoShieldActivationAndRecovery(t *testing.T) {
	l := NewLimiter()
	now := time.Unix(1000, 0)
	cfg := &shieldRuleVersion{policy: engine.AutoShieldPolicy{Rate: 1, Burst: 1, Trigger: 2, Recover: 0, HoldSeconds: 30, QuietSeconds: 20}}
	for window := 0; window < 3; window++ {
		at := now.Add(time.Duration(window) * 10 * time.Second)
		for i := 0; i < 2; i++ {
			if !l.allowAutoShield("client-a", cfg, at) {
				t.Fatal("shield activated before three full hot windows")
			}
		}
	}
	active := now.Add(30 * time.Second)
	if !l.allowAutoShield("client-a", cfg, active) || l.allowAutoShield("client-a", cfg, active) {
		t.Fatal("active shield should allow one request from the burst")
	}
	firstOther := l.allowAutoShield("client-b", cfg, active)
	secondOther := l.allowAutoShield("client-b", cfg, active)
	if !firstOther || !secondOther {
		t.Fatal("another client should stay in observation")
	}
	// A blocked attempt also counts towards a hot window.
	for i := 0; i < 2; i++ {
		l.allowAutoShield("client-a", cfg, active.Add(10*time.Second))
	}
	stillActive := active.Add(30 * time.Second)
	l.allowAutoShield("client-a", cfg, stillActive)
	if l.allowAutoShield("client-a", cfg, stillActive) {
		t.Fatal("shield must wait for two quiet windows")
	}
	recovered := active.Add(60 * time.Second)
	firstRecovered := l.allowAutoShield("client-a", cfg, recovered)
	secondRecovered := l.allowAutoShield("client-a", cfg, recovered)
	if !firstRecovered || !secondRecovered {
		t.Fatal("shield should release after the minimum hold and sufficient quiet")
	}
}

func TestAutoShieldProxyScope(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	p := newSecurityTestProxy(t, store.Site{
		Name: "app", Domain: "app.test", Upstream: upstream.URL, Enabled: true, Captcha: true,
	}, nil)
	siteID := p.sites["app.test"].ID
	rule := store.CustomRule{
		SiteID: siteID, Name: "login shield", Enabled: true, Priority: 10, Logic: "and",
		Conditions:  `[{"field":"path","op":"eq","value":"/login"},{"field":"method","op":"eq","value":"GET"}]`,
		Action:      engine.RuleActionRateLimit,
		ActionParam: `{"mode":"auto","rate":1,"burst":1,"trigger":2,"recover":0,"hold_seconds":120,"quiet_seconds":60}`,
	}
	if err := p.Store.CreateRule(&rule); err != nil {
		t.Fatal(err)
	}
	p.Reload()
	key := fmt.Sprintf("192.0.2.20|%d|%d", siteID, rule.ID)
	now := time.Now()
	rules := p.sites["app.test"].shieldRules
	if len(rules) != 1 || rules[0].AutoShield == nil {
		t.Fatal("site reload did not compile the automatic shield")
	}
	policy := p.sites["app.test"].shieldVersions[rule.ID]
	for i := 3; i >= 1; i-- {
		at := now.Add(-time.Duration(i)*shieldWindow - time.Second)
		p.Limiter.allowAutoShield(key, policy, at)
		p.Limiter.allowAutoShield(key, policy, at)
	}
	for _, tc := range []struct {
		method, path, ip string
		status           int
	}{
		{"GET", "/login", "192.0.2.20", 204},
		{"GET", "/login?page=2", "192.0.2.20", 429},
		{"GET", "/login?page=3", "192.0.2.20", 429},
		{"GET", "/login", "192.0.2.21", 204},
		{"GET", "/login", "192.0.2.21", 204},
		{"GET", "/assets/main.js", "192.0.2.20", 204},
		{"GET", "/assets/main.js", "192.0.2.20", 204},
		{"HEAD", "/login", "192.0.2.20", 204},
		{"HEAD", "/login", "192.0.2.20", 204},
	} {
		req := httptest.NewRequest(tc.method, "http://app.test"+tc.path, nil)
		req.RemoteAddr = tc.ip + ":12345"
		req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/120.0.0.0")
		reply := httptest.NewRecorder()
		p.ServeHTTP(reply, req)
		if reply.Code != tc.status {
			t.Fatalf("%s %s from %s: got %d, want %d", tc.method, tc.path, tc.ip, reply.Code, tc.status)
		}
		if tc.status == 429 && (reply.Header().Get("Retry-After") != "1" ||
			!strings.HasPrefix(reply.Header().Get("Content-Type"), "text/plain")) {
			t.Fatal("auto shield should send a plain 429 with Retry-After even when site CAPTCHA is enabled")
		}
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		_, total, err := p.Store.QueryLogs("192.0.2.20", "app.test", "auto_shield", 2, 0)
		if err != nil {
			t.Fatal(err)
		}
		if total == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected two persisted automatic shield events, got %d", total)
		}
		time.Sleep(20 * time.Millisecond)
	}
	scores, err := p.Store.ScoreIPs(now.Add(-time.Minute).Format(time.DateTime), time.Now().Format(time.DateTime), 1)
	if err != nil || len(scores) != 0 {
		t.Fatalf("endpoint shield must not feed global reputation: scores=%v err=%v", scores, err)
	}
	for _, shadow := range []bool{false, true} {
		ip := "192.0.2.23"
		if shadow {
			ip = "192.0.2.24"
		}
		key := fmt.Sprintf("%s|%d|%d", ip, siteID, rule.ID)
		version := p.sites["app.test"].shieldVersions[rule.ID]
		at := time.Now()
		for i := 3; i >= 1; i-- {
			later := at.Add(-time.Duration(i)*shieldWindow - time.Second)
			p.Limiter.allowAutoShield(key, version, later)
			p.Limiter.allowAutoShield(key, version, later)
		}
		p.Reload()
		if !p.Limiter.allowAutoShield(key, p.sites["app.test"].shieldVersions[rule.ID], at) ||
			p.Limiter.allowAutoShield(key, p.sites["app.test"].shieldVersions[rule.ID], at) {
			t.Fatal("an unrelated reload must preserve the active shield")
		}
		rule.Enabled, rule.Shadow = shadow, shadow
		if err := p.Store.UpdateRule(&rule); err != nil {
			t.Fatal(err)
		}
		if shadow {
			p.Reload()
		} else {
			shard := &p.Limiter.shards[shardIndex(key)]
			shard.mu.Lock()
			reloaded := make(chan struct{})
			go func() {
				p.Reload()
				close(reloaded)
			}()
			deadline := time.Now().Add(5 * time.Second)
			for !version.retired.Load() && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			retiring := version.retired.Load()
			available := p.mu.TryRLock()
			if available {
				p.mu.RUnlock()
			}
			shard.mu.Unlock()
			select {
			case <-reloaded:
			case <-time.After(5 * time.Second):
				t.Fatal("reload did not complete after the shard drained")
			}
			if !retiring || available {
				t.Fatal("reload must keep new site snapshots unavailable until retired shard mutations have drained")
			}
		}
		rule.Enabled, rule.Shadow = true, false
		if err := p.Store.UpdateRule(&rule); err != nil {
			t.Fatal(err)
		}
		p.Reload()
		if !version.retired.Load() {
			t.Fatal("previous shield version was not retired")
		}
		p.Limiter.allowAutoShield(key, version, at)
		if p.Limiter.shards[shardIndex(key)].shields[key] != nil {
			t.Fatal("request using the previous version recreated retired state")
		}
		for i := 0; i < 2; i++ {
			req := httptest.NewRequest(http.MethodGet, "http://app.test/login", nil)
			req.RemoteAddr = ip + ":12345"
			reply := httptest.NewRecorder()
			p.ServeHTTP(reply, req)
			if reply.Code != 204 {
				t.Fatalf("rule must start fresh after disable/shadow transition: got %d", reply.Code)
			}
		}
	}
}

func TestAutoShieldAllActiveShardAdmitsAndPromotesNewClient(t *testing.T) {
	l := NewLimiter()
	now := time.Unix(1000, 0)
	policy := &shieldRuleVersion{policy: engine.AutoShieldPolicy{Rate: 1, Burst: 1, Trigger: 1, HoldSeconds: 120, QuietSeconds: 60}}
	var keys []string
	for i := 0; len(keys) <= maxShieldsPerShard; i++ {
		key := fmt.Sprintf("active-%d", i)
		if shardIndex(key) == 0 {
			keys = append(keys, key)
		}
	}
	for window := 0; window <= 3; window++ {
		for _, key := range keys[:maxShieldsPerShard] {
			l.allowAutoShield(key, policy, now.Add(time.Duration(window)*shieldWindow))
		}
	}
	shard := &l.shards[0]
	next := keys[maxShieldsPerShard]
	for window := 4; window <= 7; window++ {
		l.allowAutoShield(next, policy, now.Add(time.Duration(window)*shieldWindow))
		if window == 4 && shard.shields[next] == nil {
			t.Fatal("fully active shard denied a new observation slot")
		}
		if window == 4 && shard.activeShields.Len() != maxShieldsPerShard {
			t.Fatal("an observing client displaced an active shield")
		}
	}
	if l.allowAutoShield(next, policy, now.Add(7*shieldWindow)) {
		t.Fatal("newly observed client did not enter rate limiting")
	}
	if shard.activeShields.Len() != maxShieldsPerShard || shard.shields[keys[0]] != nil || shard.shields[keys[1]] == nil {
		t.Fatal("promotion should replace only the least recently used active shield")
	}
}

func TestAutoShieldFullShardAdmitsNewObservers(t *testing.T) {
	l := NewLimiter()
	key := "holding"
	shard := &l.shards[shardIndex(key)]
	now := time.Unix(1000, 0)
	policy := &shieldRuleVersion{policy: engine.AutoShieldPolicy{Rate: 1, Burst: 1, Trigger: 1, HoldSeconds: 120, QuietSeconds: 60}}
	for i := 0; i <= 3; i++ {
		l.allowAutoShield(key, policy, now.Add(time.Duration(i)*shieldWindow))
	}
	at := now.Add(4 * shieldWindow)
	var newKey string
	for i := 0; i < 200000; i++ {
		candidate := fmt.Sprintf("client-%d", i)
		if shardIndex(candidate) != shardIndex(key) {
			continue
		}
		if shard.observing.Len() == maxObserversPerShard {
			newKey = candidate
			break
		}
		l.allowAutoShield(candidate, policy, at)
	}
	if newKey == "" {
		t.Fatal("did not fill the target shard")
	}
	l.allowAutoShield(newKey, policy, at)
	if len(shard.shields) != maxObserversPerShard+1 || shard.shields[newKey] == nil || shard.shields[key] == nil {
		t.Fatal("new clients must be tracked without evicting an active shield")
	}
}
