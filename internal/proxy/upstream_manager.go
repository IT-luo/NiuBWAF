package proxy

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"weak"

	"niubwaf/internal/metrics"
	"niubwaf/internal/store"
)

// A manager belongs to one published site. Targets survive reloads of that
// site; slots are shared by all targets dialing the same origin.
type upstreamManager struct {
	rr      uint64
	targets []*upstreamTarget
}

type upstreamTarget struct {
	u            *url.URL
	static       *staticSiteFS
	dialAddress  string
	probeHost    string
	pool         *upstreamPool
	probeResult  atomic.Pointer[healthResult]
	downUntil    int64
	nextErrorLog int64
}

func (t *upstreamTarget) healthy(now int64) bool {
	return atomic.LoadInt64(&t.downUntil) <= now
}

func (m *upstreamManager) pick() *upstreamTarget {
	n := len(m.targets)
	if n == 0 {
		return nil
	}
	start := int(atomic.AddUint64(&m.rr, 1) % uint64(n))
	now := time.Now().Unix()
	for i := range n {
		t := m.targets[(start+i)%n]
		if t.healthy(now) {
			return t
		}
	}
	return m.targets[start] // try one even when every target is down
}

func (m *upstreamManager) status() []TargetStatus {
	out := make([]TargetStatus, 0, len(m.targets))
	for _, t := range m.targets {
		out = append(out, t.healthStatus())
	}
	return out
}

type healthResult struct {
	up        bool
	checkedAt time.Time
}

func (t *upstreamTarget) healthStatus() TargetStatus {
	status := TargetStatus{URL: store.DisplayUpstreamURL(t.u), Up: true}
	if result := t.probeResult.Load(); result != nil {
		status.Up = result.up
		status.CheckedAt = &result.checkedAt
	}
	return status
}

func (t *upstreamTarget) probe(ctx context.Context, client *http.Client) bool {
	var up bool
	if t.static == nil {
		up = probeUpstream(ctx, client, t.u.String(), t.probeHost) == nil
	} else if file, err := t.static.Open("index.html"); err == nil {
		up = file.Close() == nil
	}
	if ctx.Err() == nil {
		t.probeResult.Store(&healthResult{up: up, checkedAt: time.Now()})
		var until int64
		if !up {
			until = time.Now().Unix() + 5
		}
		atomic.StoreInt64(&t.downUntil, until)
	}
	return up
}

type targetKey struct {
	siteID    int64
	url       string
	probeHost string
}

type upstreamPool struct{ slots chan struct{} }

// Targets keep pools alive, including targets reachable only from retired snapshots.
// The reload lock serializes lookups and pruning of collected pools.
type upstreamPools map[string]weak.Pointer[upstreamPool]

type upstreamBuilder struct {
	staticBase string
	previous   map[targetKey]*upstreamTarget
	pools      upstreamPools
	limit      int
}

func newUpstreamBuilder(sites map[string]*cachedSite, limit int, pools upstreamPools) *upstreamBuilder {
	for origin, ref := range pools {
		if ref.Value() == nil {
			delete(pools, origin)
		}
	}
	b := &upstreamBuilder{previous: make(map[targetKey]*upstreamTarget), pools: pools, limit: limit}
	for _, site := range sites {
		for _, t := range site.targets {
			b.previous[targetKey{site.ID, t.u.String(), t.probeHost}] = t
		}
	}
	return b
}

func (b *upstreamBuilder) build(s store.Site) (upstreamManager, error) {
	var m upstreamManager
	if folder, ok := store.StaticSiteFolder(s.Upstream); ok {
		u := &url.URL{Scheme: "static", Host: folder}
		m.targets = []*upstreamTarget{{u: u, static: &staticSiteFS{base: b.staticBase, folder: folder}}}
		return m, nil
	}
	var probeHost string
	if s.PreserveHost {
		probeHost = s.Domain
	}
	for _, raw := range strings.Split(s.Upstream, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return upstreamManager{}, fmt.Errorf("站点 %s 存在无效上游地址", s.Domain)
		}
		t := b.previous[targetKey{s.ID, u.String(), probeHost}]
		if t == nil {
			origin := upstreamOrigin(u)
			pool := b.pools[origin].Value()
			if pool == nil && b.limit > 0 {
				pool = &upstreamPool{slots: make(chan struct{}, b.limit)}
				b.pools[origin] = weak.Make(pool)
			}
			t = &upstreamTarget{u: u, dialAddress: upstreamAddress(u), probeHost: probeHost, pool: pool}
		}
		m.targets = append(m.targets, t)
	}
	if len(m.targets) == 0 {
		return m, fmt.Errorf("站点 %s 无有效上游地址", s.Domain)
	}
	return m, nil
}

func (t *upstreamTarget) recordFailure(err error) {
	now := time.Now().Unix()
	atomic.StoreInt64(&t.downUntil, now+10)
	next := atomic.LoadInt64(&t.nextErrorLog)
	if now >= next && atomic.CompareAndSwapInt64(&t.nextErrorLog, next, now+int64(upstreamErrorLogInterval/time.Second)) {
		log.Printf("上游错误 %s (%T)", store.DisplayUpstreamURL(t.u), err)
	}
}

func (t *upstreamTarget) acquire(ctx context.Context) error {
	if t.pool == nil {
		return nil
	}
	select {
	case t.pool.slots <- struct{}{}:
		return nil
	default:
	}
	waitStart := time.Now()
	metrics.Default.StartUpstreamWait()
	defer func() { metrics.Default.FinishUpstreamWait(time.Since(waitStart)) }()
	timer := time.NewTimer(upstreamSlotWait)
	defer timer.Stop()
	select {
	case t.pool.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errUpstreamBusy
	}
}

func (t *upstreamTarget) serve(rp *httputil.ReverseProxy, w http.ResponseWriter, r *http.Request) {
	if t.pool != nil {
		defer func() { <-t.pool.slots }()
	}
	rp.ServeHTTP(w, r)
}
