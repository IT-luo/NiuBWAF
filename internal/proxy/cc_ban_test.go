package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"niubwaf/internal/engine"
	"niubwaf/internal/store"
)

func TestCCBanWritesLeaveSameShardAvailable(t *testing.T) {
	for _, operation := range []string{"activate", "release"} {
		t.Run(operation, func(t *testing.T) {
			l := NewLimiter()
			key := ccBanKey{policy: &ccBanPolicy{CCAutoBan: store.CCAutoBan{
				Mode: "block", WindowSeconds: 60, Rejections: 1, BanSeconds: 60,
			}, siteID: 1}, ip: netip.MustParseAddr("192.0.2.20")}
			accept := func(_ ccBanKey, ban store.SiteCCBan, _ time.Time) (store.SiteCCBan, error) { return ban, nil }
			entered, unblock := make(chan struct{}), make(chan struct{})
			allowWrite := sync.OnceFunc(func() { close(unblock) })
			defer allowWrite()
			writeDone := make(chan bool, 1)
			if operation == "activate" {
				go func() {
					_, triggered := l.noteCCRejection(key, "trigger", time.Now(),
						func(_ ccBanKey, ban store.SiteCCBan, _ time.Time) (store.SiteCCBan, error) {
							close(entered)
							<-unblock
							return ban, nil
						})
					writeDone <- triggered
				}()
			} else {
				l.noteCCRejection(key, "trigger", time.Now(), accept)
				go func() {
					released, err := l.releaseCCBan(key.policy.siteID, key.ip, "trigger", func(int64, string, string, time.Time) (bool, error) {
						close(entered)
						<-unblock
						return true, nil
					})
					writeDone <- released && err == nil
				}()
			}
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("persistence operation did not start")
			}
			readDone := make(chan bool, 1)
			go func() {
				allowed := l.Allow("192.0.2.20|1", 1, 1)
				active := !l.ccBanUntil(key.policy.siteID, key.ip, time.Now()).IsZero()
				readDone <- allowed && active == (operation == "release")
			}()
			select {
			case ok := <-readDone:
				if !ok {
					t.Fatal("concurrent request saw the wrong limiter or ban state")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("pending persistence blocked the request path")
			}
			allowWrite()
			select {
			case ok := <-writeDone:
				if !ok || l.ccBanUntil(key.policy.siteID, key.ip, time.Now()).IsZero() != (operation == "release") {
					t.Fatal("completed persistence didn't update the live state")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("persistence operation did not finish")
			}
		})
	}
}

func TestCCBanRollingWindowAndExpiry(t *testing.T) {
	l := NewLimiter()
	key := ccBanKey{policy: &ccBanPolicy{CCAutoBan: store.CCAutoBan{
		Mode: "block", WindowSeconds: 5, Rejections: 2, BanSeconds: 60,
	}, siteID: 1}, ip: netip.MustParseAddr("192.0.2.1")}
	activate := func(_ ccBanKey, ban store.SiteCCBan, _ time.Time) (store.SiteCCBan, error) { return ban, nil }
	start := time.Unix(100, 0)
	for _, when := range []time.Time{start, start.Add(5 * time.Second)} {
		if _, triggered := l.noteCCRejection(key, "earlier", when, activate); triggered {
			t.Fatal("rejections an entire window apart must not trigger a ban")
		}
	}
	triggeredAt := start.Add(6 * time.Second)
	until, triggered := l.noteCCRejection(key, "trigger", triggeredAt, activate)
	if !triggered || !until.Equal(triggeredAt.Add(time.Minute)) {
		t.Fatalf("triggered=%v, until=%v", triggered, until)
	}
	if got, again := l.noteCCRejection(key, "later", until.Add(-time.Second), activate); again || !got.Equal(until) {
		t.Fatal("subsequent rejection extended the active ban")
	}
	if !l.ccBanUntil(key.policy.siteID, key.ip, until).IsZero() {
		t.Fatal("ban remained active after expiry")
	}
	if _, triggered := l.noteCCRejection(key, "after", until, activate); triggered {
		t.Fatal("old rejection counter survived expiry")
	}
}

func TestCCBanProxyScopeAndManualRelease(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	p := newSecurityTestProxy(t, store.Site{
		Name: "app", Domain: "app.test", DomainAliases: "alias.test", Upstream: origin.URL,
		Enabled: true, CCRate: 1, CCBurst: 1,
		CCAutoBan: store.CCAutoBan{Mode: "block", WindowSeconds: 60, Rejections: 2, BanSeconds: 60},
	}, map[string]string{"reputation_enabled": "on", "rep_threshold": "1"})
	if err := p.Store.CreateSite(&store.Site{Name: "other", Domain: "other.test", Upstream: origin.URL, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := p.Store.CreateRule(&store.CustomRule{
		SiteID: p.sites["app.test"].ID, Name: "interface limit", Enabled: true, Logic: "and",
		Conditions: `[{"field":"path","op":"eq","value":"/limited/"}]`, Action: engine.RuleActionRateLimit, ActionParam: `1`,
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.20")
	request := func(host string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		r.RemoteAddr = ip.String() + ":12345"
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s status = %d, want %d", host, w.Code, want)
		}
		return w
	}
	request("app.test/limited", http.StatusNoContent)
	for range 3 {
		if got := request("app.test/limited", http.StatusTooManyRequests).Header().Get("Retry-After"); got != "1" {
			t.Fatalf("interface rejections entered the site ban counter: Retry-After=%q", got)
		}
	}
	request("app.test", http.StatusNoContent)
	request("app.test", http.StatusTooManyRequests)
	trigger := request("alias.test", http.StatusTooManyRequests)
	if trigger.Header().Get("Retry-After") != "60" {
		t.Fatal("second CC rejection did not activate a temporary ban")
	}
	request("app.test", http.StatusTooManyRequests)
	request("other.test", http.StatusNoContent)
	deadline := time.Now().Add(5 * time.Second)
	for {
		rows, total, err := p.Store.QueryLogs(ip.String(), "app.test", "cc_ban", 10, 0)
		if err != nil {
			t.Fatal(err)
		}
		if total == 1 {
			if !strings.Contains(rows[0].Msg, "60 秒内 CC 限频拒绝达到 2 次") || !strings.Contains(rows[0].Msg, "到期时间") {
				t.Fatalf("incomplete activation log: %+v", rows[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected one activation log, got %d", total)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := p.computeReputation(true); err != nil {
		t.Fatal(err)
	}
	request("other.test", http.StatusNoContent)
	siteID := p.sites["app.test"].ID
	if released, err := p.UnbanSiteCC(siteID, ip, "stale"); err != nil || released {
		t.Fatalf("manual release accepted a stale event: released=%v err=%v", released, err)
	}
	if released, err := p.UnbanSiteCC(siteID, ip, trigger.Header().Get(requestDiagnosticHeader)); err != nil || !released {
		t.Fatalf("manual release rejected the matching activation: released=%v err=%v", released, err)
	}
	key := ccBanKey{policy: p.sites["app.test"].ccBan, ip: ip}
	if until, triggered := p.Limiter.noteCCRejection(key, "fresh", time.Now(), p.activateSiteCCBan); !until.IsZero() || triggered {
		t.Fatal("manual release did not reset the counter")
	}
}

func TestCCBanSurvivesDatabaseReopenUntilOriginalExpiryOrRelease(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	p := newSecurityTestProxy(t, store.Site{Name: "app", Domain: "app.test", Upstream: origin.URL, Enabled: true,
		CCRate: 1, CCAutoBan: store.CCAutoBan{Mode: "block", WindowSeconds: 60, Rejections: 1, BanSeconds: 60}}, nil)
	if err := p.Store.CreateSite(&store.Site{Name: "other", Domain: "other.test", Upstream: origin.URL, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.23")
	request := func(worker *Proxy, host string, client netip.Addr, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		r.RemoteAddr = netip.AddrPortFrom(client, 12345).String()
		w := httptest.NewRecorder()
		worker.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s status = %d, want %d", host, w.Code, want)
		}
		return w
	}
	request(p, "app.test", ip, http.StatusNoContent)
	trigger := request(p, "app.test", ip, http.StatusTooManyRequests)
	activationID := trigger.Header().Get(requestDiagnosticHeader)
	policy := p.sites["app.test"].ccBan
	until := p.Limiter.ccBanUntil(policy.siteID, ip, time.Now())
	if until.IsZero() {
		t.Fatal("expected active ban")
	}
	if ban, err := p.activateSiteCCBan(ccBanKey{policy: policy, ip: ip}, store.SiteCCBan{
		SiteID: policy.siteID, IP: ip.String(), RequestID: "duplicate", ExpiresAt: until.Add(time.Minute),
	}, time.Now()); err != nil || ban.RequestID != activationID || !ban.ExpiresAt.Equal(until) {
		t.Fatalf("duplicate activation changed the original ban: %+v %v", ban, err)
	}
	// A separate ban whose original TTL has elapsed must be ignored on restart.
	expiredIP := netip.MustParseAddr("192.0.2.24")
	if ban, err := p.activateSiteCCBan(ccBanKey{policy: policy, ip: expiredIP}, store.SiteCCBan{
		SiteID: policy.siteID, IP: expiredIP.String(), RequestID: "expired", ExpiresAt: time.Now().Add(-time.Minute),
	}, time.Now().Add(-2*time.Minute)); err != nil || ban.RequestID != "expired" {
		t.Fatalf("failed to seed expired ban: %+v %v", ban, err)
	}
	var dbPath string
	if err := p.Store.DB.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&dbPath); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Store.DB.Exec(`CREATE TRIGGER reset_site_cc_bans AFTER UPDATE OF cc_burst ON sites
		BEGIN DELETE FROM site_cc_bans WHERE site_id=OLD.id; END`); err != nil {
		t.Fatal(err)
	}
	reopen := func(old *Proxy) *Proxy {
		t.Helper()
		old.Store.Close()
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.Close)
		worker := &Proxy{Store: st, Engine: old.Engine, Geo: old.Geo, Cap: old.Cap, Hub: NewHub(), Limiter: NewLimiter()}
		if err := worker.ApplyConfig(); err != nil {
			t.Fatal(err)
		}
		return worker
	}
	p = reopen(p)
	if err := p.EditRuntime(func(edit *store.RuntimeEdit) error {
		site, err := edit.GetSite(policy.siteID)
		if err != nil {
			return err
		}
		site.CCBurst++
		_, err = edit.UpdateSiteIfRevision(site, false, false, nil, 0)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := p.Limiter.ccBanUntil(policy.siteID, ip, time.Now()); !got.Equal(until) {
		t.Fatalf("restart or CC edit changed expiry from %v to %v", until, got)
	}
	if snapshot, err := p.Store.ReadSiteCCBanSnapshot(time.Now(), 0); err != nil || len(snapshot.Active) != 1 || !snapshot.Active[0].ExpiresAt.Equal(until) {
		t.Fatalf("CC edit changed the durable ban after migration: %+v %v", snapshot.Active, err)
	}
	request(p, "app.test", ip, http.StatusTooManyRequests)
	request(p, "other.test", ip, http.StatusNoContent)
	request(p, "app.test", expiredIP, http.StatusNoContent)
	if released, err := p.UnbanSiteCC(policy.siteID, ip, activationID); err != nil || !released {
		t.Fatalf("release after restart: released=%v err=%v", released, err)
	}
	p = reopen(p)
	request(p, "app.test", ip, http.StatusNoContent)
}

func TestCCBanSyncBetweenWorkerGenerations(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	old := newSecurityTestProxy(t, store.Site{Name: "app", Domain: "app.test", Upstream: origin.URL, Enabled: true,
		CCRate: 1, CCAutoBan: store.CCAutoBan{Mode: "block", WindowSeconds: 60, Rejections: 2, BanSeconds: 60}}, nil)
	var path string
	if err := old.Store.DB.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	current := NewWithPausedBackgroundJobs(st, old.Engine, old.Geo, nil, nil, "", DefaultUpstreamConnections)
	defer func() {
		if err := current.FinishBackgroundJobs(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	// The retiring worker also keeps its per-worker refresh loop alive.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		periodically(ctx, ccBanSyncInterval, func() {
			if err := old.refreshSiteCCBans(); err != nil {
				t.Error(err)
			}
		})
	}()
	defer func() { cancel(); <-done }()
	policy := old.sites["app.test"].ccBan
	ip := netip.MustParseAddr("192.0.2.21")
	const requestID = "012345abcdef"
	key := ccBanKey{policy: policy, ip: ip}
	old.Limiter.noteCCRejection(key, "first", time.Now(), old.activateSiteCCBan)
	until, triggered := old.Limiter.noteCCRejection(key, requestID, time.Now(), old.activateSiteCCBan)
	if !triggered {
		t.Fatal("retiring worker did not activate a ban")
	}
	waitFor := func(worker *Proxy, want time.Time) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for got := worker.Limiter.ccBanUntil(policy.siteID, ip, time.Now()); !got.Equal(want); got = worker.Limiter.ccBanUntil(policy.siteID, ip, time.Now()) {
			if time.Now().After(deadline) {
				t.Fatalf("worker did not observe ban change within the sync window: got %v, want %v", got, want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitFor(current, until)
	if released, err := current.UnbanSiteCC(policy.siteID, ip, requestID); err != nil || !released {
		t.Fatalf("active worker failed to release the ban: released=%v err=%v", released, err)
	}
	waitFor(old, time.Time{})

	lagging := &Proxy{Store: st, Limiter: NewLimiter()}
	if err := lagging.refreshSiteCCBans(); err != nil {
		t.Fatal(err)
	}
	key.ip = netip.MustParseAddr("192.0.2.22")
	prior := time.Now()
	lagging.Limiter.noteCCRejection(key, "first", prior, lagging.activateSiteCCBan)
	old.Limiter.noteCCRejection(key, "first", prior, old.activateSiteCCBan)
	const skippedBan = "abcdef012345"
	if _, triggered := old.Limiter.noteCCRejection(key, skippedBan, time.Now(), old.activateSiteCCBan); !triggered {
		t.Fatal("retiring worker did not activate the second ban")
	}
	if released, err := current.UnbanSiteCC(policy.siteID, key.ip, skippedBan); err != nil || !released {
		t.Fatalf("release before the lagging worker polled: released=%v err=%v", released, err)
	}
	if ban, err := lagging.activateSiteCCBan(key, store.SiteCCBan{SiteID: policy.siteID, IP: key.ip.String(),
		RequestID: "late", ExpiresAt: time.Now().Add(time.Minute), FirstRejectionAt: prior}, time.Now()); err != nil || ban.RequestID != "" {
		t.Fatalf("a late activation from before the release revived the ban: %+v %v", ban, err)
	}
	if err := lagging.refreshSiteCCBans(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := st.ReadSiteCCBanSnapshot(time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	var freshAt time.Time
	for _, release := range snapshot.Released {
		if release.SiteID == key.policy.siteID && release.IP == key.ip.String() {
			freshAt = release.ReleasedAt
			break
		}
	}
	if freshAt.IsZero() {
		t.Fatal("missing release marker")
	}
	if _, triggered := lagging.Limiter.noteCCRejection(key, "fresh", freshAt, lagging.activateSiteCCBan); triggered {
		t.Fatal("worker skipped the short-lived ban but kept its pre-release counter")
	}
	if _, triggered := lagging.Limiter.noteCCRejection(key, "fresh-again", freshAt.Add(time.Millisecond), lagging.activateSiteCCBan); !triggered {
		t.Fatalf("a fresh CC threshold could not start a new ban at %v", freshAt)
	}
}
