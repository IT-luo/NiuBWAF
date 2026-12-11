package proxy

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"niubwaf/internal/store"
)

func TestUpstreamProbeStatusAndSelection(t *testing.T) {
	var status atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	defer origin.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer other.Close()
	s := mkSite(origin.URL, other.URL)
	s.Enabled = true
	p := &Proxy{sites: map[string]*cachedSite{"site": s}}
	for _, code := range []int{500, 401, 503, 404, 599, 302, 200} {
		status.Store(int32(code))
		want := code < 500
		samples := p.checkUpstreams(t.Context())
		byURL := make(map[string]bool, len(samples))
		for _, sample := range samples {
			byURL[sample.URL] = sample.Up
		}
		originUp, originFound := byURL[origin.URL]
		if len(samples) != 2 || !originFound || !byURL[other.URL] || originUp != want ||
			p.UpstreamHealth()[0].Targets[0].Up != want {
			t.Fatalf("HTTP %d: samples=%v status=%v", code, samples, p.UpstreamHealth())
		}
		first, second := s.pick(), s.pick()
		if (first == s.targets[0] || second == s.targets[0]) != want {
			t.Fatalf("HTTP %d: selection disagrees with probe", code)
		}
		if !want {
			atomic.StoreInt64(&s.targets[0].downUntil, time.Now().Unix()-1)
			if !s.targets[0].healthy(time.Now().Unix()) || p.UpstreamHealth()[0].Targets[0].Up {
				t.Fatal("retry eligibility must not recover the monitor")
			}
		} else {
			s.targets[0].recordFailure(http.ErrHandlerTimeout)
			if !p.UpstreamHealth()[0].Targets[0].Up {
				t.Fatal("passive failure overwrote the successful probe")
			}
		}
	}
}

func TestUpstreamProbeAcrossReload(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer origin.Close()
	p := newSecurityTestProxy(t, store.Site{Name: "first", Domain: "first.test", Upstream: origin.URL, Enabled: true}, nil)
	old := p.sites["first.test"].targets[0]
	if err := old.acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { <-old.pool.slots }()
	done := make(chan struct{})
	go func() { defer close(done); p.checkUpstreams(t.Context()) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not start")
	}
	if err := p.Store.CreateSite(&store.Site{Name: "second", Domain: "second.test", Upstream: origin.URL}); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	first, second := p.sites["first.test"].targets[0], p.sites["second.test"].targets[0]
	if first != old || first.healthy(time.Now().Unix()) || !second.healthy(time.Now().Unix()) || second.pool != old.pool || len(second.pool.slots) != 1 {
		t.Fatal("reload lost in-flight health or slot state, or shared health between sites")
	}
}

func TestUpstreamPoolAcrossRemoval(t *testing.T) {
	p := newSecurityTestProxy(t, store.Site{Name: "one", Domain: "one.test", Upstream: "http://origin.test", Enabled: true}, nil)
	site := p.sites["one.test"].Site
	replace := func(url string) {
		site.Upstream = url
		if _, err := p.Store.UpdateSite(&site, false); err != nil {
			t.Fatal(err)
		}
		if err := p.ApplyConfig(); err != nil {
			t.Fatal(err)
		}
	}
	old := p.sites[site.Domain]
	replace("http://temporary.test")
	runtime.GC()
	replace("http://ORIGIN.test:80/new")
	current := p.sites[site.Domain].targets[0]
	if err := old.targets[0].acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	if current.pool != old.targets[0].pool || len(current.pool.slots) != 1 {
		t.Fatal("retired snapshot acquired outside the current origin budget")
	}
	<-old.targets[0].pool.slots
	replace("http://other.test")
	runtime.GC()
	replace("http://other.test/changed")
	if len(p.upstreamPools) != 1 {
		t.Fatalf("retained %d origin keys after collection", len(p.upstreamPools))
	}
}
