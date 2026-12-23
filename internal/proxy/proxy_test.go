package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func mkSite(urls ...string) *cachedSite {
	s := &cachedSite{}
	for _, raw := range urls {
		u, _ := url.Parse(raw)
		s.targets = append(s.targets, &upstreamTarget{u: u})
	}
	return s
}

func TestProbeUpstreamUserAgent(t *testing.T) {
	ua := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua <- r.UserAgent()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	if err := probeUpstream(t.Context(), upstream.Client(), upstream.URL, ""); err != nil {
		t.Fatal(err)
	}
	if got := <-ua; got != healthCheckUserAgent {
		t.Fatalf("健康检查 UA = %q, 期望 %q", got, healthCheckUserAgent)
	}
}

func TestCheckUpstreamsOnlyProbesEnabledTargetsWithoutRedirects(t *testing.T) {
	var disabledHits, enabledHits atomic.Int64
	disabled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		disabledHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer disabled.Close()
	enabled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enabledHits.Add(1)
		http.Redirect(w, r, disabled.URL+"/health", http.StatusTemporaryRedirect)
	}))
	defer enabled.Close()
	enabledSite := mkSite(enabled.URL)
	enabledSite.Domain, enabledSite.Enabled = "enabled.example", true
	disabledSite := mkSite(disabled.URL)
	disabledSite.Domain = "disabled.example"
	proxy := &Proxy{sites: map[string]*cachedSite{enabledSite.Domain: enabledSite, disabledSite.Domain: disabledSite}}
	results := proxy.checkUpstreams(t.Context())
	if len(results) != 1 || results[0].Site != enabledSite.Domain || !results[0].Up {
		t.Fatalf("应仅报告启用站点，且 HTTP 重定向视为源站可达: %+v", results)
	}
	if enabledHits.Load() != 1 || disabledHits.Load() != 0 {
		t.Fatalf("探测请求次数不匹配，启用站点 %d，停用站点 %d", enabledHits.Load(), disabledHits.Load())
	}
}

func TestHealthProbeConcurrencyAndCancellation(t *testing.T) {
	var hits atomic.Int32
	started := make(chan struct{}, healthProbeWorkers*3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	site := mkSite()
	site.Enabled = true
	for range cap(started) {
		target := mkSite(server.URL).targets[0]
		target.downUntil = 123
		site.targets = append(site.targets, target)
	}
	p := &Proxy{sites: map[string]*cachedSite{"origin": site}}
	done := make(chan int, 1)
	go func() { done <- len(p.checkUpstreams(ctx)) }()
	deadline := time.After(time.Second)
	for range healthProbeWorkers {
		select {
		case <-started:
		case <-deadline:
			t.Fatal("probe pool did not fill")
		}
	}
	cancel()
	select {
	case n := <-done:
		if n != 0 || hits.Load() != healthProbeWorkers {
			t.Fatalf("samples=%d requests=%d", n, hits.Load())
		}
	case <-time.After(time.Second):
		t.Fatal("in-flight probes did not cancel")
	}
	for _, target := range site.targets {
		if target.downUntil != 123 {
			t.Fatal("cancellation changed target health")
		}
	}
}

func TestWorkerRetireAndFinishJoin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		worker, stopWorker := context.WithCancel(t.Context())
		active, stopActive := context.WithCancel(t.Context())
		p := &Proxy{stopWorker: stopWorker, stopBackground: stopActive}
		start := func(ctx context.Context) (func(), chan struct{}) {
			release := make(chan struct{})
			return func() { <-ctx.Done(); <-release }, release
		}
		activeJob, releaseActive := start(active)
		workerJob, releaseWorker := start(worker)
		p.activeJobs.Go(activeJob)
		p.workerJobs.Go(workerJob)
		retired := make(chan struct{})
		go func() { p.RetireBackgroundJobs(); close(retired) }()
		synctest.Wait()
		if active.Err() == nil || worker.Err() != nil {
			t.Fatal("incorrect retirement scopes")
		}
		select {
		case <-retired:
			t.Fatal("retire returned before active job exited")
		default:
		}
		close(releaseActive)
		<-retired
		finished := make(chan struct{})
		go func() { p.FinishBackgroundJobs(t.Context()); close(finished) }()
		synctest.Wait()
		if worker.Err() == nil {
			t.Fatal("worker not canceled")
		}
		select {
		case <-finished:
			t.Fatal("finish returned before worker exited")
		default:
		}
		close(releaseWorker)
		<-finished
	})
}

func TestPickRoundRobin(t *testing.T) {
	s := mkSite("http://a:80", "http://b:80", "http://c:80")
	seen := map[string]int{}
	for i := 0; i < 9; i++ {
		seen[s.pick().u.Host]++
	}
	for _, h := range []string{"a:80", "b:80", "c:80"} {
		if seen[h] != 3 {
			t.Fatalf("轮询不均: %v", seen)
		}
	}
}

func TestPickSkipsDown(t *testing.T) {
	s := mkSite("http://a:80", "http://b:80")
	atomic.StoreInt64(&s.targets[0].downUntil, time.Now().Unix()+60)
	for i := 0; i < 5; i++ {
		if got := s.pick().u.Host; got != "b:80" {
			t.Fatalf("应跳过故障上游, got %s", got)
		}
	}
	// 全部故障时仍返回一个尝试
	atomic.StoreInt64(&s.targets[1].downUntil, time.Now().Unix()+60)
	if s.pick() == nil {
		t.Fatal("全故障时不应返回 nil")
	}
	// 过期摘除自动恢复
	atomic.StoreInt64(&s.targets[0].downUntil, time.Now().Unix()-1)
	found := false
	for i := 0; i < 4; i++ {
		if s.pick().u.Host == "a:80" {
			found = true
		}
	}
	if !found {
		t.Fatal("摘除过期后应恢复选择")
	}
}

func TestProbePreservesUpstreamPathAndQuery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/service%2Fready?mode=live" {
			t.Errorf("unexpected probe URL %q", r.URL.RequestURI())
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	site := mkSite(server.URL + "/service%2Fready?mode=live")
	target := site.targets[0]
	if !target.probe(t.Context(), server.Client()) || target.healthStatus().CheckedAt == nil {
		t.Fatal("missing healthy observation")
	}
}
