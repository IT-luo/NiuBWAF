package proxy

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"niubwaf/internal/store"
)

// Fixed sample counts keep the workload and latency storage bounded.
func measureLocalCapacity(t *testing.T, workers int, op func() error) {
	t.Helper()
	const samples = 4096
	for range 32 {
		if err := op(); err != nil {
			t.Fatal(err)
		}
	}
	latencies := make([]time.Duration, samples)
	var group sync.WaitGroup
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	for worker := range workers {
		group.Go(func() {
			for i := worker; i < samples; i += workers {
				begin := time.Now()
				err := op()
				latencies[i] = time.Since(begin)
				if err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	group.Wait()
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if t.Failed() {
		t.FailNow()
	}
	slices.Sort(latencies)
	percentile := func(p int) time.Duration { return latencies[(samples*p+99)/100-1] }
	t.Logf("n=%d workers=%d elapsed=%s ops/s=%.1f p50=%s p95=%s p99=%s", samples, workers, elapsed, samples/elapsed.Seconds(), percentile(50), percentile(95), percentile(99))
	// Includes the loopback client, proxy, origin and any background work.
	t.Logf("process allocation: %.0f B/op %.1f allocs/op", float64(after.TotalAlloc-before.TotalAlloc)/samples, float64(after.Mallocs-before.Mallocs)/samples)
}

func TestLocalCapacity(t *testing.T) {
	if os.Getenv("NIUBWAF_LOCAL_CAPACITY") != "1" {
		t.Skip("set NIUBWAF_LOCAL_CAPACITY=1 to measure local capacity")
	}
	const body = "Welcome to the catalog.\n"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/catalog?page=1" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	defer origin.Close()
	const host = "catalog.test"
	p := newSecurityTestProxy(t, store.Site{Domain: host, Upstream: origin.URL, Enabled: true, WAFMode: "balanced"}, nil)
	p.Ana = &Analytics{st: p.Store, cur: newBucket(hourOf(time.Now()))}
	p.upstreamTransport = newUpstreamTransport(DefaultUpstreamConnections)
	defer p.upstreamTransport.CloseIdleConnections()
	front := httptest.NewServer(p)
	defer front.Close()
	tlsFront := httptest.NewTLSServer(p)
	defer tlsFront.Close()
	transport := &http.Transport{MaxIdleConnsPerHost: 8}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	get := func(client *http.Client, baseURL string, wantTLS bool, resumed *atomic.Uint64) error {
		req, err := http.NewRequest(http.MethodGet, baseURL+"/catalog?page=1", nil)
		if err != nil {
			return err
		}
		req.Host = host
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if (res.TLS != nil) != wantTLS || res.ProtoMajor != 1 {
			return fmt.Errorf("unexpected protocol %s (TLS=%t)", res.Proto, res.TLS != nil)
		}
		if resumed != nil && res.TLS.DidResume {
			resumed.Add(1)
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, int64(len(body)+1)))
		if err != nil || res.StatusCode != http.StatusOK || string(data) != body {
			return fmt.Errorf("catalog response: status=%d body=%q err=%v", res.StatusCode, data, err)
		}
		return nil
	}
	for _, workers := range []int{1, 8} {
		t.Run(fmt.Sprintf("proxy-%d", workers), func(t *testing.T) {
			measureLocalCapacity(t, workers, func() error { return get(client, front.URL, false, nil) })
		})
	}
	for _, scenario := range []struct {
		name      string
		workers   int
		keepAlive bool
		resume    bool
	}{
		{"https-reuse-1", 1, true, false},
		{"https-reuse-8", 8, true, false},
		{"https-fresh-8", 8, false, false},
		{"https-resume-8", 8, false, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			tlsClient := *tlsFront.Client()
			tr := tlsClient.Transport.(*http.Transport).Clone()
			tr.DisableKeepAlives = !scenario.keepAlive
			tr.MaxIdleConnsPerHost = scenario.workers
			var resumed *atomic.Uint64
			if scenario.resume {
				tr.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(1)
				resumed = new(atomic.Uint64)
			}
			tlsClient.Transport = tr
			tlsClient.Timeout = client.Timeout
			tlsClient.CheckRedirect = client.CheckRedirect
			defer tr.CloseIdleConnections()
			measureLocalCapacity(t, scenario.workers, func() error { return get(&tlsClient, tlsFront.URL, true, resumed) })
			if resumed != nil {
				if resumed.Load() == 0 {
					t.Fatal("no TLS sessions resumed")
				}
				t.Logf("TLS session resumptions including warmup: %d", resumed.Load())
			}
		})
	}
	t.Run("stats", func(t *testing.T) {
		st, err := store.Open(t.TempDir() + "/stats.db")
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		_, err = st.DB.Exec(`WITH RECURSIVE minutes(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM minutes WHERE i+1<43200)
			INSERT INTO traffic(site_id,minute,reqs,blocks) SELECT 1,strftime('%Y-%m-%d %H:%M','2020-01-01','+'||i||' minutes'),10,0 FROM minutes`)
		if err != nil {
			t.Fatal(err)
		}
		measureLocalCapacity(t, 1, func() error {
			if got := st.Stats(); got != (store.Stats{TotalReqs: 432000}) {
				return fmt.Errorf("unexpected stats: %+v", got)
			}
			return nil
		})
	})
}
