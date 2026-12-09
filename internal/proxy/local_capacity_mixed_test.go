package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"niubwaf/internal/store"
)

func TestLocalCapacityMixed(t *testing.T) {
	if os.Getenv("NIUBWAF_LOCAL_CAPACITY") != "1" {
		t.Skip("set NIUBWAF_LOCAL_CAPACITY=1 to measure local capacity")
	}
	const (
		host       = "mixed-capacity.test"
		catalog    = "Welcome to the catalog.\n"
		streamOpen = "data: start\n\n"
		streamEnd  = "data: finish\n\n"
		window     = 4 * time.Second
		logBatch   = 64
		warmupGETs = 16
	)
	contentType, uploadBody := multipartUpload(t, 512<<10)
	uploadDigest := sha256.Sum256(uploadBody)
	streamGate := make(chan struct{})
	releaseStreams := sync.OnceFunc(func() { close(streamGate) })
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.RequestURI() == "/catalog?page=1":
			_, _ = io.WriteString(w, catalog)
		case r.Method == http.MethodPost && r.URL.RequestURI() == "/api/upload":
			digest := sha256.New()
			n, err := io.Copy(digest, io.LimitReader(r.Body, int64(len(uploadBody)+1)))
			if err != nil || n != int64(len(uploadBody)) || !bytes.Equal(digest.Sum(nil), uploadDigest[:]) || r.Header.Get("Content-Type") != contentType {
				http.Error(w, "upload fixture mismatch", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.RequestURI() == "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, streamOpen)
			if err := http.NewResponseController(w).Flush(); err != nil {
				return
			}
			select {
			case <-streamGate:
				_, _ = io.WriteString(w, streamEnd)
			case <-r.Context().Done():
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()

	p := newSecurityTestProxy(t, store.Site{Domain: host, Upstream: origin.URL, Enabled: true, WAFMode: "balanced"},
		map[string]string{"body_inspect_kb": "256"})
	p.Ana = &Analytics{st: p.Store, cur: newBucket(hourOf(time.Now()))}
	p.upstreamLimit = DefaultUpstreamConnections
	p.upstreamTransport = newUpstreamTransport(p.upstreamLimit)
	defer p.upstreamTransport.CloseIdleConnections()
	siteID := p.sites[host].ID
	policy := store.UploadPolicy{Method: http.MethodPost, Path: "/api/upload", MaxBodyMiB: 1, MaxConcurrent: 2}
	if err := p.Store.SetUploadPolicies(siteID, []store.UploadPolicy{policy}); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	initialVersion := p.ConfigStatus().Version

	front := httptest.NewTLSServer(p)
	defer front.Close()
	client := front.Client()
	defer client.CloseIdleConnections()
	defer releaseStreams()
	client.Transport.(*http.Transport).MaxIdleConnsPerHost = 12
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	send := func(method, path string, body []byte, timeout time.Duration) (*http.Response, error) {
		req, err := http.NewRequest(method, front.URL+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Host = host
		if method == http.MethodPost {
			req.Header.Set("Content-Type", contentType)
		}
		// The client timeout also covers reading and closing the response body.
		requestClient := *client
		requestClient.Timeout = timeout
		res, err := requestClient.Do(req)
		if err == nil && (res.TLS == nil || res.ProtoMajor != 1) {
			res.Body.Close()
			return nil, fmt.Errorf("expected HTTP/1.x over TLS, got %s (TLS=%t)", res.Proto, res.TLS != nil)
		}
		return res, err
	}
	check := func(method, path string, body []byte, status int, want string) error {
		res, err := send(method, path, body, 5*time.Second)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, int64(len(want)+1)))
		if err != nil || res.StatusCode != status || string(data) != want {
			return fmt.Errorf("%s %s: status=%d body=%q err=%v", method, path, res.StatusCode, data, err)
		}
		return nil
	}
	get := func() error { return check(http.MethodGet, "/catalog?page=1", nil, http.StatusOK, catalog) }
	upload := func() error { return check(http.MethodPost, "/api/upload", uploadBody, http.StatusNoContent, "") }
	for range warmupGETs {
		if err := get(); err != nil {
			t.Fatal(err)
		}
	}
	if err := upload(); err != nil {
		t.Fatal(err)
	}

	streams := make([]io.ReadCloser, 2)
	for i := range streams {
		begin := time.Now()
		res, err := send(http.MethodGet, "/events", nil, 20*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("SSE status=%d content-type=%q", res.StatusCode, res.Header.Get("Content-Type"))
		}
		streams[i] = res.Body
		frame := make([]byte, len(streamOpen))
		if _, err := io.ReadFull(streams[i], frame); err != nil || string(frame) != streamOpen {
			t.Fatalf("SSE %d first frame=%q err=%v", i, frame, err)
		}
		t.Logf("sse-%d first-frame=%s", i, time.Since(begin))
	}

	type lane struct {
		name     string
		interval time.Duration
		op       func() error
		samples  [][]time.Duration
	}
	var queued, visibleDuringLoad int
	published := initialVersion
	lanes := []lane{
		{"get", 0, get, make([][]time.Duration, 8)},
		{"upload", 100 * time.Millisecond, upload, make([][]time.Duration, 2)},
		{"log-enqueue-batch", 250 * time.Millisecond, func() error {
			for range logBatch {
				entry := store.AttackLog{SiteID: siteID, Domain: host, ClientIP: "127.0.0.1", Method: http.MethodGet,
					URL: "/catalog", Action: "observed", Status: http.StatusOK, Msg: "capacity fixture", ReqID: fmt.Sprintf("%012x", queued+1)}
				if err := p.Store.LogAttack(&entry); err != nil {
					return err
				}
				queued++
			}
			return nil
		}, make([][]time.Duration, 1)},
		{"log-query", 250 * time.Millisecond, func() error {
			rows, total, err := p.Store.QueryLogs("127.0.0.1", host, "observed", 32, 0)
			if err != nil {
				return err
			}
			for _, row := range rows {
				if row.SiteID != siteID || row.Msg != "capacity fixture" || row.Status != http.StatusOK {
					return fmt.Errorf("unexpected capacity log: %+v", row)
				}
			}
			if len(rows) > 0 {
				visibleDuringLoad = max(visibleDuringLoad, total)
			}
			return nil
		}, make([][]time.Duration, 1)},
		{"stats", 250 * time.Millisecond, func() error {
			if got := p.Store.Stats(); got.Incomplete || got.TotalBlocks != 0 || got.TotalReqs < warmupGETs+1 {
				return fmt.Errorf("unexpected stats: %+v", got)
			}
			return nil
		}, make([][]time.Duration, 1)},
		{"publish", 400 * time.Millisecond, func() error {
			if err := p.Store.SetSetting("block_page", "Capacity fixture "+strconv.FormatUint(published+1, 10)); err != nil {
				return err
			}
			if err := p.ApplyConfig(); err != nil {
				return err
			}
			if got := p.ConfigStatus(); got.Version != published+1 || got.Error != "" {
				return fmt.Errorf("publish expected version %d, got %+v", published+1, got)
			}
			published++
			return nil
		}, make([][]time.Duration, 1)},
	}
	ready := make(chan struct{})
	var end time.Time
	var workers sync.WaitGroup
	for _, load := range lanes {
		for i := range load.samples {
			workers.Go(func() {
				<-ready
				// Bound sample memory independently of hardware speed.
				const maxSamples = 16384
				for begin := time.Now(); begin.Before(end) && len(load.samples[i]) < maxSamples; begin = time.Now() {
					if err := load.op(); err != nil {
						t.Errorf("%s worker %d: %v", load.name, i, err)
						return
					}
					load.samples[i] = append(load.samples[i], time.Since(begin))
					if load.interval > 0 {
						if next := begin.Add(load.interval); next.Before(end) {
							time.Sleep(time.Until(next))
						} else {
							return
						}
					}
				}
				if len(load.samples[i]) == maxSamples {
					t.Errorf("%s worker %d reached sample limit", load.name, i)
				}
			})
		}
	}
	start := time.Now()
	end = start.Add(window)
	close(ready)
	workers.Wait()
	elapsed := time.Since(start)
	releaseStreams()
	for i, reader := range streams {
		data, err := io.ReadAll(io.LimitReader(reader, int64(len(streamEnd)+1)))
		if err != nil || string(data) != streamEnd {
			t.Errorf("SSE %d final frame=%q err=%v", i, data, err)
		}
	}
	front.Close() // Wait for handlers to finish request accounting before the final stats read.
	t.Logf("mixed elapsed=%s SSE streams held=%d", elapsed, len(streams))
	wantRequests := warmupGETs + 1 + len(streams)
	for _, load := range lanes {
		samples := slices.Concat(load.samples...)
		if len(samples) == 0 {
			t.Errorf("%s completed no operations", load.name)
			continue
		}
		if load.name == "get" || load.name == "upload" {
			wantRequests += len(samples)
		}
		slices.Sort(samples)
		percentile := func(p int) time.Duration { return samples[(len(samples)*p+99)/100-1] }
		t.Logf("%s n=%d workers=%d ops/s=%.1f p50=%s p95=%s p99=%s", load.name, len(samples), len(load.samples),
			float64(len(samples))/elapsed.Seconds(), percentile(50), percentile(95), percentile(99))
	}
	if t.Failed() {
		t.FailNow()
	}

	// Queue admission is asynchronous. Wait for persisted rows, independent of
	// the flush ticker phase, and keep drain time outside the workload window.
	drainStart := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	var persisted int
drainLogs:
	for {
		if err := p.Store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM attack_logs WHERE site_id=? AND action='observed'`, siteID).Scan(&persisted); err != nil {
			t.Errorf("count persisted fixture logs: %v", err)
			break
		}
		if persisted >= queued || p.Store.StorageCounters().DroppedLogs() != 0 {
			break
		}
		select {
		case <-ctx.Done():
			break drainLogs
		case <-tick.C:
		}
	}
	capacity, err := p.Store.LogCapacity()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("storage=%s logs submitted=%d visible-during-load=%d persisted=%d drain=%s queue=%d/%d db=%d B wal=%d B counters=%+v publications=%d",
		capacity.Mode, queued, visibleDuringLoad, persisted, time.Since(drainStart), capacity.QueueDepth, capacity.QueueCapacity,
		capacity.DatabaseBytes, capacity.WALBytes, capacity.StorageCounters, published-initialVersion)
	if visibleDuringLoad == 0 || visibleDuringLoad > queued {
		t.Errorf("unexpected logs visible during load: %d of %d submitted", visibleDuringLoad, queued)
	}
	if persisted != queued || capacity.QueueDepth != 0 || capacity.Dropped != 0 || capacity.TrafficFlushFailures != 0 {
		t.Errorf("storage did not settle: persisted=%d want=%d capacity=%+v", persisted, queued, capacity)
	}
	if got := p.Store.Stats(); got.Incomplete || got.TotalReqs != int64(wantRequests) || got.TotalBlocks != 0 {
		t.Errorf("final stats=%+v, want %d requests and zero blocks", got, wantRequests)
	}
}
