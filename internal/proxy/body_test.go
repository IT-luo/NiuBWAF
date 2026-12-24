package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"niubwaf/internal/store"
)

func TestInspectionBudgetReleasedWhileOriginResponseStreams(t *testing.T) {
	continueResponse := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, err := io.ReadAll(r.Body); err != nil || string(got) != "a=example" {
			t.Errorf("origin received %q, %v", got, err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: ready\n\n")
		http.NewResponseController(w).Flush()
		<-continueResponse
	}))
	defer origin.Close()
	p := newSecurityTestProxy(t, store.Site{Domain: "inspection.test", Upstream: origin.URL, Enabled: true}, nil)
	front := httptest.NewServer(p)
	defer front.Close()
	defer close(continueResponse)
	req, err := http.NewRequest(http.MethodPost, front.URL+"/resource", strings.NewReader("a=example"))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "inspection.test"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx, cancel := context.WithTimeout(req.Context(), 3*time.Second)
	defer cancel()
	resp, err := front.Client().Do(req.WithContext(ctx))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// RoundTrip can close the request body asynchronously after the response
	// headers arrive. Keep the origin stream open while checking the release.
	deadline := time.Now().Add(time.Second)
	for p.inspectionBytes.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if resp.StatusCode != http.StatusOK || p.inspectionBytes.Load() != 0 {
		t.Fatalf("stream status %d, request storage still reserved: %d", resp.StatusCode, p.inspectionBytes.Load())
	}
}

func TestOrdinaryInspectionBodyCapacity(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, err := io.ReadAll(r.Body); err != nil || string(body) != "a=example" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	p := newSecurityTestProxy(t, store.Site{Domain: "inspection.test", Upstream: origin.URL, Enabled: true}, nil)
	request := func(method string, body io.Reader) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://inspection.test/resource", body)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, r)
		return rec
	}
	p.inspectionBytes.Store(inspectionBodyBudget)
	if rec := request(http.MethodPost, iotest.ErrReader(errors.New("should not read"))); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("预留耗尽时应在读取前返回可重试的 503，状态 %d", rec.Code)
	}
	if p.inspectionBytes.Load() != inspectionBodyBudget {
		t.Fatal("被拒绝的请求不应占用额度")
	}
	p.inspectionBytes.Store(0)
	if rec := request(http.MethodPost, iotest.ErrReader(io.ErrUnexpectedEOF)); rec.Code != http.StatusBadRequest || p.inspectionBytes.Load() != 0 {
		t.Fatalf("读取失败后应释放额度，状态 %d", rec.Code)
	}
	if rec := request(http.MethodPost, strings.NewReader("a=example")); rec.Code != http.StatusNoContent || p.inspectionBytes.Load() != 0 {
		t.Fatalf("正常表单应完整回源且释放额度，状态 %d", rec.Code)
	}
}

func TestReadRequestBodyPreservesBytesAndErrors(t *testing.T) {
	content := bytes.Repeat([]byte("a"), 2435)
	for _, declared := range []int64{-1, 1024, 2435, 4096, 16 << 10} {
		body, err := readRequestBody(bytes.NewReader(content), declared, false)
		if err != nil || !bytes.Equal(body, content) {
			t.Fatalf("declared=%d, bytes=%d, err=%v", declared, len(body), err)
		}
	}
	bounded := http.MaxBytesReader(nil, io.NopCloser(bytes.NewReader(content)), 2048)
	_, err := readRequestBody(bounded, 2048, false)
	var tooLarge *http.MaxBytesError
	if !errors.As(err, &tooLarge) || tooLarge.Limit != 2048 {
		t.Fatalf("expected original size limit error, got %v", err)
	}
	truncated := io.MultiReader(bytes.NewReader(content[:800]), iotest.ErrReader(io.ErrUnexpectedEOF))
	if _, err := readRequestBody(truncated, 2435, false); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected the truncated input error, got %v", err)
	}
	large := bytes.Repeat([]byte("catalog item"), 40000)
	boundedLarge := http.MaxBytesReader(nil, io.NopCloser(bytes.NewReader(large)), int64(len(large)))
	if got, err := readRequestBody(boundedLarge, int64(len(large)), false); err != nil || !bytes.Equal(got, large) {
		t.Fatalf("known-size body changed: got %d bytes, err %v", len(got), err)
	}
}

func TestLargeScanCapacityPreservesSmallRequestsAndRecovers(t *testing.T) {
	large := `{"description":"` + strings.Repeat("office notebooks and supplies. ", 2300) + `"}`
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || (string(body) != large && string(body) != `{}`) {
			t.Errorf("unexpected origin payload: %d bytes, err %v", len(body), err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	p := newSecurityTestProxy(t, store.Site{Domain: "inspection.test", Upstream: origin.URL, Enabled: true},
		map[string]string{"body_scan_kb": "128"})
	send := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://inspection.test/catalog", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		return rec
	}
	release := p.largeScans.acquire(t.Context(), largeScanBudget, 0)
	if release == nil {
		t.Fatal("could not reserve active capacity")
	}
	defer release()
	if !p.largeScans.waiting.TryAcquire(largeScanQueueBudget) {
		t.Fatal("could not reserve queue capacity")
	}
	if rec := send(large); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("saturated: HTTP %d", rec.Code)
	}
	p.largeScans.waiting.Release(largeScanQueueBudget)
	largeResult := make(chan *httptest.ResponseRecorder, 1)
	go func() { largeResult <- send(large) }()
	deadline := time.Now().Add(3 * time.Second)
	for p.largeScans.waiting.TryAcquire(largeScanQueueBudget) {
		p.largeScans.waiting.Release(largeScanQueueBudget)
		if time.Now().After(deadline) {
			t.Fatal("large request did not enter queue")
		}
		time.Sleep(time.Millisecond)
	}
	if rec := send(`{}`); rec.Code != http.StatusNoContent {
		t.Fatalf("small request: HTTP %d", rec.Code)
	}
	release()
	select {
	case rec := <-largeResult:
		if rec.Code != http.StatusNoContent {
			t.Fatalf("queued request after recovery: HTTP %d", rec.Code)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("large request did not recover after release")
	}
	onceMore := p.largeScans.acquire(t.Context(), largeScanBudget, 0)
	if onceMore == nil {
		t.Fatal("active and waiting reservations were not released")
	}
	onceMore()
}

func TestLargeScanQueueReleasesCanceledAndExpiredReservations(t *testing.T) {
	var q largeScanQueue
	hold := q.acquire(t.Context(), largeScanBudget, time.Second)
	if hold == nil {
		t.Fatal("could not hold scan budget")
	}
	defer hold()
	if release := q.acquire(t.Context(), largeScanMinWeight, time.Millisecond); release != nil {
		release()
		t.Fatal("expired acquisition started")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	canceled := make(chan func(), 1)
	go func() { canceled <- q.acquire(ctx, largeScanMinWeight, time.Second) }()
	deadline := time.Now().Add(time.Second)
	for q.waiting.TryAcquire(largeScanQueueBudget) {
		q.waiting.Release(largeScanQueueBudget)
		if time.Now().After(deadline) {
			t.Fatal("waiting reservation never acquired")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if release := <-canceled; release != nil {
		release()
		t.Fatal("canceled scan started")
	}
	if !q.waiting.TryAcquire(largeScanQueueBudget) {
		t.Fatal("waiting budget leaked")
	}
	q.waiting.Release(largeScanQueueBudget)
}

func TestLargeScanReadAheadDoesNotConsumeScanSlots(t *testing.T) {
	var q largeScanQueue
	release := q.acquireReadAhead(t.Context(), largeScanReadAhead, time.Second)
	if release == nil {
		t.Fatal("could not reserve body read-ahead")
	}
	scan := q.acquire(t.Context(), largeScanBudget, time.Second)
	if scan == nil {
		t.Fatal("read-ahead consumed scan capacity")
	}
	scan()
	if extra := q.acquireReadAhead(t.Context(), largeScanThreshold, time.Millisecond); extra != nil {
		extra()
		t.Fatal("read-ahead exceeded its budget")
	}
	release()
	fresh := q.acquireReadAhead(t.Context(), largeScanReadAhead, time.Second)
	if fresh == nil {
		t.Fatal("read-ahead capacity was not released")
	}
	fresh()
}

func BenchmarkReadSmallRequestBody(b *testing.B) {
	body := bytes.Repeat([]byte("a"), 2435)
	for _, method := range []struct {
		name string
		read func(io.Reader) ([]byte, error)
	}{
		{"ReadAll", io.ReadAll},
		{"Sized", func(r io.Reader) ([]byte, error) { return readRequestBody(r, int64(len(body)), false) }},
	} {
		b.Run(method.name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				reader := http.MaxBytesReader(nil, io.NopCloser(bytes.NewReader(body)), 16<<10)
				buf, err := method.read(reader)
				if err != nil || len(buf) != len(body) {
					b.Fatalf("bytes=%d, err=%v", len(buf), err)
				}
			}
		})
	}
}

func TestBodyInspectLimit(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "body.db"))
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	defer st.Close()
	p := &Proxy{Store: st}

	// 未配置 → 默认 2MB
	if got := p.bodyInspectLimit(); got != 2048<<10 {
		t.Fatalf("默认上限应为 2MB, got %d", got)
	}
	// 合法设置生效
	st.SetSetting("body_inspect_kb", "4096")
	if got := p.bodyInspectLimit(); got != 4096<<10 {
		t.Fatalf("应采纳设置 4096KB, got %d", got)
	}
	// 非法/非正数 → 回退默认
	st.SetSetting("body_inspect_kb", "abc")
	if got := p.bodyInspectLimit(); got != 2048<<10 {
		t.Fatalf("非数字应回退默认, got %d", got)
	}
	st.SetSetting("body_inspect_kb", "0")
	if got := p.bodyInspectLimit(); got != 2048<<10 {
		t.Fatalf("0 应回退默认, got %d", got)
	}
	st.SetSetting("body_inspect_kb", "-5")
	if got := p.bodyInspectLimit(); got != 2048<<10 {
		t.Fatalf("负数应回退默认, got %d", got)
	}
}
