package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/apispec"
	"niubwaf/internal/store"
)

func uploadTestProxy(t *testing.T, origin string) *Proxy {
	t.Helper()
	p := newSecurityTestProxy(t, store.Site{Domain: "uploads.test", Name: "Uploads", Upstream: origin, Enabled: true}, nil)
	policy := store.UploadPolicy{Method: http.MethodPost, Path: "/api/upload", MaxBodyMiB: 2, MaxConcurrent: 1}
	if err := p.Store.SetUploadPolicies(p.sites["uploads.test"].ID, []store.UploadPolicy{policy}); err != nil {
		t.Fatal(err)
	}
	p.Reload()
	return p
}

func multipartUpload(t *testing.T, fileSize int) (string, []byte) {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	f, err := w.CreateFormFile("file", "fixture.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, strings.NewReader(strings.Repeat("a", fileSize))); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteField("title", "deployment fixture"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return w.FormDataContentType(), body.Bytes()
}

func TestUploadPolicyScopesAndBounds(t *testing.T) {
	_, empty := multipartUpload(t, 0)
	contentType, body := multipartUpload(t, (2<<20)-len(empty))
	if len(body) != 2<<20 {
		t.Fatalf("fixture length = %d", len(body))
	}
	hits := make(chan int, 3)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(data, body) || r.Header.Get("Expect") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hits <- len(data)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	p := uploadTestProxy(t, origin.URL)
	for _, tc := range []struct {
		method, path string
		chunked      bool
		extra        bool
		want         int
	}{
		{http.MethodPost, "/api/upload?name=fixture", false, false, 204},
		{http.MethodPost, "/api/upload", true, false, 204},
		{http.MethodPost, "/api/upload", false, true, 413},
		{http.MethodPost, "/api/upload", true, true, 413},
		{http.MethodPut, "/api/upload", false, false, 413},
		{http.MethodPost, "/api/upload/other", false, false, 413},
		{http.MethodPost, "/api/%75pload", false, false, 413},
	} {
		data := body
		if tc.extra {
			data = append(bytes.Clone(body), 'x')
		}
		req := httptest.NewRequest(tc.method, "http://uploads.test"+tc.path, bytes.NewReader(data))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Expect", "100-continue")
		if tc.chunked {
			req.ContentLength = -1
			req.TransferEncoding = []string{"chunked"}
		}
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s chunked=%v extra=%v got %d, want %d: %s", tc.method, tc.path, tc.chunked, tc.extra, rec.Code, tc.want, rec.Body.String())
		}
	}
	if len(hits) != 2 {
		t.Fatalf("origin received %d uploads, want 2", len(hits))
	}
}

func TestUploadConcurrencySurvivesReload(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Query().Get("hold") == "1" {
			started <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	p := uploadTestProxy(t, origin.URL)
	contentType, body := multipartUpload(t, 64<<10)
	request := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://uploads.test/api/upload"+query, bytes.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		return rec
	}
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- request("?hold=1") }()
	select {
	case <-started:
	case rec := <-result:
		t.Fatalf("first upload was not forwarded: %d %s", rec.Code, rec.Body)
	case <-time.After(8 * time.Second):
		t.Fatal("first upload did not reach upstream")
	}
	p.Reload()
	if rec := request(""); rec.Code != 503 || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("upload capacity response = %d, Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	close(release)
	if rec := <-result; rec.Code != 204 {
		t.Fatalf("first upload response = %d", rec.Code)
	}
	if rec := request(""); rec.Code != 204 {
		t.Fatalf("upload slot was not released: %d", rec.Code)
	}
}

func TestUploadPolicyAtGlobalScanLimit(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	p := uploadTestProxy(t, origin.URL)
	if err := p.Store.SetSetting("body_scan_kb", "1024"); err != nil {
		t.Fatal(err)
	}
	p.Reload()
	_, empty := multipartUpload(t, 0)
	contentType, body := multipartUpload(t, (1<<20)-len(empty))
	req := httptest.NewRequest(http.MethodPost, "http://uploads.test/api/upload", bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("upload at default-engine boundary got %d: %s", rec.Code, rec.Body)
	}
}

// Reuse a small block so the test client never buffers an entire file either.
type uploadFixtureReader struct{}

func (uploadFixtureReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(i % 251)
	}
	return len(p), nil
}

func TestUploadLargeMultipart(t *testing.T) {
	if testing.Short() {
		t.Skip("large multipart round trip")
	}
	temp := t.TempDir()
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, temp)
	}
	type received struct {
		size   int64
		digest []byte
	}
	hits := make(chan received, 3)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hash := sha256.New()
		n, err := io.Copy(hash, r.Body)
		if err != nil || n != r.ContentLength {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hits <- received{n, hash.Sum(nil)}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	p := uploadTestProxy(t, origin.URL)
	policy := store.UploadPolicy{Method: http.MethodPost, Path: "/api/upload", MaxBodyMiB: 256, MaxConcurrent: 1}
	if err := p.Store.SetUploadPolicies(p.sites["uploads.test"].ID, []store.UploadPolicy{policy}); err != nil {
		t.Fatal(err)
	}
	p.Reload()
	const contract = `{"openapi":"3.0.3","info":{"title":"Uploads","version":"1"},"paths":{
        "/api/upload":{"post":{"requestBody":{"required":true,"content":{"multipart/form-data":{"schema":{
          "type":"object","required":["file","title"],"properties":{"file":{"type":"string","format":"binary"},"title":{"type":"string","enum":["upload fixture"]}}
        }}}},"responses":{"204":{"description":"Uploaded"}}}}
    }}`
	apiPolicy, err := apispec.Compile(context.Background(), "block", "/api", contract)
	if err != nil {
		t.Fatal(err)
	}
	p.sites["uploads.test"].apiPolicy = apiPolicy
	server := httptest.NewUnstartedServer(p)
	server.Config.ReadTimeout = 250 * time.Millisecond
	server.Start()
	defer server.Close()
	var envelope bytes.Buffer
	form := multipart.NewWriter(&envelope)
	if _, err := form.CreateFormFile("file", "release.dmg"); err != nil {
		t.Fatal(err)
	}
	head := envelope.Len()
	if err := form.WriteField("title", "upload fixture"); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ chunked, missingTitle bool }{{false, false}, {true, false}, {true, true}} {
		chunked := tc.chunked
		tail := envelope.Bytes()[head:]
		fileSize := int64(140100000)
		if tc.missingTitle {
			tail = []byte("\r\n--" + form.Boundary() + "--\r\n")
			fileSize = 65 << 20
		}
		content := io.MultiReader(bytes.NewReader(envelope.Bytes()[:head]), io.LimitReader(uploadFixtureReader{}, fileSize), bytes.NewReader(tail))
		expected := sha256.New()
		req, err := http.NewRequest(http.MethodPost, server.URL+policy.Path, io.TeeReader(content, expected))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "uploads.test"
		req.Header.Set("Content-Type", form.FormDataContentType())
		size := int64(head+len(tail)) + fileSize
		if !chunked {
			req.ContentLength = size
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if tc.missingTitle {
			if resp.StatusCode != http.StatusBadRequest || len(hits) != 0 {
				t.Fatalf("missing title: status=%d forwarded=%d", resp.StatusCode, len(hits))
			}
			continue
		}
		if resp.StatusCode != http.StatusNoContent {
			d, _ := p.FindRequestDiagnostic(resp.Header.Get(requestDiagnosticHeader))
			t.Fatalf("chunked=%v status %d detail=%+v", chunked, resp.StatusCode, d)
		}
		var got received
		select {
		case got = <-hits:
		case <-time.After(5 * time.Second):
			t.Fatal("missing origin digest")
		}
		if got.size != size || !bytes.Equal(got.digest, expected.Sum(nil)) {
			t.Fatalf("chunked=%v payload changed: got %d, want %d bytes", chunked, got.size, size)
		}
		t.Logf("chunked=%v status=%d bytes=%d SHA-256 matched", chunked, resp.StatusCode, got.size)
	}
	server.Close()
	assertUploadReleased(t, p, temp)
}

func assertUploadReleased(t *testing.T, p *Proxy, temp string) {
	t.Helper()
	p.uploadBudget.mu.Lock()
	defer p.uploadBudget.mu.Unlock()
	if p.uploadBudget.active != 0 || p.uploadBudget.bytes != 0 || p.uploadBudget.buffered != 0 {
		t.Fatal("upload capacity not released")
	}
	if files, err := filepath.Glob(filepath.Join(temp, "niubwaf-upload-*")); err != nil || len(files) != 0 {
		t.Fatalf("temp files after upload: %v, %v", files, err)
	}
}

func TestUploadSpoolFailureAndCleanup(t *testing.T) {
	temp := t.TempDir()
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, temp)
	}
	p := uploadTestProxy(t, "http://127.0.0.1:1")
	policy := store.UploadPolicy{Method: http.MethodPost, Path: "/api/upload", MaxBodyMiB: 256, MaxConcurrent: 1}
	if err := p.Store.SetUploadPolicies(p.sites["uploads.test"].ID, []store.UploadPolicy{policy}); err != nil {
		t.Fatal(err)
	}
	p.Reload()
	for _, tc := range []struct {
		length int64
		ct     string
		status int
	}{
		{257 << 20, "multipart/form-data; boundary=test", 413},
		{140100000, "multipart/form-data; boundary=test", 400},
		{140100000, "application/json", 413},
	} {
		req := httptest.NewRequest("POST", "http://uploads.test/api/upload", strings.NewReader("partial"))
		req.ContentLength = tc.length
		req.Header.Set("Content-Type", tc.ct)
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		d := requireDiagnostic(t, p, rec)
		if rec.Code != tc.status || d.UpstreamAttempted {
			t.Fatalf("unexpected upload status: %+v", d)
		}
		assertUploadReleased(t, p, temp)
	}
	b := &inspectedBody{release: func() {}}
	err := b.spool(http.MaxBytesReader(nil, io.NopCloser(strings.NewReader("12345")), 4), -1)
	var limitErr *http.MaxBytesError
	if !errors.As(err, &limitErr) {
		t.Fatalf("unknown length exceeded limit: %v", err)
	}
	b.finish()
	assertUploadReleased(t, p, temp)
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, filepath.Join(temp, "missing"))
	}
	req := httptest.NewRequest("POST", "http://uploads.test/api/upload", strings.NewReader("partial"))
	req.ContentLength = 140100000
	req.Header.Set("Content-Type", "multipart/form-data; boundary=test")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != 503 || rec.Header().Get("Retry-After") == "" || requireDiagnostic(t, p, rec).UpstreamAttempted {
		t.Fatalf("missing temp dir: %d", rec.Code)
	}
	assertUploadReleased(t, p, temp)
}

func TestUploadPartLimits(t *testing.T) {
	for _, tc := range []struct {
		fields, size int
		reject       bool
	}{{2, 1 << 19, false}, {2, (1 << 19) + 1, true}, {999, 0, false}, {1000, 0, true}} {
		var buf bytes.Buffer
		form := multipart.NewWriter(&buf)
		file, err := form.CreateFormFile("file", "large.bin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.CopyN(file, uploadFixtureReader{}, 2<<20); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < tc.fields; i++ {
			if err := form.WriteField("field", strings.Repeat("x", tc.size)); err != nil {
				t.Fatal(err)
			}
		}
		if err := form.Close(); err != nil {
			t.Fatal(err)
		}
		err = checkUploadParts(&buf, form.Boundary())
		if (tc.reject && !errors.Is(err, multipart.ErrMessageTooLarge)) || (!tc.reject && err != nil) {
			t.Fatalf("fields=%d size=%d: %v", tc.fields, tc.size, err)
		}
	}
}

type uploadDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
	cleared  bool
}

func (w *uploadDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		w.cleared = true
	} else {
		w.deadline = deadline
	}
	return nil
}

func TestUploadBufferedRead(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	p := uploadTestProxy(t, origin.URL)
	contentType, body := multipartUpload(t, 128<<10)
	for _, tc := range []struct {
		size   int64
		status int
	}{
		{int64(len(body)) + 1, http.StatusBadRequest},
		{int64(len(body)), http.StatusNoContent},
		{-1, http.StatusNoContent},
	} {
		req := httptest.NewRequest(http.MethodPost, "http://uploads.test/api/upload", bytes.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		req.ContentLength = tc.size
		rec := &uploadDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		start := time.Now()
		p.ServeHTTP(rec, req)
		d := requireDiagnostic(t, p, rec.ResponseRecorder)
		if rec.Code != tc.status || d.UpstreamAttempted != (tc.status == http.StatusNoContent) {
			t.Errorf("declared %d: status=%d forwarded=%v", tc.size, rec.Code, d.UpstreamAttempted)
		}
		if rec.deadline.Before(start.Add(uploadReadTimeout)) || !rec.cleared {
			t.Errorf("declared %d: missing upload deadline or reset", tc.size)
		}
		if p.uploadBudget.active != 0 || p.uploadBudget.bytes != 0 || p.uploadBudget.buffered != 0 {
			t.Fatal("upload budget leaked")
		}
	}
}
