package installstats

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const testToken = "test-write-token-0123456789-abcdef"

func TestCollectorPersistsOnlyAggregateAndDeduplicatesAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aggregate.bin")
	collector, err := OpenCollector(path, testToken)
	if err != nil {
		t.Fatal(err)
	}
	post := func(handler http.Handler, payload []byte, token string) int {
		r := httptest.NewRequest(http.MethodPost, ReportPath, bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	read := func(handler http.Handler) int {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, SummaryPath, nil))
		var payload map[string]int
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil || w.Code != http.StatusOK || len(payload) != 1 {
			t.Fatalf("read response = %d %q, err=%v", w.Code, w.Body.String(), err)
		}
		return payload["installations"]
	}
	first := bytes.Repeat([]byte{0xbe}, 32)
	if got := post(collector, first, "wrong"); got != http.StatusUnauthorized {
		t.Fatalf("unauthorized response: %d", got)
	}
	if got := post(collector, append(bytes.Clone(first), 0), testToken); got != http.StatusBadRequest {
		t.Fatalf("oversized request response: %d", got)
	}
	if got := read(collector); got != 0 {
		t.Fatalf("rejected reports changed count to %d", got)
	}
	if got := post(collector, first, testToken); got != http.StatusNoContent {
		t.Fatalf("valid report returned %d", got)
	}
	collector, err = OpenCollector(path, testToken)
	if err != nil {
		t.Fatal(err)
	}
	if got := post(collector, first, testToken); got != http.StatusNoContent || read(collector) != 1 {
		t.Fatalf("duplicate report after restart returned %d or changed the estimate", got)
	}
	// An estimate can combine two inputs in the same register. Use several
	// distinct reports and test the aggregate, without requiring exactness.
	payloads := [][]byte{first}
	for i := 1; i < 12; i++ {
		payload := bytes.Repeat([]byte{byte(i)}, 32)
		payloads = append(payloads, payload)
		if got := post(collector, payload, testToken); got != http.StatusNoContent {
			t.Fatalf("report after restart returned %d", got)
		}
	}
	if got := read(collector); got < 10 || got > 13 {
		t.Fatalf("estimate = %d, want approximately 12", got)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, payload := range payloads {
		if bytes.Contains(saved, payload) {
			t.Fatal("aggregate contains a submitted digest")
		}
	}
	publicWrite := httptest.NewRecorder()
	collector.ServeHTTP(publicWrite, httptest.NewRequest(http.MethodPost, SummaryPath, nil))
	if publicWrite.Code != http.StatusMethodNotAllowed {
		t.Fatalf("summary POST returned %d", publicWrite.Code)
	}
}

func TestReporterOnlySendsDigestAndKeepsLocalReceipt(t *testing.T) {
	dir := t.TempDir()
	collector, err := OpenCollector(filepath.Join(t.TempDir(), "aggregate.bin"), testToken)
	if err != nil {
		t.Fatal(err)
	}
	reports := make(chan []byte, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.Path != ReportPath || len(body) != 32 ||
			r.UserAgent() != "" || r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("unexpected report: path=%q size=%d err=%v", r.URL.Path, len(body), err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reports <- body
		r.Body = io.NopCloser(bytes.NewReader(body))
		collector.ServeHTTP(w, r)
	}))
	defer server.Close()
	for i := 0; i < 2; i++ {
		reporter, err := NewReporter(dir, server.URL+ReportPath, testToken)
		if err != nil {
			t.Fatal(err)
		}
		reporter.client.Transport = server.Client().Transport
		if err := reporter.report(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(reports) != 1 {
		t.Fatalf("reports = %d, want 1 after restart", len(reports))
	}
	secret, err := os.ReadFile(filepath.Join(dir, identityName))
	if err != nil || len(secret) != 32 || bytes.Equal(secret, <-reports) {
		t.Fatalf("the on-disk identity must be random and distinct from the payload: %v", err)
	}
	w := httptest.NewRecorder()
	collector.ServeHTTP(w, httptest.NewRequest(http.MethodGet, SummaryPath, nil))
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"installations":1}` {
		t.Fatalf("end-to-end public total: %d %s", w.Code, w.Body.String())
	}
}

func TestReporterRejectsRedirectAndRetriesWithSameDigest(t *testing.T) {
	var mu sync.Mutex
	var first []byte
	var redirected bool
	var attempts int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/redirect" {
			redirected = true
			http.Error(w, "unexpected redirect", http.StatusBadRequest)
			return
		}
		attempts++
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if first == nil {
			first = body
			http.Redirect(w, r, "/redirect", http.StatusTemporaryRedirect)
			return
		}
		if !bytes.Equal(first, body) {
			t.Error("registration retry sent a different digest")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	r, err := NewReporter(t.TempDir(), server.URL+ReportPath, testToken)
	if err != nil {
		t.Fatal(err)
	}
	r.client.Transport = server.Client().Transport
	if err := r.report(context.Background()); err == nil {
		t.Fatal("redirect did not fail the report")
	}
	err = r.report(context.Background())
	mu.Lock()
	defer mu.Unlock()
	if err != nil || attempts != 2 || redirected {
		t.Fatalf("retry result=%v, direct attempts=%d, followed redirect=%t", err, attempts, redirected)
	}
}

func TestConcurrentReportersSharePersistentIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), identityName)
	reports := make(chan []byte, 8)
	var wg sync.WaitGroup
	for range cap(reports) {
		wg.Go(func() {
			identity, err := installationIdentity(path)
			if err != nil {
				t.Error(err)
				return
			}
			reports <- identity
		})
	}
	wg.Wait()
	close(reports)
	if len(reports) != cap(reports) {
		t.Fatalf("read %d identities, want %d", len(reports), cap(reports))
	}
	first := <-reports
	for identity := range reports {
		if !bytes.Equal(first, identity) {
			t.Fatal("concurrent reporters used different identities")
		}
	}
}

func TestReporterUsesOfficialDefaultWithoutRuntimeConfiguration(t *testing.T) {
	dir := t.TempDir()
	reporter, err := NewReporter(dir, "", "")
	if err != nil || reporter == nil || reporter.endpoint != DefaultReportURL ||
		reporter.receipt != officialReceiptName || reporter.token != "" {
		t.Fatalf("default official reporter was not configured: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("creating a reporter must not write state before service startup: %v", err)
	}
}

func TestReporterRejectsInsecureCustomSettings(t *testing.T) {
	dir := t.TempDir()
	for _, endpoint := range []string{"http://example.test" + ReportPath, "https://example.test" + ReportPath + "?x=1"} {
		if _, err := NewReporter(dir, endpoint, testToken); err == nil {
			t.Fatalf("accepted endpoint %s", endpoint)
		}
	}
	if _, err := NewReporter(dir, "https://example.test"+ReportPath, strings.Repeat("s", 10)); err == nil {
		t.Fatal("short write token accepted")
	}
	if _, err := NewReporter(dir, "", testToken); err == nil {
		t.Fatal("custom token without an endpoint should be rejected")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("invalid reporter wrote data: %v", err)
	}
}

func TestOfficialBuildRegistersWithoutLocalSettingsOrClientToken(t *testing.T) {
	collector, err := OpenCollector(filepath.Join(t.TempDir(), "aggregate.bin"), testToken)
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan struct{}, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.Path != ReportPath || len(body) != credentialBytes ||
			r.Header.Get("Authorization") != "" || r.UserAgent() != "" || r.URL.RawQuery != "" {
			t.Errorf("unexpected official report: path=%q bytes=%d err=%v", r.URL.Path, len(body), err)
		}
		requests <- struct{}{}
		// The public gateway supplies the credential on the private hop.
		r.Header.Set("Authorization", "Bearer "+testToken)
		r.Body = io.NopCloser(bytes.NewReader(body))
		collector.ServeHTTP(w, r)
	}))
	defer server.Close()
	previous := OfficialReportURL
	OfficialReportURL = ReleaseReportURLPrefix + server.URL + ReportPath
	t.Cleanup(func() { OfficialReportURL = previous })

	dir := t.TempDir()
	// A previous registration with a private collector cannot suppress an
	// official release's registration.
	if err := os.WriteFile(filepath.Join(dir, receiptName), []byte(receiptValue), 0600); err != nil {
		t.Fatal(err)
	}
	for _, customEndpoint := range []string{"", "https://override.invalid/v1/installations"} {
		r, err := NewReporter(dir, customEndpoint, "")
		if err != nil || r == nil || r.endpoint != server.URL+ReportPath {
			t.Fatalf("official report setup with endpoint %q: reporter=%v err=%v", customEndpoint, r, err)
		}
		r.client.Transport = server.Client().Transport
		if err := r.report(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(requests) != 1 {
		t.Fatalf("send count = %d, want one registration for the data directory", len(requests))
	}
	summary := httptest.NewRecorder()
	collector.ServeHTTP(summary, httptest.NewRequest(http.MethodGet, SummaryPath, nil))
	if summary.Code != http.StatusOK || strings.TrimSpace(summary.Body.String()) != `{"installations":1}` {
		t.Fatalf("unexpected official registration aggregate: %d %s", summary.Code, summary.Body.String())
	}
}
