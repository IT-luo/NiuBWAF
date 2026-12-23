package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/unicode"

	"niubwaf/internal/metrics"
	"niubwaf/internal/store"
)

func TestResponseBudgetReleasesPrefixBeforeTail(t *testing.T) {
	p := &Proxy{}
	budget, err := p.reserveResponseBuffer(512)
	if err != nil {
		t.Fatal(err)
	}
	body := &bufferedResponseBody{
		tail: io.NopCloser(strings.NewReader("tail")), budget: budget, prefix: []byte("prefix"),
	}
	t.Cleanup(func() { body.Close() })
	prefix := make([]byte, len("prefix"))
	if _, err := io.ReadFull(body, prefix); err != nil || string(prefix) != "prefix" || p.responseBytes.Load() != 0 {
		t.Fatalf("prefix = %q, reserved = %d, read = %v", prefix, p.responseBytes.Load(), err)
	}
	if rest, err := io.ReadAll(body); err != nil || string(rest) != "tail" {
		t.Fatalf("tail = %q, %v", rest, err)
	}
}

func TestResponseBudgetRejectsOnlyBufferedResponsesAndRecovers(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: ready\n\n")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html><body>fixture</body></html>")
	}))
	defer origin.Close()
	for _, site := range []store.Site{
		{Name: "response inspection", Domain: "site.test", Upstream: origin.URL, Enabled: true, RespDetect: true},
		{Name: "dynamic injection", Domain: "site.test", Upstream: origin.URL, Enabled: true, DynamicMode: "block"},
		{Name: "inspection and injection", Domain: "site.test", Upstream: origin.URL, Enabled: true, RespDetect: true, DynamicMode: "block"},
	} {
		t.Run(site.Name, func(t *testing.T) {
			p := newSecurityTestProxy(t, site, nil)
			p.responseBytes.Store(responseBufferBudget)
			busy := httptest.NewRecorder()
			p.ServeHTTP(busy, httptest.NewRequest(http.MethodGet, "http://site.test/", nil))
			if busy.Code != http.StatusServiceUnavailable || busy.Header().Get("Retry-After") == "" || p.responseBytes.Load() != responseBufferBudget {
				t.Fatalf("response budget exhausted: HTTP %d, reserved %d", busy.Code, p.responseBytes.Load())
			}
			stream := httptest.NewRecorder()
			p.ServeHTTP(stream, httptest.NewRequest(http.MethodGet, "http://site.test/stream", nil))
			if stream.Code != http.StatusOK || stream.Body.String() != "data: ready\n\n" {
				t.Fatalf("budget blocked an unbuffered stream: HTTP %d", stream.Code)
			}
			p.responseBytes.Store(0)
			ok := httptest.NewRecorder()
			p.ServeHTTP(ok, httptest.NewRequest(http.MethodGet, "http://site.test/", nil))
			if ok.Code != http.StatusOK || p.responseBytes.Load() != 0 {
				t.Fatalf("response budget was not released: HTTP %d, reserved %d", ok.Code, p.responseBytes.Load())
			}
		})
	}
}

func TestResponseInspectionPreservesPayloadAndReportsCoverage(t *testing.T) {
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = io.WriteString(zw, "small test response")
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	large := strings.Repeat("a", 20<<10)
	const problem = `{"title":"Inventory item unavailable"}`
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gzip":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(compressed.Bytes())
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: test\n\n")
		case "/problem":
			w.Header().Set("Content-Type", "Application/Problem+JSON; charset=utf-8")
			_, _ = io.WriteString(w, problem)
		default:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, large)
		}
	}))
	defer origin.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "inspection.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.CreateSite(&store.Site{Name: "fixture", Domain: "inspect.test", Upstream: origin.URL, Enabled: true, WAFMode: "balanced", RespDetect: true}); err != nil {
		t.Fatal(err)
	}
	p := newBotTestProxy(t, st, origin.URL)
	for _, tc := range []struct{ route, expected, coverage string }{
		{"/gzip", compressed.String(), "complete"}, {"/events", "data: test\n\n", "stream"}, {"/large", large, "partial"},
		{"/problem", problem, "complete"},
	} {
		before := metrics.Default.ResponseInspectionCounts()[tc.coverage]
		req := httptest.NewRequest(http.MethodGet, "http://inspect.test"+tc.route, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		p.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != tc.expected {
			t.Fatalf("%s altered origin output: HTTP %d, %d bytes", tc.route, rec.Code, rec.Body.Len())
		}
		if got := metrics.Default.ResponseInspectionCounts()[tc.coverage]; got != before+1 {
			t.Fatalf("%s coverage %s: got %d, want %d", tc.route, tc.coverage, got, before+1)
		}
	}
}

func TestProxyPreservesJSPResponseEncoding(t *testing.T) {
	for _, tc := range []struct {
		name        string
		contentType string
		codec       encoding.Encoding
		header      string
		text        string
		closing     string
	}{
		{"utf-8", "text/html; charset=utf-8", encoding.Nop, "", "中文页面 Kİ", "</BoDy></html>"},
		{"utf-8-implicit-body", "text/html; charset=utf-8", encoding.Nop, "", "中文页面", ""},
		{"gbk", "text/html; charset=gbk", simplifiedchinese.GBK, "", strings.Repeat("中文页面", 8), "</BoDy></html>"},
		{"gbk-meta", "text/html", simplifiedchinese.GBK, `<head><meta charset="gbk"></head>`, "中文页面", "</BoDy></html>"},
		{"gbk-implicit-body", "text/html; charset=gbk", simplifiedchinese.GBK, "", "中文页面", ""},
		{"utf-16le", "text/html; charset=utf-16le", unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM), "", "中文页面", "</BoDy></html>"},
		{"utf-16be", "text/html; charset=utf-16be", unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM), "", "中文页面", "</BoDy></html>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const exportScript = `<script>const template = "<html><body>{table}</body></html>";</script>`
			prefix := "<!doctype html><html>" + tc.header + "<body>" + tc.text + exportScript
			payload, err := tc.codec.NewEncoder().Bytes([]byte(prefix + tc.closing))
			if err != nil {
				t.Fatal(err)
			}
			var compressed bytes.Buffer
			gz := gzip.NewWriter(&compressed)
			if _, err := gz.Write(payload); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/index.jsp" {
					http.NotFound(w, r)
					return
				}
				body := payload
				if r.Header.Get("Accept-Encoding") == "gzip" {
					body = compressed.Bytes()
					w.Header().Set("Content-Encoding", "gzip")
				}
				w.Header().Set("Content-Type", tc.contentType)
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				w.Header().Set("ETag", `"jsp-origin"`)
				w.Header().Set("Content-Digest", "sha-256=:origin:")
				_, _ = w.Write(body)
			}))
			defer origin.Close()
			st, err := store.Open(filepath.Join(t.TempDir(), "proxy.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(st.Close)
			for _, mode := range []string{"off", "observe", "block", "disabled"} {
				site := store.Site{Name: "JSP fixture", Domain: mode + ".charset.test", Upstream: origin.URL, Enabled: true,
					WAFMode: "balanced", DynamicMode: mode, RespDetect: true}
				if mode == "disabled" {
					site.Enabled = false
					site.DynamicMode = "observe"
					site.RespDetect = false
					site.Captcha = true
				}
				if err := st.CreateSite(&site); err != nil {
					t.Fatal(err)
				}
			}
			p := newBotTestProxy(t, st, origin.URL)
			get := func(mode, acceptEncoding, contentEncoding string) *httptest.ResponseRecorder {
				t.Helper()
				req := httptest.NewRequest(http.MethodGet, "http://"+mode+".charset.test/index.jsp", nil)
				req.Header.Set("Accept-Encoding", acceptEncoding)
				rec := httptest.NewRecorder()
				p.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != tc.contentType ||
					rec.Header().Get("Content-Encoding") != contentEncoding ||
					rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
					t.Fatalf("%s/%s: incorrect response headers: HTTP %d %v", mode, acceptEncoding, rec.Code, rec.Header())
				}
				return rec
			}
			if rec := get("off", "identity", ""); !bytes.Equal(rec.Body.Bytes(), payload) || rec.Header().Get("ETag") == "" {
				t.Fatal("ordinary proxying changed uncompressed JSP bytes")
			}
			if rec := get("observe", "gzip", "gzip"); !bytes.Equal(rec.Body.Bytes(), compressed.Bytes()) {
				t.Fatal("proxying changed compressed JSP bytes")
			}
			if rec := get("disabled", "identity", ""); !bytes.Equal(rec.Body.Bytes(), payload) {
				t.Fatal("disabled site changed the original JSP bytes")
			}
			if rec := get("disabled", "gzip", "gzip"); !bytes.Equal(rec.Body.Bytes(), compressed.Bytes()) {
				t.Fatal("disabled site changed the compressed JSP bytes")
			}
			rec := get("block", "gzip", "")
			if rec.Header().Get("ETag") != "" || rec.Header().Get("Content-Digest") != "" {
				t.Fatal("modified JSP retained an upstream validator or digest")
			}
			decoded, err := tc.codec.NewDecoder().String(rec.Body.String())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(decoded, prefix+"<script>") || !strings.HasSuffix(decoded, "</script>"+tc.closing) {
				t.Fatalf("dynamic script changed the original HTML or was injected at the wrong position (response length %d)", len(decoded))
			}
		})
	}
}

func TestDynamicResponseReportsSkipAndPreservesBody(t *testing.T) {
	p := &Proxy{}
	for _, tc := range []struct {
		encoding []string
		size     int
		reason   string
	}{
		{[]string{"gzip"}, 10, "encoding"},
		{[]string{"identity", "gzip"}, 10, "encoding"},
		{nil, (5 << 20) + 1, "size"},
	} {
		body := strings.Repeat("x", tc.size)
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{
			"Content-Type": {"text/html"}, "Content-Encoding": tc.encoding, "Etag": {`"origin"`},
		}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: -1}
		// Skipped responses must not attempt to generate a token.
		reason, err := p.injectDynamicResponse(resp, httptest.NewRequest("GET", "/", nil), "", 0)
		if err != nil || reason != tc.reason || resp.Header.Get("ETag") != `"origin"` {
			t.Fatalf("skip = %q, %v, headers=%v", reason, err, resp.Header)
		}
		actual, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(actual) != body {
			t.Fatal("skipped response changed upstream body")
		}
		if p.responseBytes.Load() != 0 {
			t.Fatal("skipped response kept its buffer reservation after close")
		}
	}
}
