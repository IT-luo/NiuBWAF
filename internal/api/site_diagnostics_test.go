package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"niubwaf/internal/engine"
	"niubwaf/internal/proxy"
	"niubwaf/internal/store"
)

func TestSiteDiagnosticsReadsWithoutContactingOrigins(t *testing.T) {
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	a, path := diagnosticTestSite(t, origin.URL)
	w := httptest.NewRecorder()
	a.siteDiagnostics(w, httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code != http.StatusOK || calls.Load() != 0 || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(w.Body.String(), `"site_match":"loaded"`) || !strings.Contains(w.Body.String(), `"http":"not_run"`) {
		t.Fatalf("read returned status %d, %d contact(s), body %s", w.Code, calls.Load(), w.Body.String())
	}
}

func TestSiteDiagnosticsReportsHTTPWithoutFollowingRedirects(t *testing.T) {
	var redirected atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	a, path := diagnosticTestSite(t, origin.URL)
	w := httptest.NewRecorder()
	a.siteDiagnostics(w, httptest.NewRequest(http.MethodPost, path, nil))
	if w.Code != http.StatusOK || redirected.Load() != 0 ||
		!strings.Contains(w.Body.String(), `"tcp":"passed"`) || !strings.Contains(w.Body.String(), `"tls":"not_applicable"`) ||
		!strings.Contains(w.Body.String(), `"http_status":307`) {
		t.Fatalf("probe returned status %d, %d redirect(s), body %s", w.Code, redirected.Load(), w.Body.String())
	}
}

func TestSiteDiagnosticsSeparatesTLSFailureFromTCP(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("untrusted TLS must not reach the HTTP handler")
	}))
	defer origin.Close()
	a, path := diagnosticTestSite(t, origin.URL)
	w := httptest.NewRecorder()
	a.siteDiagnostics(w, httptest.NewRequest(http.MethodPost, path, nil))
	var result struct {
		Origins []struct {
			TCP    string `json:"tcp"`
			TLS    string `json:"tls"`
			HTTP   string `json:"http"`
			Reason string `json:"reason"`
		} `json:"origins"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || w.Code != http.StatusOK || len(result.Origins) != 1 {
		t.Fatalf("invalid response: status %d, body %s, error %v", w.Code, w.Body.String(), err)
	}
	item := result.Origins[0]
	if item.TCP != "passed" || item.TLS != "failed" || item.HTTP != "not_run" || item.Reason != "certificate_untrusted" {
		t.Fatalf("wrong stage reported: %+v", item)
	}
}

func TestSiteDiagnosticsRejectsDestinationInput(t *testing.T) {
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	a, path := diagnosticTestSite(t, origin.URL)
	w := httptest.NewRecorder()
	a.siteDiagnostics(w, httptest.NewRequest(http.MethodPost, path+"?target=example.org", nil))
	if w.Code != http.StatusBadRequest || calls.Load() != 0 {
		t.Fatalf("destination input returned status %d, %d contact(s), body %s", w.Code, calls.Load(), w.Body.String())
	}
}

func TestSiteDiagnosticsEndpointRequiresAdminAndCSRFForOriginChecks(t *testing.T) {
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	a, path := diagnosticTestSite(t, origin.URL)
	handler := a.Handler(http.NotFoundHandler())
	for _, tc := range []struct {
		name, role, method string
		csrf               bool
		status             int
	}{
		{"unauthenticated reader", "", http.MethodGet, false, http.StatusUnauthorized},
		{"viewer reads evidence", roleViewer, http.MethodGet, false, http.StatusOK},
		{"operator reads evidence", roleOperator, http.MethodGet, false, http.StatusOK},
		{"viewer cannot check", roleViewer, http.MethodPost, true, http.StatusForbidden},
		{"operator cannot check", roleOperator, http.MethodPost, true, http.StatusForbidden},
		{"admin needs CSRF", roleAdmin, http.MethodPost, false, http.StatusForbidden},
		{"admin can check", roleAdmin, http.MethodPost, true, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := calls.Load()
			r := httptest.NewRequest(tc.method, path, nil)
			if tc.role != "" {
				token, csrf := a.issueConsoleSession(consoleIdentity{Username: "fixture", Role: tc.role})
				r.AddCookie(&http.Cookie{Name: "niub_admin", Value: token})
				if tc.csrf {
					r.Header.Set("X-NiuB-CSRF", csrf)
				}
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			var contacts int32
			if tc.method == http.MethodPost && tc.status == http.StatusOK {
				contacts = 1
			}
			if got := calls.Load() - before; got != contacts {
				t.Fatalf("contacted origin %d times, want %d", got, contacts)
			}
		})
	}
}

func diagnosticTestSite(t *testing.T, upstream string) (*API, string) {
	t.Helper()
	a := newReplayTestAPI(t)
	site := &store.Site{Domain: "diagnostics.test", Name: "Diagnostics", Upstream: upstream, Enabled: true, WAFMode: "block"}
	if err := a.Store.CreateSite(site); err != nil {
		t.Fatal(err)
	}
	a.Proxy = &proxy.Proxy{Store: a.Store, Engine: &engine.Engine{}}
	a.Proxy.Reload()
	return a, "/api/sites/" + strconv.FormatInt(site.ID, 10) + "/diagnostics"
}
