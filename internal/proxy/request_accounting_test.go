package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"niubwaf/internal/metrics"
)

func TestRequestBranchAccounting(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	for _, tc := range []struct {
		name, action string
		status       int
		blocked      int64
	}{
		{"normal", "", 204, 0},
		{"allowlisted", "block", 204, 0},
		{"custom-allow", "allow", 204, 0},
		{"allow-auth-rejected", "allow", 403, 0},
		{"site-redirect", "block", 301, 0},
		{"custom-redirect", "redirect", 302, 0},
		{"custom-challenge", "captcha", 429, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := metrics.Default
			metrics.Default = metrics.New()
			t.Cleanup(func() { metrics.Default = old })
			p, st := newShadowTestProxy(t, origin.URL)
			const host = "accounting.test"
			addShadowTestSite(t, st, host, origin.URL)
			if tc.action != "" {
				rule := shadowTestRule(tc.action)
				rule.Shadow = false
				if err := st.CreateRule(rule); err != nil {
					t.Fatal(err)
				}
			}
			p.Reload()
			switch tc.name {
			case "allowlisted":
				p.whiteIP = map[string]bool{"192.0.2.20": true}
			case "allow-auth-rejected":
				p.sites[host].AuthUser = "user"
			case "site-redirect":
				p.HTTPSAddr = ":443"
				p.sites[host].HTTPRedirect = true
			}
			rec := serveShadowTestRequest(p, host, "/hit")
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if s := st.Stats(); s.TotalReqs != 1 || s.TotalBlocks != tc.blocked {
				t.Errorf("traffic requests/blocks = %d/%d, want 1/%d", s.TotalReqs, s.TotalBlocks, tc.blocked)
			}
			if a := p.Ana.Snapshot(1).Totals; a.Req != 1 || a.Blocked != tc.blocked {
				t.Errorf("analytics requests/blocks = %d/%d, want 1/%d", a.Req, a.Blocked, tc.blocked)
			}
			result := "allowed"
			if tc.blocked != 0 {
				result = "blocked"
			}
			const series = "niubwaf_requests_total{"
			want := series + `result="` + result + `",site="` + host + `"} 1` + "\n"
			if m := metrics.Default.Render(); strings.Count(m, series) != 1 || !strings.Contains(m, want) {
				t.Errorf("expected exactly one %s request metric for %s", result, host)
			}
		})
	}
}
