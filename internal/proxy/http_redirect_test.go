package proxy

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"niubwaf/internal/store"
)

func TestHTTPRedirectUsesHTTPSListenerPort(t *testing.T) {
	t.Setenv("NIUBWAF_ADMIN_PASSWORD", "LocalRedirectTest9")
	st, err := store.Open(filepath.Join(t.TempDir(), "redirect.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.CreateSite(&store.Site{Name: "redirect fixture", Domain: "example.test", Upstream: "http://127.0.0.1:1",
		Enabled: true, HTTPRedirect: true, WAFMode: "balanced"}); err != nil {
		t.Fatal(err)
	}
	p := newBotTestProxy(t, st, "")
	for _, tc := range []struct {
		addr string
		want string
	}{
		{":1443", "https://example.test:1443/a%2Fb?q=x%2Fy"},
		{"10.206.0.16:1443", "https://example.test:1443/a%2Fb?q=x%2Fy"},
		{"[::1]:1443", "https://example.test:1443/a%2Fb?q=x%2Fy"},
		{":443", "https://example.test/a%2Fb?q=x%2Fy"},
		{"10.206.0.16:443", "https://example.test/a%2Fb?q=x%2Fy"},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			p.HTTPSAddr = tc.addr
			req := httptest.NewRequest(http.MethodGet, "http://example.test:10080/a%2Fb?q=x%2Fy", nil)
			resp := httptest.NewRecorder()
			p.ServeHTTP(resp, req)
			if got := resp.Header().Get("Location"); resp.Code != http.StatusMovedPermanently || got != tc.want {
				t.Fatalf("HTTP %d Location %q, want 301 %q", resp.Code, got, tc.want)
			}
		})
	}
}
