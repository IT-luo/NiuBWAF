package proxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"niubwaf/internal/store"
)

func TestCityRuleEnforcesAccessOnLiveProxyPath(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	p, st := newShadowTestProxy(t, origin.URL)
	site := addShadowTestSite(t, st, "site.test", origin.URL)
	db := filepath.Join(t.TempDir(), "cities.xdb")
	if err := os.WriteFile(db, buildTestXDB(t, true), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.Geo.ReloadXDB(db, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRule(&store.CustomRule{
		SiteID: site.ID, Name: "限制后台来源城市", Enabled: true, Priority: 10, Logic: "and", Action: "block",
		Conditions: `[{"field":"path","op":"prefix","value":"/admin"},{"field":"city","op":"ne","value":"深圳"}]`,
	}); err != nil {
		t.Fatal(err)
	}
	p.Reload()
	for _, tc := range []struct {
		path, addr string
		want       int
	}{
		{"/admin", "112.96.1.1:1234", http.StatusNoContent},
		{"/admin", "192.0.2.1:1234", http.StatusForbidden},
		{"/public", "192.0.2.1:1234", http.StatusNoContent},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://site.test"+tc.path, nil)
		r.RemoteAddr = tc.addr
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s from %s: status %d, want %d", tc.path, tc.addr, w.Code, tc.want)
		}
	}
}
