package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"niubwaf/internal/proxy"
	"niubwaf/internal/store"
)

func TestStatsCountsSitesWithoutReadingSiteConfiguration(t *testing.T) {
	a := hardenAPI(t)
	a.Proxy = &proxy.Proxy{Geo: &proxy.GeoIP{}}
	request := adminJSONRequests(t, a)
	assertCounts := func(wantTotal, wantEnabled int) {
		t.Helper()
		response := request(http.MethodGet, "/api/stats", nil)
		var stats struct {
			Sites        int `json:"sites"`
			SitesEnabled int `json:"sites_enabled"`
		}
		if response.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
		}
		if err := json.Unmarshal(response.Body.Bytes(), &stats); err != nil {
			t.Fatal(err)
		}
		if stats.Sites != wantTotal || stats.SitesEnabled != wantEnabled {
			t.Fatalf("site counts = (%d, %d), want (%d, %d)", stats.Sites, stats.SitesEnabled, wantTotal, wantEnabled)
		}
	}
	assertCounts(0, 0)
	for _, site := range []store.Site{
		{Name: "Enabled", Domain: "enabled.example.test", Upstream: "http://127.0.0.1:1", Enabled: true},
		{Name: "Disabled", Domain: "disabled.example.test", Upstream: "http://127.0.0.1:1"},
	} {
		if err := a.Store.CreateSite(&site); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.Store.DB.Exec(`UPDATE sites SET auth_pass = NULL WHERE enabled = 0`); err != nil {
		t.Fatal(err)
	}
	assertCounts(2, 1)
}
