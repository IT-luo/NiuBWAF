package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"niubwaf/internal/store"
)

func TestWallboardSiteStatsAccess(t *testing.T) {
	const path = "/api/stats/sites"
	a := fullTestAPI(t)
	request := adminJSONRequests(t, a)
	for _, role := range []string{roleOperator, roleViewer} {
		if !permitConsoleRequest(role, http.MethodGet, path) {
			t.Fatalf("%s cannot view site statistics", role)
		}
	}
	unauthenticated := httptest.NewRecorder()
	a.Handler(http.NotFoundHandler()).ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, path, nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", unauthenticated.Code)
	}
	const privateUpstream = "http://private.example.net:8080"
	site := store.Site{Name: "Example", Domain: "public.example.com", Enabled: true, Upstream: privateUpstream}
	if err := a.Store.CreateSite(&site); err != nil {
		t.Fatal(err)
	}
	response := request(http.MethodGet, path, nil)
	var rows []store.SiteStats
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
		strings.Contains(response.Body.String(), privateUpstream) || json.Unmarshal(response.Body.Bytes(), &rows) != nil ||
		len(rows) != 1 || rows[0].Domain != site.Domain || !rows[0].Enabled {
		t.Fatalf("unexpected response: status=%d, body=%s", response.Code, response.Body.String())
	}
}
