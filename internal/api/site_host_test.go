package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestConsoleSitePreservesVisitorHost(t *testing.T) {
	a := fullTestAPI(t)
	request := adminJSONRequests(t, a)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Origin-Host", r.Host)
	}))
	defer origin.Close()

	body := map[string]any{
		"name": "Host routing", "domain": "primary.example", "domain_aliases": "alias.example",
		"upstream": origin.URL, "enabled": true,
	}
	rec := request(http.MethodPost, "/api/sites", body)
	var created consoleSite
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &created) != nil {
		t.Fatalf("create site: %d %s", rec.Code, rec.Body)
	}
	path := "/api/sites/" + strconv.FormatInt(created.ID, 10)
	const visitorHost = "alias.example:8080"
	checkHost := func(want string) {
		t.Helper()
		rec := httptest.NewRecorder()
		a.Proxy.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://"+visitorHost+"/", nil))
		if got := rec.Header().Get("X-Test-Origin-Host"); rec.Code != http.StatusOK || got != want {
			t.Fatalf("proxy response %d, origin Host = %q, want %q", rec.Code, got, want)
		}
	}
	update := func() {
		t.Helper()
		if rec := request(http.MethodPut, path, body); rec.Code != http.StatusOK {
			t.Fatalf("update site: %d %s", rec.Code, rec.Body)
		}
	}
	upstreamHost := strings.TrimPrefix(origin.URL, "http://")
	checkHost(upstreamHost)
	body["preserve_host"] = true
	update()
	checkHost(visitorHost)
	delete(body, "preserve_host")
	update()
	checkHost(visitorHost)
	body["preserve_host"] = false
	update()
	checkHost(upstreamHost)
}
