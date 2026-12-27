package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestConsoleConfiguresStaticSiteAndDomainAliases(t *testing.T) {
	a := fullTestAPI(t)
	request := adminJSONRequests(t, a)
	dir := filepath.Join(a.Store.StaticSitesDir(), "docs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("site from console"), 0600); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"name": "Docs", "domain": "docs.example", "domain_aliases": "WWW.DOCS.EXAMPLE.",
		"upstream": "static://docs", "enabled": true}
	rec := request("POST", "/api/sites", body)
	var created consoleSite
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &created) != nil ||
		created.DomainAliases != "www.docs.example" || created.Upstream != "static://docs" {
		t.Fatalf("unexpected site create response: %d %s", rec.Code, rec.Body.String())
	}
	delete(body, "domain_aliases")
	body["name"] = "Renamed docs"
	rec = request("PUT", "/api/sites/"+strconv.FormatInt(created.ID, 10), body)
	if rec.Code != http.StatusOK {
		t.Fatalf("legacy site update: %d", rec.Code)
	}
	for _, host := range []string{"docs.example", "www.docs.example"} {
		w := httptest.NewRecorder()
		a.Proxy.ServeHTTP(w, httptest.NewRequest("GET", "http://"+host+"/", nil))
		if w.Code != http.StatusOK || w.Body.String() != "site from console" {
			t.Errorf("%s: got %d, body matches fixture = %v", host, w.Code, w.Body.String() == "site from console")
		}
	}
	body["domain"] = "www.docs.example"
	if conflict := request("POST", "/api/sites", body); conflict.Code < 400 {
		t.Fatal("allowed a domain already used by another site")
	}
	body["domain"] = "WWW.DOCS.EXAMPLE."
	if conflict := request("POST", "/api/sites", body); conflict.Code < 400 {
		t.Fatal("accepted alias as a new site with a trailing dot")
	}
}
