package api

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestSiteEditorRevision(t *testing.T) {
	a := fullTestAPI(t)
	request := adminJSONRequests(t, a)
	body := map[string]any{"name": "old", "domain": "site.example", "upstream": "http://localhost", "auth_pass": "private-site-pass"}
	rec := request("POST", "/api/sites", body)
	var created consoleSite
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &created) != nil || created.Revision != 1 {
		t.Fatalf("create status=%d revision=%d", rec.Code, created.Revision)
	}
	list := request("GET", "/api/sites", nil)
	var sites []consoleSite
	if json.Unmarshal(list.Body.Bytes(), &sites) != nil || len(sites) != 1 || sites[0].Revision != created.Revision {
		t.Fatal("list missing initial revision")
	}
	path := "/api/sites/" + strconv.FormatInt(created.ID, 10)
	delete(body, "auth_pass")
	body["cc_rate"] = 12
	updated := request("PUT", path, body) // Legacy client, no precondition.
	var latest consoleSite
	if updated.Code != 200 || json.Unmarshal(updated.Body.Bytes(), &latest) != nil || latest.Revision != created.Revision+1 {
		t.Fatal("legacy edit did not return new revision")
	}
	body["revision"], body["name"], body["cc_rate"] = sites[0].Revision, "stale", 0
	for _, clear := range []bool{false, true} {
		body["clear_tls"] = clear
		conflict := request("PUT", path, body)
		if conflict.Code != 409 || !strings.Contains(conflict.Body.String(), "刷新") || strings.Contains(conflict.Body.String(), "private-site-pass") {
			t.Fatalf("invalid conflict response, status=%d", conflict.Code)
		}
	}
	for _, invalid := range []any{nil, 0, -1, "2", 1.5} {
		body["revision"] = invalid
		if rec := request("PUT", path, body); rec.Code != 400 {
			t.Fatalf("invalid revision %v: status=%d", invalid, rec.Code)
		}
	}
	s, err := a.Store.GetSite(created.ID)
	if err != nil || s.Name != "old" || s.CCRate != 12 || s.Revision != latest.Revision || s.AuthPass == "" {
		t.Fatal("rejected requests changed site")
	}
	body["revision"], body["cc_rate"] = latest.Revision, 12
	if rec := request("PUT", path, body); rec.Code != 200 {
		t.Fatalf("fresh edit status=%d", rec.Code)
	}
}
