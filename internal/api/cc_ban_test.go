package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"niubwaf/internal/store"
)

func TestCCBanConsoleConfigurationAndRelease(t *testing.T) {
	a := fullTestAPI(t)
	request := adminJSONRequests(t, a)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	body := map[string]any{"name": "app", "domain": "app.test", "upstream": origin.URL, "enabled": true, "cc_rate": 1}
	rec := request(http.MethodPost, "/api/sites", body)
	var site consoleSite
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &site) != nil || site.CCAutoBan != (store.CCAutoBan{}) {
		t.Fatalf("create site with default policy: %d %s", rec.Code, rec.Body)
	}
	path := "/api/sites/" + strconv.FormatInt(site.ID, 10)
	policy := store.CCAutoBan{Mode: "block", WindowSeconds: 60, Rejections: 1, BanSeconds: 60}
	body["cc_auto_ban"] = policy
	body["cc_rate"] = 0
	if rec := request(http.MethodPut, path, body); rec.Code != http.StatusBadRequest {
		t.Fatalf("enabling a policy with no CC limiter returned %d", rec.Code)
	}
	body["cc_rate"] = 1
	if rec := request(http.MethodPut, path, body); rec.Code != http.StatusOK {
		t.Fatalf("save policy: %d %s", rec.Code, rec.Body)
	}
	delete(body, "cc_auto_ban")
	if rec := request(http.MethodPut, path, body); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &site) != nil || site.CCAutoBan != policy {
		t.Fatalf("legacy site edit failed to preserve policy: %d %s", rec.Code, rec.Body)
	}
	const ip = "192.0.2.18"
	traffic := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://app.test/", nil)
		r.RemoteAddr = ip + ":54321"
		w := httptest.NewRecorder()
		a.Proxy.ServeHTTP(w, r)
		return w
	}
	traffic()
	ban := traffic()
	if ban.Code != http.StatusTooManyRequests || ban.Header().Get("Retry-After") != "60" {
		t.Fatalf("site edit did not activate policy: %d %s", ban.Code, ban.Header().Get("Retry-After"))
	}
	before, err := a.Store.ListActiveSiteCCBans(context.Background(), time.Now(), ip, 10, 0)
	if err != nil || len(before) != 1 {
		t.Fatalf("load original ban: %+v %v", before, err)
	}
	policy.BanSeconds = 120
	body["cc_rate"], body["cc_burst"], body["cc_auto_ban"] = 2, 3, policy
	if rec := request(http.MethodPut, path, body); rec.Code != http.StatusOK {
		t.Fatalf("edit CC parameters: %d %s", rec.Code, rec.Body)
	}
	policy.Mode = "off"
	body["cc_auto_ban"] = policy
	if rec := request(http.MethodPut, path, body); rec.Code != http.StatusOK {
		t.Fatalf("disable new automatic bans: %d %s", rec.Code, rec.Body)
	}
	after, err := a.Store.ListActiveSiteCCBans(context.Background(), time.Now(), ip, 10, 0)
	if err != nil || len(after) != 1 || after[0] != before[0] {
		t.Fatalf("editing CC settings changed the original ban: before=%+v after=%+v err=%v", before, after, err)
	}
	release := map[string]any{"site_id": site.ID, "ip": ip, "req_id": ban.Header().Get("X-NiuB-WAF-Req-ID")}
	if _, err := a.Store.DB.Exec(`CREATE TRIGGER deny_cc_release BEFORE DELETE ON site_cc_bans
		BEGIN SELECT RAISE(ABORT, 'release unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if rec := request(http.MethodDelete, "/api/logs/cc-ban", release); rec.Code != http.StatusInternalServerError {
		t.Fatalf("failed durable release reported status %d", rec.Code)
	}
	if stillBanned := traffic(); stillBanned.Code != http.StatusTooManyRequests || stillBanned.Header().Get("Retry-After") == "1" {
		t.Fatal("failed durable release cleared the live ban")
	}
	if _, err := a.Store.DB.Exec(`DROP TRIGGER deny_cc_release`); err != nil {
		t.Fatal(err)
	}
	if rec := request(http.MethodDelete, "/api/logs/cc-ban", release); rec.Code != http.StatusOK {
		t.Fatalf("release: %d %s", rec.Code, rec.Body)
	}
	if rec := request(http.MethodDelete, "/api/logs/cc-ban", release); rec.Code != http.StatusConflict {
		t.Fatalf("second release returned %d", rec.Code)
	}
	if permitConsoleRequest(roleViewer, http.MethodDelete, "/api/logs/cc-ban") ||
		!permitConsoleRequest(roleOperator, http.MethodDelete, "/api/logs/cc-ban") {
		t.Fatal("manual release permissions are incorrect")
	}
}

func TestCCBanListAndReleaseWithoutAttackLogs(t *testing.T) {
	a := fullTestAPI(t)
	request := adminJSONRequests(t, a)
	policy := store.CCAutoBan{Mode: "block", WindowSeconds: 60, Rejections: 2, BanSeconds: 60}
	const ip = "192.0.2.33"
	now := time.Now().Truncate(time.Millisecond)
	seed := func(domain, client, token string, started, expires time.Time) store.SiteCCBan {
		t.Helper()
		site := store.Site{Name: domain, Domain: domain, Upstream: "http://127.0.0.1", Enabled: true, CCRate: 1, CCAutoBan: policy}
		if err := a.Store.CreateSite(&site); err != nil {
			t.Fatal(err)
		}
		ban, err := a.Store.ActivateSiteCCBan(context.Background(), store.SiteCCBan{
			SiteID: site.ID, IP: client, RequestID: token, ExpiresAt: expires,
		}, policy, site.CCRate, site.CCBurst, started)
		if err != nil || ban.RequestID != token {
			t.Fatalf("seed CC ban: %+v %v", ban, err)
		}
		return ban
	}
	first := seed("first.test", ip, "012345abcdef", now, now.Add(time.Minute))
	second := seed("second.test", ip, "987654fedcba", now, now.Add(2*time.Minute))
	seed("expired.test", ip, "123456abcdef", now.Add(-2*time.Minute), now.Add(-time.Minute))
	if _, total, err := a.Store.QueryLogs(ip, "", "cc_ban", 25, 0); err != nil || total != 0 {
		t.Fatalf("unexpected attack logs for the fixture: total=%d error=%v", total, err)
	}
	getBans := func() []store.SiteCCBan {
		t.Helper()
		rec := request(http.MethodGet, "/api/logs/cc-ban?ip="+ip, nil)
		var page struct{ List []store.SiteCCBan }
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &page) != nil {
			t.Fatalf("list active bans: %d %s", rec.Code, rec.Body)
		}
		return page.List
	}
	list := getBans()
	if len(list) != 2 || list[0].SiteID != second.SiteID || list[1].SiteID != first.SiteID ||
		list[1].Domain != "first.test" || !list[1].ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatalf("unexpected active bans: %+v", list)
	}
	entry := list[1]
	release := request(http.MethodDelete, "/api/logs/cc-ban", map[string]any{"site_id": entry.SiteID, "ip": entry.IP, "req_id": entry.RequestID})
	if release.Code != http.StatusOK {
		t.Fatalf("release from active list: %d %s", release.Code, release.Body)
	}
	if list = getBans(); len(list) != 1 || list[0].SiteID != second.SiteID || !list[0].ExpiresAt.Equal(second.ExpiresAt) {
		t.Fatalf("releasing one site affected another: %+v", list)
	}
	if !permitConsoleRequest(roleViewer, http.MethodGet, "/api/logs/cc-ban") {
		t.Fatal("read-only users cannot view active bans")
	}
}
