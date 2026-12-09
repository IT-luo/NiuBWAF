package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/store"
)

func TestOrdinaryRuntimeEditsRejectInvalidCandidate(t *testing.T) {
	a := fullTestAPI(t)
	request := adminJSONRequests(t, a)
	// A single connection catches accidental reads outside the candidate transaction.
	a.Store.DB.SetMaxOpenConns(1)
	site := store.Site{Name: "original", Domain: "original.test", Upstream: "http://localhost", Enabled: true}
	invalid := store.Site{Name: "legacy", Domain: "legacy.test", Upstream: "invalid", Enabled: true}
	for _, site := range []*store.Site{&site, &invalid} {
		if err := a.Store.CreateSite(site); err != nil {
			t.Fatal(err)
		}
	}
	rule := store.CustomRule{Name: "original", Enabled: true, Logic: "and", Conditions: `[{"field":"path","op":"eq","value":"/example"}]`, Action: "log"}
	if err := a.Store.CreateRule(&rule); err != nil {
		t.Fatal(err)
	}
	exclusion := store.Exclusion{SiteID: site.ID, RuleID: 941100, URLPrefix: "/example", Note: "original"}
	if err := a.Store.AddExclusion(&exclusion); err != nil {
		t.Fatal(err)
	}
	config := func() *store.RuntimeConfig {
		t.Helper()
		cfg, err := a.Store.ReadRuntimeConfig()
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	before, status := config(), a.Proxy.ConfigStatus()
	versions, err := a.Store.RuntimeVersions()
	if err != nil {
		t.Fatal(err)
	}
	audits, err := a.Store.ListAudit(100)
	if err != nil {
		t.Fatal(err)
	}
	sitePath := "/api/sites/" + strconv.FormatInt(site.ID, 10)
	rulePath := "/api/rules/" + strconv.FormatInt(rule.ID, 10)
	newSite := map[string]any{"name": "changed", "domain": "changed.test", "upstream": "http://localhost"}
	newRule, newExclusion := rule, exclusion
	newRule.Name, newExclusion.Note = "changed", "changed"
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/sites", newSite}, {"PUT", sitePath, newSite}, {"DELETE", sitePath, nil},
		{"POST", "/api/rules", newRule}, {"PUT", rulePath, newRule}, {"DELETE", rulePath, nil},
		{"POST", "/api/exclusions", newExclusion}, {"DELETE", "/api/exclusions/" + strconv.FormatInt(exclusion.ID, 10), nil},
		{"PUT", sitePath + "/api-policy", store.APIPolicy{Mode: "off", Prefix: "/changed"}},
		{"PUT", sitePath + "/upload-policy", map[string]any{"policies": []store.UploadPolicy{}}},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			rec := request(tc.method, tc.path, tc.body)
			assertUnsavedCandidate(t, rec)
			if got := config(); !reflect.DeepEqual(before, got) {
				t.Fatal("candidate changed persisted runtime inputs")
			}
			if got := a.Proxy.ConfigStatus(); got != status {
				t.Fatalf("candidate changed live status: %+v", got)
			}
		})
	}
	if got, err := a.Store.RuntimeVersions(); err != nil || !reflect.DeepEqual(versions, got) {
		t.Fatalf("rejected edits changed history: %+v, %v", got, err)
	}
	if got, err := a.Store.ListAudit(100); err != nil || !reflect.DeepEqual(audits, got) {
		t.Fatalf("rejected edits changed audit: %+v, %v", got, err)
	}
	if policy, err := a.Store.APIPolicy(site.ID); err != nil || policy.Prefix != "/api" {
		t.Fatalf("rejected edit changed inactive API policy: %+v, %v", policy, err)
	}

	// Removing the existing invalid input makes the resulting candidate valid.
	if rec := request("DELETE", "/api/sites/"+strconv.FormatInt(invalid.ID, 10), nil); rec.Code != http.StatusOK {
		t.Fatalf("repair was rejected: %d %s", rec.Code, rec.Body.String())
	}
	if got := a.Proxy.ConfigStatus(); got.Version <= status.Version || got.Error != "" {
		t.Fatalf("repair was not published: %+v", got)
	}
	if got, err := a.Store.ListSites(); err != nil || len(got) != 1 || got[0].ID != site.ID {
		t.Fatalf("repair did not commit: %+v, %v", got, err)
	}
}

func TestRuntimeEditVersionWriteFailure(t *testing.T) {
	a := fullTestAPI(t)
	request := adminJSONRequests(t, a)
	status := a.Proxy.ConfigStatus()
	if _, err := a.Store.DB.Exec(`CREATE TRIGGER reject_runtime_version BEFORE INSERT ON runtime_versions BEGIN SELECT RAISE(ABORT, 'test version failure'); END`); err != nil {
		t.Fatal(err)
	}
	assertUnsavedCandidate(t, request("POST", "/api/sites", map[string]any{
		"name": "candidate", "domain": "candidate.test", "upstream": "http://localhost",
	}))
	if sites, err := a.Store.ListSites(); err != nil || len(sites) != 0 {
		t.Fatalf("failed version write persisted site: %+v, %v", sites, err)
	}
	if got := a.Proxy.ConfigStatus(); got != status || len(a.Proxy.UpstreamHealth()) != 0 {
		t.Fatalf("failed version write changed live config: %+v", got)
	}
}

func assertUnsavedCandidate(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	var response map[string]any
	if rec.Code != http.StatusConflict || json.Unmarshal(rec.Body.Bytes(), &response) != nil || response["saved"] != false || response["applied"] != false {
		t.Fatalf("expected unsaved candidate response, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestContentTypeSaveDoesNotBlockRollbackBuild(t *testing.T) {
	a := fullTestAPI(t)
	a.Store.DB.SetMaxOpenConns(1)
	version := a.Proxy.ConfigStatus().Version
	done := make(chan int, 1)
	err := a.Store.RestoreRuntime(version, "test", func(cfg *store.RuntimeConfig, commit func() (store.RuntimeVersion, error)) error {
		// Hold rollback's sole SQLite connection until the settings save is waiting for it.
		waits := a.Store.DB.Stats().WaitCount
		go func() {
			w := httptest.NewRecorder()
			a.putSettings(w, testJSONRequest("PUT", "/api/settings", `{"allowed_content_types":"text/plain"}`))
			done <- w.Code
		}()
		deadline := time.Now().Add(10 * time.Second)
		for a.Store.DB.Stats().WaitCount == waits {
			if time.Now().After(deadline) {
				t.Fatal("settings save did not reach SQLite")
			}
			time.Sleep(time.Millisecond)
		}
		built := make(chan error, 1)
		go func() { _, err := a.Proxy.Engine.RuntimeSnapshot(nil, 0); built <- err }()
		select {
		case err := <-built:
			if err != nil {
				return err
			}
		case <-time.After(5 * time.Second):
			t.Fatal("settings save held build lock while waiting for rollback")
		}
		_, err := commit()
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != http.StatusOK {
		t.Fatalf("settings save: %d", code)
	}
}

func TestSavedButUnpublishedSettings(t *testing.T) {
	a := fullTestAPI(t)
	old := a.Proxy.ConfigStatus()
	if _, err := a.Store.DB.Exec("ALTER TABLE ip_lists RENAME TO unavailable_ip_lists"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.putSettings(w, testJSONRequest("PUT", "/api/settings", `{"body_scan_kb":"64"}`))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "已保存") || !strings.Contains(w.Body.String(), `"saved":true`) || !strings.Contains(w.Body.String(), `"applied":false`) {
		t.Fatalf("response %d %s", w.Code, w.Body.String())
	}
	if a.Store.GetSetting("body_scan_kb") != "64" {
		t.Fatal("setting not saved")
	}
	status := a.Proxy.ConfigStatus()
	if status.Version != old.Version || status.Error == "" {
		t.Fatalf("status %+v", status)
	}
}
