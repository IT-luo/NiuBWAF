package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestAlertSubscriptionsRouteRequiresAdminAndSupportsLifecycle(t *testing.T) {
	a, request := operationsHandler(t)
	const routes = "/api/alert/subscriptions"
	for _, role := range []string{roleViewer, roleOperator} {
		if w := request(role, http.MethodGet, routes, ""); w.Code != 403 {
			t.Fatalf("%s read returned %d", role, w.Code)
		}
	}
	if err := a.Store.SetSetting("alert_webhook", "https://example.com/hook?token=fixture"); err != nil {
		t.Fatal(err)
	}
	initial := request(roleAdmin, http.MethodGet, routes, "")
	if initial.Code != 200 || !strings.Contains(initial.Body.String(), `"mode":"legacy"`) ||
		strings.Contains(initial.Body.String(), "token=") {
		t.Fatalf("unexpected initial status %d: %s", initial.Code, initial.Body)
	}
	body := `{"site_id":0,"event":"auto_shield","channels":["webhook"],"enabled":true}`
	if w := request(roleAdmin, http.MethodPut, routes+"/mode", `{"mode":"subscriptions"}`); w.Code != http.StatusConflict || a.Store.AlertRoutingMode() != "legacy" {
		t.Fatalf("accepted subscription mode without usable subscriptions: %d %s", w.Code, w.Body)
	}
	created := request(roleAdmin, http.MethodPost, routes, body)
	var item struct{ ID int64 }
	if created.Code != 200 || json.Unmarshal(created.Body.Bytes(), &item) != nil || item.ID == 0 {
		t.Fatalf("unexpected create status %d: %s", created.Code, created.Body)
	}
	if w := request(roleAdmin, http.MethodPut, "/api/settings", `{"alert_webhook":"http://example.com/hook"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("accepted cleartext alert endpoint: %d %s", w.Code, w.Body)
	}
	updated := request(roleAdmin, http.MethodPut, routes+"/mode", `{"mode":"subscriptions"}`)
	if updated.Code != 200 || a.Store.AlertRoutingMode() != "subscriptions" {
		t.Fatalf("unexpected mode status %d: %s", updated.Code, updated.Body)
	}
	itemURL := fmt.Sprintf("%s/%d", routes, item.ID)
	for _, edit := range []struct{ method, path, body string }{
		{http.MethodPut, itemURL, strings.Replace(body, `"enabled":true`, `"enabled":false`, 1)},
		{http.MethodDelete, itemURL, ""},
		{http.MethodPut, "/api/settings", `{"alert_webhook":""}`},
	} {
		if w := request(roleAdmin, edit.method, edit.path, edit.body); w.Code != http.StatusConflict {
			t.Fatalf("last active route changed: %s %s returned %d: %s", edit.method, edit.path, w.Code, w.Body)
		}
	}
	if w := request(roleAdmin, http.MethodPut, routes+"/mode", `{"mode":"legacy"}`); w.Code != 200 {
		t.Fatalf("could not switch to legacy: %d %s", w.Code, w.Body)
	}
	if w := request(roleAdmin, http.MethodDelete, itemURL, ""); w.Code != 200 {
		t.Fatalf("unexpected delete status %d: %s", w.Code, w.Body)
	}
	if w := request(roleAdmin, http.MethodGet, "/api/alert/deliveries", ""); w.Code != 200 {
		t.Fatalf("unexpected delivery status %d: %s", w.Code, w.Body)
	}
}
