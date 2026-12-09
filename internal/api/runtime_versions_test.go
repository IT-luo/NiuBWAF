package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRuntimeVersionRoutes(t *testing.T) {
	a := fullTestAPI(t)
	request := operationsRequests(a)
	const list = "/api/runtime-versions"
	post := fmt.Sprintf("%s/%d/rollback", list, a.Proxy.ConfigStatus().Version)
	for _, role := range []string{roleViewer, roleOperator} {
		if request(role, "GET", list, "").Code != 403 || request(role, "POST", post, "").Code != 403 {
			t.Fatal("role", role)
		}
	}
	handler := a.Handler(http.NotFoundHandler())
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", list, nil))
	if w.Code != 401 {
		t.Fatal("anonymous", w.Code)
	}
	r := httptest.NewRequest("POST", post, nil)
	token, _ := a.issueConsoleSession(consoleIdentity{Username: "fixture", Role: roleAdmin})
	r.AddCookie(&http.Cookie{Name: "niub_admin", Value: token})
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("csrf", w.Code)
	}
	w = request(roleAdmin, "GET", list, "")
	var rows []map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rows) != nil || len(rows) == 0 {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, row := range rows {
		if len(row) != 2 || row["version"] == nil || row["published_at"] == nil {
			t.Fatal("unexpected public fields")
		}
	}
	if w = request(roleAdmin, "POST", post, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = request(roleAdmin, "POST", list+"/99999/rollback", ""); w.Code != 404 {
		t.Fatal(w.Code)
	}
}
