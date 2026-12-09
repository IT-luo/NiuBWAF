package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProgramUpdateRetirementStatusRequiresAdmin(t *testing.T) {
	a := fullTestAPI(t)
	var count int64
	calls := 0
	a.ProgramUpdate = a.ProgramUpdateHandler("v1.6.0", true, "", func(context.Context) HotUpgradeStatus {
		calls++
		return HotUpgradeStatus{State: "available", RetiringCount: 2, RetiringLimit: 2, Retiring: []RetiringUpgradeWorker{
			{PID: 101, ElapsedSeconds: 60}, {PID: 102, ElapsedSeconds: 30, OpenConnections: &count},
		}}
	})
	const path = "/api/program-update"
	w := httptest.NewRecorder()
	a.Handler(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code != http.StatusUnauthorized || calls != 0 {
		t.Fatalf("unauthenticated status = %d, calls = %d", w.Code, calls)
	}
	request := operationsRequests(a)
	for _, role := range []string{roleViewer, roleOperator} {
		w = request(role, http.MethodGet, path, "")
		if w.Code != http.StatusForbidden || calls != 0 {
			t.Fatalf("%s status = %d, calls = %d", role, w.Code, calls)
		}
	}
	w = request(roleAdmin, http.MethodGet, path, "")
	var response struct {
		HotUpgrade HotUpgradeStatus `json:"hot_upgrade"`
		CanInstall bool             `json:"can_install"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d, body = %s, err = %v", w.Code, w.Body, err)
	}
	status := response.HotUpgrade
	if !status.AtLimit() || response.CanInstall || calls != 1 || len(status.Retiring) != 2 ||
		status.Retiring[0].OpenConnections != nil || status.Retiring[1].OpenConnections == nil || *status.Retiring[1].OpenConnections != 0 {
		t.Fatalf("unexpected retirement response: %s", w.Body)
	}
}
