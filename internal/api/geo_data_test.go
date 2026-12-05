package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"niubwaf/internal/geodata"
	"niubwaf/internal/monitor"
)

func TestGeoDataAuditsPartialActivation(t *testing.T) {
	a := fullTestAPI(t)
	a.Inspector = &monitor.Monitor{}
	a.GeoDiscover = func(context.Context) error { return nil }
	a.GeoInstall = func(context.Context, geodata.Selection) (geodata.Selection, error) {
		return geodata.Selection{Version: "2026-12"}, errors.New("XDB download failed")
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/geo-data/update",
		strings.NewReader(`{"version":"2026-12","xdb_version":"not-applied"}`))
	r.Header.Set("Content-Type", "application/json")
	a.updateGeoData(w, r, true)
	logs, err := a.Store.ListAudit(10)
	if w.Code != http.StatusBadGateway || err != nil {
		t.Fatalf("response = %d, audit error = %v", w.Code, err)
	}
	for _, entry := range logs {
		if entry.Action == "热更新 IP 离线库" && entry.Detail == "DB-IP Lite 2026-12" {
			return
		}
	}
	t.Fatal("completed DB-IP activation was not audited")
}
