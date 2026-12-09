package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/engine"
	"niubwaf/internal/proxy"
	"niubwaf/internal/store"
)

func TestWallboardLocalizesStoredHongKongCity(t *testing.T) {
	entry := store.AttackLog{Country: "HK", City: "Sheung Wan"}
	current := proxy.GeoCity{Country: "HK", City: "Sheung Wan", Latitude: 22.286, Longitude: 114.15}
	got := locateAttackLog(entry, current)
	if got.Country != "HK" || got.City != "香港上环" || got.Lat == nil || got.Lon == nil || *got.Lat != current.Latitude || *got.Lon != current.Longitude {
		t.Fatalf("current location = %+v", got)
	}
	got = locateAttackLog(entry, proxy.GeoCity{Country: "US", City: "Seattle", Latitude: 47.6, Longitude: -122.3})
	if got.Country != "HK" || got.City != "香港上环" || got.Lat == nil || *got.Lat >= 30 {
		t.Fatalf("historical location = %+v", got)
	}
	got = locateAttackLog(entry, proxy.GeoCity{Country: "HK", City: "中国香港"})
	if got.City != "香港上环" {
		t.Fatalf("coarse lookup hid the historical place: %+v", got)
	}
}

func TestWallboardLocalizesStoredOverseasCity(t *testing.T) {
	entry := store.AttackLog{Country: "US", City: "Los Angeles (Downtown Los Angeles)"}
	geo := proxy.GeoCity{Country: "US", Latitude: 34.05, Longitude: -118.24}
	got := locateAttackLog(entry, geo)
	if got.City != "洛杉矶（市中心）" || got.Country != "US" || got.Lat == nil || got.Lon == nil || *got.Lat != geo.Latitude || *got.Lon != geo.Longitude {
		t.Fatalf("unexpected display location: %+v", got)
	}
}

func TestHistoricalAttackLocationKeepsRecordedCountry(t *testing.T) {
	entry := store.AttackLog{Country: "DE"}
	current := proxy.GeoCity{Country: "US", City: "山景城"}
	got := historicalAttackLocation(entry, current)
	if got.Country != "DE" || got.City != "" {
		t.Fatalf("history mixed two countries: %+v", got)
	}
	entry.Country = "us"
	if got := historicalAttackLocation(entry, current); got.City != "山景城" {
		t.Fatalf("history did not fill a matching city: %+v", got)
	}
}

func TestAttackLogResponsesLocalizeStoredCityWithoutRewritingHistory(t *testing.T) {
	dir := t.TempDir()
	attackDir := filepath.Join(dir, "logs", "attack")
	if err := os.MkdirAll(attackDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const ip = "45.138.12.88"
	legacy := store.AttackLog{ID: 1, Ts: "2026-11-29 09:30:29", ClientIP: ip, Country: "HK", City: "Sheung Wan", Domain: "geo.test", Status: 403, Action: "waf"}
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(attackDir, "0000000000000000001.ndjson"), append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	logs, err := store.OpenWithLogStorage(filepath.Join(dir, "city.db"), store.LogStorageFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(logs.Close)
	a := &API{Store: logs, Proxy: &proxy.Proxy{Geo: proxy.NewGeoIP(dir)}}
	for _, path := range []string{"/api/logs?screen=1", "/api/logs?attack_only=1"} {
		t.Run(path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			a.logs(rec, httptest.NewRequest("GET", path, nil))
			var response struct{ List []locatedAttackLog }
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil || rec.Code != 200 || len(response.List) != 1 {
				t.Fatalf("status=%d, response=%+v, err=%v", rec.Code, response, err)
			}
			entry := response.List[0]
			if entry.Country != "HK" || entry.City != "香港上环" || entry.ClientIP != ip {
				t.Fatalf("unexpected display record: %+v", entry)
			}
			if path == "/api/logs?screen=1" {
				if entry.Lat == nil || entry.Lon == nil || *entry.Lat != 22.32 || *entry.Lon != 114.17 {
					t.Fatalf("historical country fallback changed: %+v", entry)
				}
			} else if entry.Lat != nil || entry.Lon != nil {
				t.Fatalf("the standard log response should omit coordinates: %+v", entry)
			}
		})
	}
	export := httptest.NewRecorder()
	a.exportCSV(export, httptest.NewRequest("GET", "/api/logs/export", nil))
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(export.Body.String(), "\uFEFF"))).ReadAll()
	if err != nil || len(rows) != 2 || len(rows[1]) != 15 || rows[1][3] != "中国香港" || rows[1][4] != "香港上环" || rows[1][14] != "HK" {
		t.Fatalf("unexpected CSV location: %v, %v", rows, err)
	}
	stored, _, err := logs.QueryLogs(ip, "", "", 1, 0)
	if err != nil || len(stored) != 1 || stored[0].City != "Sheung Wan" {
		t.Fatalf("stored logs=%+v, err=%v", stored, err)
	}
}

// 真实 xdb 在位时验证读时城市补全：/api/logs 与 /api/top/ips 都应带 city
func TestLogsAndTopIPsCarryCity(t *testing.T) {
	src := filepath.Join("..", "..", "data", "ip2region_v4.xdb")
	if _, err := os.Stat(src); err != nil {
		t.Skip("无真实 ip2region_v4.xdb，跳过")
	}
	dir := t.TempDir()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ip2region_v4.xdb"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "city.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	eng, err := engine.New()
	if err != nil {
		t.Fatal(err)
	}
	// Fixtures use only embedded intelligence, without public network requests.
	intelCtx, cancelIntel := context.WithCancel(context.Background())
	cancelIntel()
	idc := proxy.NewIDCMatcherContext(intelCtx, dir)
	tor := proxy.NewTorListContext(intelCtx, dir)
	t.Cleanup(idc.Close)
	t.Cleanup(tor.Close)
	p := proxy.New(st, eng, proxy.NewGeoIP(dir), idc, tor, "secret")
	t.Cleanup(func() {
		if err := p.FinishBackgroundJobs(t.Context()); err != nil {
			t.Error(err)
		}
	})
	a := New(st, p)

	if err := st.LogAttack(&store.AttackLog{
		SiteID: 1, Domain: "city.test", ClientIP: "112.97.81.30", Country: "CN",
		Method: "GET", URL: "/?id=1' OR '1'='1", Action: "waf", RuleID: 942100,
		Msg: "SQL Injection Attack Detected", Severity: "CRITICAL", Status: 403,
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // 攻击日志异步批量落盘（1s ticker）

	rec := httptest.NewRecorder()
	a.logs(rec, httptest.NewRequest("GET", "/api/logs?size=5", nil))
	if rows, tot, err := st.QueryLogs("", "", "", 5, 0); err != nil || len(rows) != 1 {
		t.Fatalf("直查库应有 1 条: rows=%d total=%d err=%v", len(rows), tot, err)
	}
	var logs struct {
		List []store.AttackLog `json:"list"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &logs); err != nil {
		t.Fatal(err)
	}
	if len(logs.List) != 1 || logs.List[0].City != "深圳市" {
		t.Fatalf("/api/logs 城市补全失败: %+v", logs.List)
	}

	rec = httptest.NewRecorder()
	a.top(rec, httptest.NewRequest("GET", "/api/top/ips", nil), "ips")
	var tops []struct {
		Key   string `json:"key"`
		City  string `json:"city"`
		Count int    `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tops); err != nil {
		t.Fatal(err)
	}
	if len(tops) != 1 || tops[0].Key != "112.97.81.30" || tops[0].City != "深圳市" {
		t.Fatalf("/api/top/ips 城市补全失败: %+v", tops)
	}
}
