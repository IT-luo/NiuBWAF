package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestSiteStatsIncludesIdleSitesAndPreviousMinuteAcrossMidnight(t *testing.T) {
	t.Setenv("NIUBWAF_ADMIN_PASSWORD", "TestingOnly9")
	s, err := Open(filepath.Join(t.TempDir(), "waf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	active := Site{Name: "Active", Domain: "api.example.com", Upstream: "http://127.0.0.1:1", Enabled: true}
	idle := Site{Name: "Idle", Domain: "idle.example.com", Upstream: "http://127.0.0.1:1"}
	for _, site := range []*Site{&active, &idle} {
		if err := s.CreateSite(site); err != nil {
			t.Fatal(err)
		}
	}
	const minute = "2006-01-02 15:04"
	now := time.Date(2026, time.November, 29, 0, 0, 10, 0, time.Local)
	if err := s.flushTraffic(map[trafficKey]trafficVal{
		{now.Add(-time.Minute).Format(minute), active.ID}: {reqs: 120, blocks: 3},
		{now.Format(minute), active.ID}:                   {reqs: 7, blocks: 2},
		{now.Format(minute), idle.ID + 1}:                 {reqs: 99, blocks: 10},
	}); err != nil {
		t.Fatal(err)
	}
	stats, err := s.siteStatsAt(context.Background(), now)
	if err != nil || len(stats) != 2 {
		t.Fatalf("site stats = %+v, err = %v", stats, err)
	}
	if got := stats[0]; got.Domain != active.Domain || !got.Enabled || got.TodayReqs != 7 || got.TodayBlocks != 2 || got.PreviousMinuteQPS != 2 {
		t.Fatalf("active site stats = %+v", got)
	}
	if got := stats[1]; got.Domain != idle.Domain || got.Enabled || got.TodayReqs != 0 || got.TodayBlocks != 0 || got.PreviousMinuteQPS != 0 {
		t.Fatalf("idle site stats = %+v", got)
	}
}
