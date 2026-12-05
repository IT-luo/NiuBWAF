package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestAlertSubscriptionRemovedWithSite(t *testing.T) {
	s := repTestStore(t)
	site := Site{Name: "Site", Domain: "site.test", Upstream: "http://site.test", Enabled: true}
	if err := s.CreateSite(&site); err != nil {
		t.Fatal(err)
	}
	sub := AlertSubscription{SiteID: site.ID, Event: AlertAttackSpike, Channels: []string{"webhook"}, Enabled: true}
	if err := s.SaveAlertSubscription(&sub); err != nil {
		t.Fatal(err)
	}
	duplicate := sub
	duplicate.ID = 0
	if err := s.SaveAlertSubscription(&duplicate); !errors.Is(err, ErrAlertSubscriptionConflict) {
		t.Fatalf("duplicate scope and event error = %v", err)
	}
	sub.Channels = []string{"wecom"}
	if err := s.SaveAlertSubscription(&sub); err != nil {
		t.Fatal(err)
	}
	if list, err := s.ListAlertSubscriptions(); err != nil || !reflect.DeepEqual(list, []AlertSubscription{sub}) {
		t.Fatalf("updated subscription list = (%+v, %v)", list, err)
	}
	if err := s.DeleteSite(site.ID); err != nil {
		t.Fatal(err)
	}
	if list, err := s.ListAlertSubscriptions(); err != nil || len(list) != 0 {
		t.Fatalf("subscriptions for deleted site = (%+v, %v)", list, err)
	}
}

func TestAlertAttackPeaksIncludeBothLogBackends(t *testing.T) {
	s := openFileLogStore(t)
	end := time.Now().Truncate(time.Second)
	now := end.Add(-4 * time.Second).Format(time.DateTime)
	spikeStart := end.Add(-14 * time.Second).Format(time.DateTime)
	old := end.Add(-time.Hour).Format(time.DateTime)
	if _, err := s.DB.Exec(`INSERT INTO attack_logs(ts,site_id,status) VALUES(?,7,403),(?,8,200),(?,8,403)`, spikeStart, now, old); err != nil {
		t.Fatal(err)
	}
	if err := s.flushLogs([]*AttackLog{
		{Ts: now, SiteID: 7, Status: 429},
		{Ts: now, SiteID: 8, Status: 403},
		{Ts: now, SiteID: 8, Status: 200},
		{Ts: old, SiteID: 8, Status: 403},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.AlertAttackPeaks(context.Background(), end.Add(-4*time.Second), end, 10*time.Second, true)
	if err != nil || !reflect.DeepEqual(got, map[int64]int{7: 2, 8: 1}) {
		t.Fatalf("counts by site = (%v, %v)", got, err)
	}
	global, err := s.AlertAttackPeaks(context.Background(), end.Add(-4*time.Second), end, 10*time.Second, false)
	if err != nil || !reflect.DeepEqual(global, map[int64]int{0: 3}) {
		t.Fatalf("global peak = (%v, %v)", global, err)
	}
}

func TestAlertWindowPeakStartsAtFirstCompletedWindow(t *testing.T) {
	firstEnd := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	counts := map[string]int{
		firstEnd.Add(-11 * time.Second).Format(time.DateTime): 8,
		firstEnd.Add(-10 * time.Second).Format(time.DateTime): 2,
		firstEnd.Add(-5 * time.Second).Format(time.DateTime):  3,
	}
	if got := alertWindowPeak(counts, firstEnd, 10*time.Second); got != 5 {
		t.Fatalf("peak = %d, want 5", got)
	}
}

func TestSiteAttackAlertsReadAppendsWhileDashboardSummaryIsBusy(t *testing.T) {
	s := openFileLogStore(t)
	end := time.Now().Truncate(time.Second)
	stamp := end.Format(time.DateTime)
	entry := &AttackLog{Ts: stamp, SiteID: 7, Status: 403}
	if err := s.flushLogs([]*AttackLog{entry}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.AlertAttackPeaks(context.Background(), end, end, 10*time.Second, true); err != nil || got[7] != 1 {
		t.Fatalf("initial peak = %v, %v", got, err)
	}
	if err := s.flushLogs([]*AttackLog{entry}); err != nil {
		t.Fatal(err)
	}
	s.files.summaryMu.Lock()
	defer s.files.summaryMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan int, 1)
	go func() {
		got, _ := s.AlertAttackPeaks(ctx, end, end, 10*time.Second, true)
		done <- got[7]
	}()
	select {
	case got := <-done:
		if got != 2 {
			t.Fatalf("peak after append = %d, want 2", got)
		}
	case <-ctx.Done():
		t.Fatal("site alert index waited on the dashboard summary lock")
	}
}

func TestAlertDeliveryHistoryPrunesOlderResults(t *testing.T) {
	s := repTestStore(t)
	if _, err := s.DB.Exec(`WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n < ?)
		INSERT INTO alert_deliveries(site_id,event,channel,result,reason,time)
		SELECT 0,'test','webhook','delivered','','2000-01-01' FROM ids`, alertDeliveryLimit); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordAlertDelivery(AlertDelivery{Event: AlertAttackSpike, Channel: "webhook", Reason: "secret=https://example.invalid/token"}); err != nil {
		t.Fatal(err)
	}
	var count, minID int
	if err := s.DB.QueryRow(`SELECT count(*),min(id) FROM alert_deliveries`).Scan(&count, &minID); err != nil || count != alertDeliveryLimit || minID != 2 {
		t.Fatalf("history count=%d, oldest ID=%d, error=%v", count, minID, err)
	}
	list, err := s.ListAlertDeliveries(1)
	if err != nil || len(list) != 1 || list[0].Reason != "request_failed" {
		t.Fatalf("latest history = (%+v, %v)", list, err)
	}
}
