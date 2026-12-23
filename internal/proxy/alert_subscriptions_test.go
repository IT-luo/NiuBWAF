package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/background"
	"niubwaf/internal/store"
)

func TestShieldAlertPollDeliversSubscribedSites(t *testing.T) {
	useAlertTestTransport(t, func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	p := newAlertTestProxy(t)
	setAlertSetting(t, p, "alert_routing_mode", store.AlertSubscriptionsMode)
	setAlertSetting(t, p, "alert_enabled", "on")
	setAlertSetting(t, p, "alert_webhook", "https://notify.test/webhook")
	setAlertSetting(t, p, "alert_cooldown", "10")
	p.sites = make(map[string]*cachedSite)
	p.lastShield = make(map[int64]time.Time)
	for i, domain := range []string{"unsubscribed.test", "first.test", "second.test", "cooling.test"} {
		site := store.Site{Name: domain, Domain: domain, Upstream: "http://origin.test", Enabled: true}
		if err := p.Store.CreateSite(&site); err != nil {
			t.Fatal(err)
		}
		p.sites[domain] = &cachedSite{Site: site}
		if i > 0 {
			sub := store.AlertSubscription{SiteID: site.ID, Event: store.AlertAutoShield, Channels: []string{"webhook"}, Enabled: true}
			if err := p.Store.SaveAlertSubscription(&sub); err != nil {
				t.Fatal(err)
			}
		}
	}
	p.RefreshShieldAlertRoutes()
	for _, site := range p.sites {
		p.queueShieldAlert(site.ID, site.Domain, 1)
	}
	p.lastShield[p.sites["second.test"].ID] = time.Now().Add(-20 * time.Second)
	p.lastShield[p.sites["cooling.test"].ID] = time.Now()
	p.checkShieldAlerts(context.Background())

	records, err := p.Store.ListAlertDeliveries(10)
	if err != nil || len(records) != 2 {
		t.Fatalf("expected two subscribed deliveries in one poll, got %+v, %v", records, err)
	}
	delivered := make(map[int64]bool)
	for _, record := range records {
		delivered[record.SiteID] = record.Result == "delivered"
	}
	if !delivered[p.sites["first.test"].ID] || !delivered[p.sites["second.test"].ID] {
		t.Fatalf("wrong sites delivered: %+v", records)
	}
	if _, reserved := p.lastShield[p.sites["unsubscribed.test"].ID]; reserved {
		t.Fatal("unsubscribed site consumed a cooldown")
	}
}

func TestShieldAlertPartialDeliveryMarksRegistryFailure(t *testing.T) {
	useAlertTestTransport(t, func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	p := newAlertTestProxy(t)
	setAlertSetting(t, p, "alert_routing_mode", store.AlertSubscriptionsMode)
	setAlertSetting(t, p, "alert_enabled", "on")
	setAlertSetting(t, p, "alert_webhook", "https://notify.test/webhook")
	setAlertSetting(t, p, "alert_wecom", "invalid")
	site := store.Site{Name: "one", Domain: "one.test", Upstream: "http://origin.test", Enabled: true}
	if err := p.Store.CreateSite(&site); err != nil {
		t.Fatal(err)
	}
	p.sites = map[string]*cachedSite{site.Domain: {Site: site}}
	sub := store.AlertSubscription{Event: store.AlertAutoShield, Channels: []string{"webhook", "wecom"}, Enabled: true}
	if err := p.Store.SaveAlertSubscription(&sub); err != nil {
		t.Fatal(err)
	}
	p.RefreshShieldAlertRoutes()
	p.queueShieldAlert(site.ID, site.Domain, 1)
	var registry background.Registry
	drain := make(chan struct{})
	close(drain)
	p.shieldAlertLoop(registry.Context(t.Context()), drain)
	jobs := registry.Snapshot()
	if len(jobs) != 1 || jobs[0].ErrorKind != "failed" || jobs[0].LastError.IsZero() || !jobs[0].LastSuccess.IsZero() {
		t.Fatalf("unexpected shield task status: %+v", jobs)
	}
	records, err := p.Store.ListAlertDeliveries(10)
	if err != nil || len(records) != 2 || records[0].Result == records[1].Result {
		t.Fatalf("expected mixed delivery outcomes: %+v, %v", records, err)
	}
}

func TestRetiringWorkerDrainsShieldAlerts(t *testing.T) {
	useAlertTestTransport(t, func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	p := newAlertTestProxy(t)
	p.Hub = NewHub()
	setAlertSetting(t, p, "alert_routing_mode", store.AlertSubscriptionsMode)
	setAlertSetting(t, p, "alert_enabled", "on")
	setAlertSetting(t, p, "alert_webhook", "https://notify.test/webhook")
	p.sites = make(map[string]*cachedSite)
	for _, domain := range []string{"before.test", "after.test", "expired.test"} {
		site := store.Site{Name: domain, Domain: domain, Upstream: "http://origin.test", Enabled: true}
		if err := p.Store.CreateSite(&site); err != nil {
			t.Fatal(err)
		}
		p.sites[domain] = &cachedSite{Site: site}
	}
	sub := store.AlertSubscription{Event: store.AlertAutoShield, Channels: []string{"webhook"}, Enabled: true}
	if err := p.Store.SaveAlertSubscription(&sub); err != nil {
		t.Fatal(err)
	}
	p.ResumeBackgroundJobs()
	before, after, expired := p.sites["before.test"], p.sites["after.test"], p.sites["expired.test"]
	p.queueShieldAlert(before.ID, before.Domain, 1)
	p.RetireBackgroundJobs()
	p.queueShieldAlert(after.ID, after.Domain, 2)
	p.deliverShieldAlert(context.Background(), shieldAlert{
		siteID: expired.ID, domain: expired.Domain, queued: time.Now().Add(-shieldAlertMaxAge - time.Second),
	})
	p.FinishBackgroundJobs(context.Background())
	records, err := p.Store.ListAlertDeliveries(10)
	if err != nil || len(records) != 2 {
		t.Fatalf("expected just the two fresh deliveries, got %+v, %v", records, err)
	}
	for _, record := range records {
		if (record.SiteID != before.ID && record.SiteID != after.ID) || record.Result != "delivered" {
			t.Fatalf("unexpected delivery: %+v", record)
		}
	}
}

func TestAlertSubscriptionsMatchSiteAndDeduplicateChannels(t *testing.T) {
	server, requests := newAlertCaptureServer(t, nil)
	p := newAlertTestProxy(t)
	site := store.Site{Name: "App", Domain: "app.test", Upstream: "http://app.test", Enabled: true}
	if err := p.Store.CreateSite(&site); err != nil {
		t.Fatal(err)
	}
	setAlertSetting(t, p, "alert_enabled", "on")
	setAlertSetting(t, p, "alert_routing_mode", "subscriptions")
	setAlertSetting(t, p, "alert_webhook", server.URL+"/webhook")
	setAlertSetting(t, p, "alert_dingtalk", server.URL+"/dingtalk")
	setAlertSetting(t, p, "alert_wecom", server.URL+"/wecom")
	for _, sub := range []store.AlertSubscription{
		{Event: "certificate_expiry", Channels: []string{"webhook"}, Enabled: true},
		{SiteID: site.ID, Event: "certificate_expiry", Channels: []string{"webhook", "dingtalk"}, Enabled: true},
	} {
		if err := p.Store.SaveAlertSubscription(&sub); err != nil {
			t.Fatal(err)
		}
	}
	fields := map[string]any{"key": "cert:site:" + strconv.FormatInt(site.ID, 10), "site_id": site.ID}
	delivered, err := p.Notify(context.Background(), "monitor.certificate_expiry", "cert", fields)
	if err != nil || !delivered {
		t.Fatalf("Notify = (%t, %v), want success", delivered, err)
	}
	for _, want := range []string{"/webhook", "/dingtalk"} {
		if got := nextAlert(t, requests).path; got != want {
			t.Fatalf("sent to %s, want %s", got, want)
		}
	}
	select {
	case request := <-requests:
		t.Fatalf("unexpected delivery %s", request.path)
	default:
	}
	list, err := p.Store.ListAlertDeliveries(10)
	if err != nil || len(list) != 2 || list[0].SiteID != site.ID {
		t.Fatalf("history = (%+v, %v)", list, err)
	}
}

func TestUnsubscribedSitesCannotFillShieldQueue(t *testing.T) {
	p := newAlertTestProxy(t)
	setAlertSetting(t, p, "alert_routing_mode", store.AlertSubscriptionsMode)
	setAlertSetting(t, p, "alert_enabled", "on")
	site := store.Site{Name: "Subscribed", Domain: "subscribed.test", Upstream: "http://origin.test", Enabled: true}
	if err := p.Store.CreateSite(&site); err != nil {
		t.Fatal(err)
	}
	sub := store.AlertSubscription{SiteID: site.ID, Event: store.AlertAutoShield, Channels: []string{"webhook"}, Enabled: true}
	if err := p.Store.SaveAlertSubscription(&sub); err != nil {
		t.Fatal(err)
	}
	p.checkShieldAlerts(context.Background())
	for i := 1; i <= shieldQueueLimit; i++ {
		p.queueShieldAlert(site.ID+int64(i), "unsubscribed.test", 1)
	}
	p.queueShieldAlert(site.ID, site.Domain, 1)
	if _, queued := p.shieldAlerts[site.ID]; !queued {
		t.Fatal("subscribed site's activation never reached the queue")
	}
}

func TestSharedCertificateHistoryUsesTheChannelSite(t *testing.T) {
	p := newAlertTestProxy(t)
	setAlertSetting(t, p, "alert_enabled", "on")
	setAlertSetting(t, p, "alert_routing_mode", store.AlertSubscriptionsMode)
	setAlertSetting(t, p, "alert_webhook", "https://notify.test/webhook")
	var payload struct {
		SiteID  int64   `json:"site_id"`
		SiteIDs []int64 `json:"site_ids"`
	}
	useAlertTestTransport(t, func(r *http.Request) (*http.Response, error) {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	var sites []int64
	for _, domain := range []string{"first.test", "second.test"} {
		site := store.Site{Name: domain, Domain: domain, Upstream: "http://origin.test", Enabled: true}
		if err := p.Store.CreateSite(&site); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Store.DB.Exec(`INSERT INTO managed_certificate_sites(site_id,certificate_id,domain) VALUES(?,12,?)`, site.ID, domain); err != nil {
			t.Fatal(err)
		}
		sites = append(sites, site.ID)
	}
	sub := store.AlertSubscription{SiteID: sites[1], Event: store.AlertCertificateExpiry, Channels: []string{"webhook"}, Enabled: true}
	if err := p.Store.SaveAlertSubscription(&sub); err != nil {
		t.Fatal(err)
	}
	if delivered, err := p.Notify(context.Background(), "monitor.certificate_expiry", "cert", map[string]any{"key": "cert:managed:12"}); !delivered || err != nil {
		t.Fatalf("delivery = %t, %v", delivered, err)
	}
	if history, err := p.Store.ListAlertDeliveries(10); err != nil || len(history) != 1 || history[0].SiteID != sites[1] {
		t.Fatalf("expected channel's subscribed site %d, got %+v, %v", sites[1], history, err)
	}
	if payload.SiteID != sites[1] {
		t.Fatalf("webhook scope = %+v, want site %d", payload, sites[1])
	}
	sub.ID, sub.SiteID = 0, sites[0]
	if err := p.Store.SaveAlertSubscription(&sub); err != nil {
		t.Fatal(err)
	}
	payload.SiteID = 0
	if delivered, err := p.Notify(context.Background(), "monitor.certificate_expiry", "cert", map[string]any{"key": "cert:managed:12"}); !delivered || err != nil {
		t.Fatalf("shared delivery = %t, %v", delivered, err)
	}
	if history, err := p.Store.ListAlertDeliveries(10); err != nil || len(history) != 2 || !slices.Equal(history[0].SiteIDs, sites) {
		t.Fatalf("expected one new result covering sites %v, got %+v, %v", sites, history, err)
	}
	if !slices.Equal(payload.SiteIDs, sites) || payload.SiteID != 0 {
		t.Fatalf("webhook scope = %+v, want sites %v", payload, sites)
	}
}

func TestAlertSpikeCooldownSurvivesRoutingModeChange(t *testing.T) {
	p := newAlertTestProxy(t)
	p.lastAlert = time.Now()
	if p.siteSpikeDue(7, time.Minute) {
		t.Fatal("site alert repeated a recent global alert")
	}
	p.lastAlert = time.Now().Add(-2 * time.Minute)
	if !p.siteSpikeDue(7, time.Minute) {
		t.Fatal("site alert was suppressed after the global cooldown ended")
	}
	if !p.legacyAlertDue(time.Minute) {
		t.Fatal("checking eligibility consumed global cooldown")
	}
	p.lastSubscribedSpike = time.Now()
	if p.legacyAlertDue(time.Minute) {
		t.Fatal("global alert repeated a recent site alert")
	}
}

func TestAttackSpikeQueuesAllSitesInTheSameWindow(t *testing.T) {
	server, requests := newAlertCaptureServer(t, nil)
	p := newAlertTestProxy(t)
	setAlertSetting(t, p, "alert_enabled", "on")
	setAlertSetting(t, p, "alert_routing_mode", "subscriptions")
	setAlertSetting(t, p, "alert_threshold", "1")
	setAlertSetting(t, p, "alert_window", "10")
	setAlertSetting(t, p, "alert_webhook", server.URL)
	sub := store.AlertSubscription{Event: store.AlertAttackSpike, Channels: []string{"webhook"}, Enabled: true}
	if err := p.Store.SaveAlertSubscription(&sub); err != nil {
		t.Fatal(err)
	}
	p.sites = make(map[string]*cachedSite)
	end := time.Now().Truncate(time.Second)
	for _, domain := range []string{"app.test", "api.test"} {
		site := store.Site{Name: domain, Domain: domain, Upstream: "http://origin.test", Enabled: true}
		if err := p.Store.CreateSite(&site); err != nil {
			t.Fatal(err)
		}
		p.sites[domain] = &cachedSite{Site: site}
		if _, err := p.Store.DB.Exec(`INSERT INTO attack_logs(ts,site_id,status) VALUES(?,?,403)`, end.Add(-12*time.Second).Format(time.DateTime), site.ID); err != nil {
			t.Fatal(err)
		}
	}
	notices, err := p.collectAttackSpikes(context.Background(), end.Add(-4*time.Second), end, nil)
	if err != nil || len(notices) != 2 {
		t.Fatalf("expected two queued spikes, got %+v, %v", notices, err)
	}
	for _, notice := range notices {
		p.deliverSpikeAlert(context.Background(), notice)
		if got := nextAlert(t, requests).payload; got["domain"] != notice.domain || got["count"] != float64(1) {
			t.Fatalf("unexpected queued delivery: %+v", got)
		}
	}
}

func TestExpiredAttackSpikeDoesNotSendOrConsumeCooldown(t *testing.T) {
	called := false
	useAlertTestTransport(t, func(*http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	})
	p := newAlertTestProxy(t)
	setAlertSetting(t, p, "alert_enabled", "on")
	setAlertSetting(t, p, "alert_threshold", "1")
	setAlertSetting(t, p, "alert_window", "10")
	setAlertSetting(t, p, "alert_webhook", "https://notify.test/webhook")
	end := time.Now().Truncate(time.Second).Add(-time.Minute)
	if _, err := p.Store.DB.Exec(`INSERT INTO attack_logs(ts,status) VALUES(?,403)`, end.Format(time.DateTime)); err != nil {
		t.Fatal(err)
	}
	notices, err := p.collectAttackSpikes(context.Background(), end.Add(-4*time.Second), end, nil)
	if err != nil || len(notices) != 1 {
		t.Fatalf("expected one spike, got %+v, %v", notices, err)
	}
	p.deliverSpikeAlert(context.Background(), notices[0])
	if called || !p.lastAlert.IsZero() {
		t.Fatal("stale attack spike sent an alert or consumed cooldown")
	}
}

func TestAlertSubscriptionHistoryOnlyRecordsSafeFailureReason(t *testing.T) {
	p := newAlertTestProxy(t)
	setAlertSetting(t, p, "alert_enabled", "on")
	setAlertSetting(t, p, "alert_routing_mode", "subscriptions")
	setAlertSetting(t, p, "alert_webhook", "https://127.0.0.1:1/hook?token=TEST_SECRET")
	sub := store.AlertSubscription{Event: "certificate_expiry", Channels: []string{"webhook"}, Enabled: true}
	if err := p.Store.SaveAlertSubscription(&sub); err != nil {
		t.Fatal(err)
	}
	delivered, err := p.Notify(context.Background(), "monitor.certificate_expiry", "secret=TEST_SECRET", nil)
	if delivered || err == nil || strings.Contains(err.Error(), "TEST_SECRET") {
		t.Fatalf("Notify result exposed a credential or hid a failure")
	}
	list, err := p.Store.ListAlertDeliveries(10)
	if err != nil || len(list) != 1 || list[0].Result != "failed" || list[0].Reason != "request_failed" {
		t.Fatalf("history = (%+v, %v)", list, err)
	}
}
