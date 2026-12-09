package proxy

import (
	"niubwaf/internal/store"
	"testing"
	"time"
)

func TestFailedPublicationPreservesReputationBan(t *testing.T) {
	p := newSecurityTestProxy(t, store.Site{Domain: "example.test", Upstream: "http://127.0.0.1:8080"}, nil)
	const ip = "192.0.2.10"
	if err := p.Store.UpsertReputation(ip, 50, 1, time.Now().Add(time.Hour).Format(time.DateTime), "test"); err != nil {
		t.Fatal(err)
	}
	p.RefreshBans()
	if err := p.Store.SetSetting("reputation_enabled", "off"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Store.DB.Exec("UPDATE sites SET upstream='invalid'"); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyConfig(); err == nil {
		t.Fatal("invalid configuration published")
	}
	if err := p.computeReputation(true); err != nil {
		t.Fatal(err)
	}
	if !p.IsRepBanned(ip) {
		t.Fatal("unpublished setting cleared active ban")
	}
	if _, err := p.Store.DB.Exec("UPDATE sites SET upstream='http://127.0.0.1:8080'"); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	p.RefreshBans()
	if p.IsRepBanned(ip) {
		t.Fatal("refresh restored ban after disable was published")
	}
}

func TestRuntimePublication(t *testing.T) {
	p := newSecurityTestProxy(t, store.Site{Domain: "example.test", Upstream: "http://127.0.0.1:8080"}, nil)
	before := p.ConfigStatus()
	old := p.sites["example.test"]
	if before.Version == 0 || before.Error != "" {
		t.Fatalf("initial: %+v", before)
	}
	if err := p.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	if p.ConfigStatus().Version != before.Version || p.sites["example.test"] != old {
		t.Fatal("unchanged config rebuilt")
	}
	if _, err := p.Store.DB.Exec("UPDATE sites SET upstream='invalid'"); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyConfig(); err == nil {
		t.Fatal("invalid config accepted")
	}
	failed := p.ConfigStatus()
	if failed.Version != before.Version || failed.Error == "" || p.sites["example.test"] != old {
		t.Fatal("failed publication replaced active state")
	}
	if _, err := p.Store.DB.Exec("UPDATE sites SET upstream='http://127.0.0.1:8081'"); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	after := p.ConfigStatus()
	if after.Version != before.Version+1 || after.Error != "" || p.sites["example.test"] == old {
		t.Fatalf("recovery: %+v", after)
	}
}

func TestPublishedSettingsStayPinned(t *testing.T) {
	p := newSecurityTestProxy(t, store.Site{Domain: "example.test", Upstream: "http://127.0.0.1:8080"}, nil)
	old := p.sites["example.test"]
	if err := p.Store.SetSettings(map[string]string{"body_scan_kb": "64", "block_page": "new"}); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	next := p.sites["example.test"]
	if old.runtimeEngine.ScanLimit() != 16<<10 || old.settings["block_page"] == "new" {
		t.Fatal("in-flight snapshot changed")
	}
	if next.runtimeEngine.ScanLimit() != 64<<10 || next.settings["block_page"] != "new" {
		t.Fatal("new snapshot missing settings")
	}
}
