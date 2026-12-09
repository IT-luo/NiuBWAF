package proxy

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestDROPMatchAndEvent(t *testing.T) {
	ranges := map[netip.Prefix]bool{}
	if err := readDROPRanges(strings.NewReader(`{"cidr":"203.0.113.0/24"}
{"cidr":"203.0.113.0/26"}
{"timestamp":1700000000}`), 32, ranges); err != nil {
		t.Fatal(err)
	}
	if err := readDROPRanges(strings.NewReader(`{"cidr":"2001:db8::/32"}`), 128, ranges); err != nil {
		t.Fatal(err)
	}
	p := &Proxy{DROP: &DROPFeed{}, Hub: NewHub()}
	p.DROP.snapshot.Store(&dropSnapshot{ranges: ranges, updated: time.Now()})
	if hit := p.ExternalBlocklistMatch("::ffff:203.0.113.24"); hit == nil || hit.Prefix != "203.0.113.0/26" {
		t.Fatalf("match: %+v", hit)
	}
	if p.ExternalBlocklistMatch("2001:db8::5") == nil || p.ExternalBlocklistMatch("198.51.100.10") != nil {
		t.Fatal("unexpected match")
	}
	ch := p.Hub.Subscribe()
	defer p.Hub.Unsubscribe(ch)
	p.emitDROP("203.0.113.24", "example.test", "req", "allowed", 200)
	select {
	case data := <-ch:
		var event map[string]any
		if err := json.Unmarshal(data, &event); err != nil || event["type"] != "external_intel" || event["action"] != "allowed" {
			t.Fatalf("event %s", data)
		}
	case <-time.After(time.Second):
		t.Fatal("missing live event")
	}
}

func TestDROPRejectsInvalidFeeds(t *testing.T) {
	for _, input := range []string{"", `{"cidr":"0.0.0.0/0"}`, `{"cidr":"2001:db8::/32"}`, `{"cidr":"invalid"}`} {
		if err := readDROPRanges(strings.NewReader(input), 32, map[netip.Prefix]bool{}); err == nil {
			t.Fatalf("accepted %q", input)
		}
	}
}
