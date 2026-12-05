package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"niubwaf/internal/store"
)

func TestIPPolicyLookup(t *testing.T) {
	a := fullTestAPI(t)
	request := adminJSONRequests(t, a)
	const privateUpstream = "http://127.0.0.1:1/private-origin"
	active := store.Site{Domain: "active.example.com", Enabled: true, Upstream: privateUpstream}
	disabled := store.Site{Domain: "disabled.example.com", Upstream: privateUpstream}
	for _, site := range []*store.Site{&active, &disabled} {
		if err := a.Store.CreateSite(site); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range []store.IPEntry{
		{Kind: "white", IP: "192.0.2.3"},
		{Kind: "black", IP: "192.0.2.0/24"},
		{Kind: "black", IP: "2001:db8:ffff::/48", ExpiresAt: "2000-01-01 00:00:00"},
	} {
		if err := a.Store.AddIP(entry.Kind, entry.IP, "private list note", entry.ExpiresAt); err != nil {
			t.Fatal(err)
		}
	}
	const future = "2099-01-01 00:00:00"
	for ip, until := range map[string]string{"192.0.2.8": future, "198.51.100.3": future, "198.51.100.4": "2000-01-01 00:00:00"} {
		if err := a.Store.UpsertReputation(ip, 73, 1, until, "private reputation note"); err != nil {
			t.Fatal(err)
		}
	}
	a.Proxy.Reload()
	for _, tt := range []struct {
		name, input, canonical, decision      string
		site                                  *store.Site
		allowlist, blacklist, reputationMatch bool
	}{
		{name: "allowlist precedes overlapping blacklist", input: "192.0.2.3", canonical: "192.0.2.3", site: &active, decision: "allowlist", allowlist: true, blacklist: true},
		{name: "blacklist precedes reputation", input: "192.0.2.8", canonical: "192.0.2.8", site: &active, decision: "blacklist", blacklist: true, reputationMatch: true},
		{name: "active reputation ban", input: "198.51.100.3", canonical: "198.51.100.3", site: &active, decision: "reputation", reputationMatch: true},
		{name: "expired reputation ban", input: "198.51.100.4", canonical: "198.51.100.4", site: &active, decision: "request_rules"},
		{name: "disabled site ignores global restrictions", input: "192.0.2.8", canonical: "192.0.2.8", site: &disabled, decision: "site_disabled", blacklist: true, reputationMatch: true},
		{name: "canonicalizes IPv6 and ignores expired list entries", input: "2001:0DB8:FFFF:0000::1", canonical: "2001:db8:ffff::1", site: &active, decision: "request_rules"},
		{name: "matches IPv4 mapped IP as IPv4", input: "::ffff:192.0.2.3", canonical: "192.0.2.3", site: &active, decision: "allowlist", allowlist: true, blacklist: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := fmt.Sprintf("/api/ip-policy?site_id=%d&ip=%s", tt.site.ID, url.QueryEscape(tt.input))
			res := request(http.MethodGet, path, nil)
			if res.Code != http.StatusOK || res.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status %d, cache %q, body %s", res.Code, res.Header().Get("Cache-Control"), res.Body.String())
			}
			for _, secret := range []string{privateUpstream, "private list note", "private reputation note"} {
				if strings.Contains(res.Body.String(), secret) {
					t.Fatalf("response disclosed %q", secret)
				}
			}
			var body struct {
				IP       string `json:"ip"`
				Decision string `json:"decision"`
				Site     struct {
					ID      int64  `json:"id"`
					Domain  string `json:"domain"`
					Enabled bool   `json:"enabled"`
				} `json:"site"`
				Allowlist  bool `json:"allowlist"`
				Blacklist  bool `json:"blacklist"`
				Reputation struct {
					Active      bool   `json:"active"`
					BannedUntil string `json:"banned_until"`
				} `json:"reputation"`
			}
			if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.IP != tt.canonical || body.Decision != tt.decision || body.Site.ID != tt.site.ID || body.Site.Domain != tt.site.Domain || body.Site.Enabled != tt.site.Enabled ||
				body.Allowlist != tt.allowlist || body.Blacklist != tt.blacklist || body.Reputation.Active != tt.reputationMatch || (body.Reputation.BannedUntil != "") != tt.reputationMatch {
				t.Fatalf("unexpected policy result %s", res.Body.String())
			}
		})
	}
}

func TestIPPolicyLookupRejectsInvalidInputAndRequiresSession(t *testing.T) {
	a := fullTestAPI(t)
	const prefix = "/api/ip-policy"
	unauthenticated := httptest.NewRecorder()
	a.Handler(http.NotFoundHandler()).ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, prefix+"?site_id=1&ip=192.0.2.1", nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated response status = %d", unauthenticated.Code)
	}
	if !permitConsoleRequest(roleViewer, http.MethodGet, prefix) {
		t.Error("a viewer can investigate attack logs and must be able to look up IP policy")
	}
	request := adminJSONRequests(t, a)
	for _, tt := range []struct {
		query  string
		status int
	}{
		{"?ip=192.0.2.1", http.StatusBadRequest},
		{"?site_id=0&ip=192.0.2.1", http.StatusBadRequest},
		{"?site_id=1", http.StatusBadRequest},
		{"?site_id=1&ip=192.0.2.0/24", http.StatusBadRequest},
		{"?site_id=1&ip=192.0.2.1:80", http.StatusBadRequest},
		{"?site_id=1&ip=fe80::1%25eth0", http.StatusBadRequest},
		{"?site_id=1&ip=192.0.2.1&ip=192.0.2.2", http.StatusBadRequest},
		{"?site_id=10000&ip=192.0.2.1", http.StatusNotFound},
	} {
		res := request(http.MethodGet, prefix+tt.query, nil)
		if res.Code != tt.status {
			t.Errorf("%s status = %d, want %d: %s", tt.query, res.Code, tt.status, res.Body.String())
		}
	}
}
