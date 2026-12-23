package proxy

import (
	"strings"
	"time"
)

type IPPolicySnapshot struct {
	IP         string             `json:"ip"`
	Site       ipPolicySite       `json:"site"`
	Decision   string             `json:"decision"`
	Allowlist  bool               `json:"allowlist"`
	Blacklist  bool               `json:"blacklist"`
	Reputation ipPolicyReputation `json:"reputation"`
	Geo        ipPolicyGeo        `json:"geo"`
}

type ipPolicySite struct {
	ID      int64  `json:"id"`
	Domain  string `json:"domain"`
	Enabled bool   `json:"enabled"`
}

type ipPolicyReputation struct {
	Enabled     bool       `json:"enabled"`
	Active      bool       `json:"active"`
	BannedUntil *time.Time `json:"banned_until,omitempty"`
}

type ipPolicyGeo struct {
	Mode        string `json:"mode"`
	Country     string `json:"country,omitempty"`
	CountryName string `json:"country_name,omitempty"`
	Blocked     bool   `json:"blocked"`
}

// LookupIPPolicy reads the same active IP lists and reputation bans as the
// proxy. The decision covers the IP policy stage of a regular site request.
func (p *Proxy) LookupIPPolicy(siteID int64, domain, ip string) (IPPolicySnapshot, bool) {
	p.mu.RLock()
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	site := p.sites[domain]
	if site == nil {
		site = p.siteAliases[domain]
	}
	if site == nil || site.ID != siteID {
		p.mu.RUnlock()
		return IPPolicySnapshot{}, false
	}
	result := IPPolicySnapshot{
		IP:        ip,
		Site:      ipPolicySite{ID: site.ID, Domain: site.Domain, Enabled: site.Enabled},
		Allowlist: p.matchIP(ip, p.whiteNet, p.whiteIP),
		Blacklist: p.matchIP(ip, p.blackNet, p.blackIP),
	}
	banUntil := p.dynBlack[ip]
	result.Reputation.Active = banUntil > time.Now().Unix()
	p.mu.RUnlock()

	if result.Reputation.Active {
		until := time.Unix(banUntil, 0).UTC()
		result.Reputation.BannedUntil = &until
	}
	result.Reputation.Enabled = site.settings["reputation_enabled"] != "off"
	result.Geo.Mode = site.settings["geoip_mode"]
	if result.Geo.Mode == "" {
		result.Geo.Mode = "off"
	}
	result.Geo.Country = p.Geo.Country(ip)
	result.Geo.CountryName = CountryDisplayName(result.Geo.Country)
	result.Geo.Blocked = !p.Geo.Check(ip, result.Geo.Mode, site.settings["geoip_countries"])

	// Follow the IP checks in ServeHTTP. Request rules and forwarding are
	// evaluated later with the actual request and upstream context.
	switch {
	case !result.Site.Enabled:
		result.Decision = "site_disabled"
	case result.Allowlist:
		result.Decision = "allowlist"
	case result.Blacklist:
		result.Decision = "blacklist"
	case result.Reputation.Enabled && result.Reputation.Active:
		result.Decision = "reputation"
	case result.Geo.Blocked:
		result.Decision = "geo"
	default:
		result.Decision = "request_rules"
	}
	return result, true
}
