package api

import (
	"net"
	"net/http"
	"niubwaf/internal/proxy"
	"strings"
)

func (a *API) reputationLookup(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		writeErr(w, 400, "需要 ip 参数")
		return
	}
	intel := a.Proxy.IntelLookup(ip)
	writeJSON(w, map[string]any{
		"ip":                 ip,
		"whitelisted":        a.Proxy.IsWhitelisted(ip),
		"blacklisted":        a.Proxy.IsBlacklisted(ip),
		"banned":             a.Proxy.IsRepBanned(ip),
		"attack_count":       a.Store.IPAttackCount(ip),
		"reputation":         a.Store.GetReputation(ip),
		"geo_country":        intel.Country,
		"country_name":       proxy.CountryDisplayName(intel.Country),
		"region":             intel.Region,
		"region_name":        (proxy.GeoCity{Country: intel.Country, Region: intel.Region}).LocalizedRegion(),
		"city":               intel.City,
		"latitude":           intel.Latitude,
		"longitude":          intel.Longitude,
		"asn":                intel.ASN,
		"asn_org":            intel.ASNOrg,
		"idc":                intel.IDC,
		"tor":                intel.Tor,
		"threat_tags":        intel.ThreatTags,
		"threat_unavailable": intel.ThreatUnavailable, "threat_score": intel.ThreatScore,
		"threat_provider": intel.ThreatProvider,
	})
}

func (a *API) intelTest(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		ip = "8.8.8.8"
	}
	if net.ParseIP(ip) == nil {
		writeErr(w, 400, "ip 参数无效")
		return
	}
	if !a.Proxy.ThreatEnabled() {
		writeJSON(w, map[string]any{"enabled": false, "message": "付费情报未启用（需配置 intel_provider=generic + 密钥 + 地址）"})
		return
	}
	res, err := a.Proxy.ThreatLookup(ip)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, map[string]any{"enabled": true, "ip": ip, "provider": res.Provider, "tags": res.Tags, "score": res.Score})
}
