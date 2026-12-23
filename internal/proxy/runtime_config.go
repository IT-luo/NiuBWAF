package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"maps"
	"net"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"niubwaf/internal/apispec"
	"niubwaf/internal/engine"
	"niubwaf/internal/store"
)

// Version identifies the durable publication served by this worker.
type ConfigStatus struct {
	ProgramVersion string    `json:"program_version,omitempty"`
	Version        uint64    `json:"version"`
	CheckedAt      time.Time `json:"checked_at"`
	PublishedAt    time.Time `json:"published_at"`
	Error          string    `json:"error,omitempty"`
}

func (p *Proxy) ConfigStatus() ConfigStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.publication
}

// Reload retains the callback signature used by maintenance and certificates.
func (p *Proxy) Reload() { _ = p.ApplyConfig() }
func (p *Proxy) ApplyConfig() error {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()
	cfg, err := p.Store.ReadRuntimeConfig()
	stage := "读取代理配置失败"
	if err == nil {
		stage = "校验或构建代理配置失败"
		err = p.publishConfig(cfg, nil)
	}
	if err == nil {
		stage = "读取站点 CC 临时封禁失败"
		err = p.refreshSiteCCBans()
	}
	if err != nil {
		p.mu.Lock()
		p.publication.CheckedAt = time.Now()
		p.publication.Error = stage
		p.mu.Unlock()
		log.Printf("%s: %v", stage, err)
	}
	return err
}

func (p *Proxy) RollbackRuntime(version uint64, user string) error {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()
	return p.Store.RestoreRuntime(version, user, p.publishConfig)
}

func (p *Proxy) EditRuntime(edit func(*store.RuntimeEdit) error) error {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()
	return p.Store.EditRuntime(edit, p.publishConfig)
}

func (p *Proxy) ImportRuntime(pkg *store.ConfigPackage, mode string, expected store.ConfigApplyExpectation) (*store.ConfigImportPreview, error) {
	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()
	return p.Store.ApplyConfigImportWithRuntime(pkg, mode, expected, p.publishConfig)
}

func (p *Proxy) publishConfig(cfg *store.RuntimeConfig, commit func() (store.RuntimeVersion, error)) error {
	// Bans change independently and must refresh even on an unchanged configuration.
	bans := cfg.Bans
	if cfg.Settings["reputation_enabled"] == "off" {
		bans = nil
	}
	cfg.Bans = nil
	record := func() (store.RuntimeVersion, error) {
		if commit != nil {
			return commit()
		}
		return p.Store.RecordRuntime(cfg)
	}
	if reflect.DeepEqual(cfg, p.activeConfig) {
		v := store.RuntimeVersion{Version: p.publication.Version, PublishedAt: p.publication.PublishedAt, ProgramVersion: p.publication.ProgramVersion}
		if commit == nil {
			head, err := p.Store.CurrentRuntimeVersion()
			if err != nil {
				return err
			}
			if head != v.Version {
				v.Version = 0
			}
		}
		if commit != nil || v.Version == 0 {
			var err error
			v, err = record()
			if err != nil {
				return err
			}
		}
		p.mu.Lock()
		p.publication.Version, p.publication.PublishedAt, p.publication.ProgramVersion = v.Version, v.PublishedAt, v.ProgramVersion
		p.dynBlack = bans
		p.publication.CheckedAt = time.Now()
		p.publication.Error = ""
		p.mu.Unlock()
		return nil
	}
	sites, policies, uploadPolicies := cfg.Sites, cfg.Policies, cfg.Uploads
	m := map[string]*cachedSite{}
	excls := cfg.Exclusions
	var globalExcl []engine.Exclusion
	perSite := map[int64][]engine.Exclusion{}
	for _, x := range excls {
		e := engine.Exclusion{RuleID: x.RuleID, URLPrefix: x.URLPrefix, Param: x.Param}
		if x.SiteID == 0 {
			globalExcl = append(globalExcl, e)
		} else {
			perSite[x.SiteID] = append(perSite[x.SiteID], e)
		}
	}
	crs := cfg.Rules
	var globalRules []engine.CompiledRule
	var globalShadowRules []cachedShadowRule
	perSiteRules := map[int64][]engine.CompiledRule{}
	perSiteShadowRules := map[int64][]cachedShadowRule{}
	for _, r := range crs {
		if !r.Enabled {
			continue
		}
		cr, err := engine.CompileRule(engine.RuleDef{
			ID: r.ID, SiteID: r.SiteID, Name: r.Name, Priority: r.Priority,
			Logic: r.Logic, Conditions: r.Conditions, Action: r.Action, ActionParam: r.ActionParam, Shadow: r.Shadow,
		})
		if err != nil {
			return fmt.Errorf("自定义规则 %d(%s) 编译失败: %v", r.ID, r.Name, err)
		}
		if r.Shadow {
			sr := cachedShadowRule{rule: cr, definition: shadowRuleDefinition(r)}
			if r.SiteID == 0 {
				globalShadowRules = append(globalShadowRules, sr)
			} else {
				perSiteShadowRules[r.SiteID] = append(perSiteShadowRules[r.SiteID], sr)
			}
		} else if r.SiteID == 0 {
			globalRules = append(globalRules, cr)
		} else {
			perSiteRules[r.SiteID] = append(perSiteRules[r.SiteID], cr)
		}
	}
	p.mu.RLock()
	limit := p.upstreamLimit
	if p.upstreamTransport == nil {
		limit = DefaultUpstreamConnections
	}
	pools := maps.Clone(p.upstreamPools)
	if pools == nil {
		pools = make(upstreamPools)
	}
	upstreams := newUpstreamBuilder(p.sites, limit, pools)
	upstreams.staticBase = p.Store.StaticSitesDir()
	oldShadow := map[shadowRuleKey]cachedShadowRule{}
	oldShields := map[shadowRuleKey]*shieldRuleVersion{}
	oldCCBans := map[int64]*ccBanPolicy{}
	oldPolicies := map[int64]*cachedSite{}
	oldSites := map[int64]*cachedSite{}
	for _, os := range p.sites {
		oldSites[os.ID] = os
		if os.ccBan != nil {
			oldCCBans[os.ID] = os.ccBan
		}
		if os.apiPolicy != nil {
			oldPolicies[os.ID] = os
		}
		for _, sr := range os.shadowRules {
			oldShadow[shadowRuleKey{siteID: os.ID, ruleID: sr.rule.ID}] = sr
		}
		for id, version := range os.shieldVersions {
			oldShields[shadowRuleKey{siteID: os.ID, ruleID: id}] = version
		}
	}
	p.mu.RUnlock()
	verifyCrawlers := cfg.Settings["bot_verify_crawlers"] == "on"
	refreshCrawlers := false
	botPathLimit, _ := strconv.Atoi(cfg.Settings["bot_path_limit"])
	botPathLimit = max(0, min(128, botPathLimit))
	for _, s := range sites {
		if err := s.CCAutoBan.Validate(s.CCRate); err != nil {
			return fmt.Errorf("站点 %s: %w", s.Domain, err)
		}
		manager, err := upstreams.build(s)
		if err != nil {
			return err
		}
		cs := &cachedSite{Site: s, upstreamManager: manager, verifyCrawlers: verifyCrawlers, botPathLimit: botPathLimit}
		if s.Enabled && (s.CCAutoBan.Mode == "observe" || s.CCAutoBan.Mode == "block") {
			old := oldSites[s.ID]
			if old != nil && old.CCAutoBan == s.CCAutoBan && old.CCRate == s.CCRate && old.CCBurst == s.CCBurst && old.ccBan != nil {
				cs.ccBan = old.ccBan
				delete(oldCCBans, s.ID)
			} else {
				cs.ccBan = &ccBanPolicy{CCAutoBan: s.CCAutoBan, siteID: s.ID, rate: s.CCRate, burst: s.CCBurst}
			}
		}
		if policies := uploadPolicies[s.ID]; len(policies) > 0 {
			cs.uploadPolicies = make(map[uploadRoute]store.UploadPolicy, len(policies))
			for _, policy := range policies {
				cs.uploadPolicies[uploadRoute{method: policy.Method, path: policy.Path}] = policy
			}
		}
		if cs.verifyCrawlers && cs.Enabled && cs.BotMode != "" && cs.BotMode != "off" && p.crawlers != nil {
			refreshCrawlers = true
		}
		if config, ok := policies[s.ID]; ok {
			digest := sha256.Sum256([]byte(config.Document))
			old := oldPolicies[s.ID]
			if old != nil && old.apiDigest == digest && old.apiPolicy.Mode == config.Mode && old.apiPolicy.Prefix == config.Prefix {
				cs.apiPolicy, cs.apiDigest = old.apiPolicy, digest
			} else {
				policy, err := apispec.Compile(context.Background(), config.Mode, config.Prefix, config.Document)
				if err != nil {
					return fmt.Errorf("站点 %s API 契约编译失败: %w", s.Domain, err)
				} else {
					cs.apiPolicy, cs.apiDigest = policy, digest
				}
			}
		}
		cs.excl = append(append([]engine.Exclusion{}, globalExcl...), perSite[s.ID]...)
		rules := append(append([]engine.CompiledRule{}, globalRules...), perSiteRules[s.ID]...)
		sort.SliceStable(rules, func(i, j int) bool {
			if rules[i].Priority != rules[j].Priority {
				return rules[i].Priority < rules[j].Priority
			}
			return rules[i].ID < rules[j].ID
		})
		for _, rule := range rules {
			switch {
			case rule.AutoShield != nil:
				if !s.Enabled {
					continue
				}
				if cs.shieldVersions == nil {
					cs.shieldVersions = make(map[int64]*shieldRuleVersion)
				}
				key := shadowRuleKey{siteID: s.ID, ruleID: rule.ID}
				version := oldShields[key]
				if version != nil && version.policy == *rule.AutoShield {
					delete(oldShields, key)
				} else {
					version = &shieldRuleVersion{policy: *rule.AutoShield}
				}
				cs.shieldVersions[rule.ID] = version
				cs.shieldRules = append(cs.shieldRules, rule)
			case rule.Action == engine.RuleActionRateLimit:
				cs.rateRules = append(cs.rateRules, rule)
			default:
				cs.rules = append(cs.rules, rule)
			}
		}
		shadowRules := append(append([]cachedShadowRule{}, globalShadowRules...), perSiteShadowRules[s.ID]...)
		for _, sr := range shadowRules {
			key := shadowRuleKey{siteID: s.ID, ruleID: sr.rule.ID}
			if old, ok := oldShadow[key]; ok && old.definition == sr.definition {
				sr.stats = old.stats
			} else {
				sr.stats = &shadowRuleStats{since: time.Now()}
			}
			cs.shadowRules = append(cs.shadowRules, sr)
		}
		sort.SliceStable(cs.shadowRules, func(i, j int) bool {
			if cs.shadowRules[i].rule.Priority != cs.shadowRules[j].rule.Priority {
				return cs.shadowRules[i].rule.Priority < cs.shadowRules[j].rule.Priority
			}
			return cs.shadowRules[i].rule.ID < cs.shadowRules[j].rule.ID
		})
		primary := strings.TrimSuffix(strings.ToLower(s.Domain), ".")
		if m[primary] != nil {
			return fmt.Errorf("站点域名重复: %s", primary)
		}
		m[primary] = cs
	}
	aliases := make(map[string]*cachedSite)
	for _, site := range m {
		domains := site.Domains()
		for _, alias := range domains[1:] {
			if m[alias] != nil || aliases[alias] != nil {
				return fmt.Errorf("站点域名重复: %s", alias)
			}
			aliases[alias] = site
		}
	}
	ips := cfg.IPs
	var bn, wn []*net.IPNet
	bi, wi := map[string]bool{}, map[string]bool{}

	for _, e := range ips {

		if strings.Contains(e.IP, "/") {
			_, n, err := net.ParseCIDR(e.IP)
			if err != nil {
				return fmt.Errorf("无效 IP 网段: %w", err)
			}
			if e.Kind == "black" {
				bn = append(bn, n)
			} else {
				wn = append(wn, n)
			}
		} else {
			if e.Kind == "black" {
				bi[e.IP] = true
			} else {
				wi[e.IP] = true
			}
		}
	}
	certs := map[string]*tls.Certificate{}
	for domain, cs := range m {
		if cs.CertPEM == "" && cs.KeyPEM == "" {
			continue
		}
		cert, err := tls.X509KeyPair([]byte(cs.CertPEM), []byte(cs.KeyPEM))
		if err != nil {
			return fmt.Errorf("站点 %s 证书解析失败: %v", domain, err)
		}
		certs[domain] = &cert
		if cs.DomainAliases != "" && cert.Leaf == nil {
			cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				return fmt.Errorf("站点 %s 证书解析失败: %w", domain, err)
			}
		}
		for _, alias := range cs.Domains()[1:] {
			if cert.Leaf.VerifyHostname(alias) != nil {
				return fmt.Errorf("证书未覆盖站点域名 %s", alias)
			}
			certs[alias] = &cert
		}
	}
	managed := cfg.Certificates
	managedCerts := make(map[string]*tls.Certificate, len(managed))
	for _, item := range managed {
		cert, err := tls.X509KeyPair([]byte(item.CertPEM), []byte(item.KeyPEM))
		if err != nil {
			return fmt.Errorf("站点 %s 托管证书解析失败: %v", item.Domain, err)
		}
		if cert.Leaf == nil {
			cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
			if err != nil {
				return fmt.Errorf("站点 %s 托管证书解析失败: %v", item.Domain, err)
			}
		}
		managedCerts[strings.ToLower(item.Domain)] = &cert
		if site := m[strings.ToLower(item.Domain)]; site != nil {
			for _, alias := range site.Domains()[1:] {
				if cert.Leaf.VerifyHostname(alias) != nil {
					return fmt.Errorf("托管证书未覆盖站点域名 %s", alias)
				}
				managedCerts[alias] = &cert
			}
		}
	}
	// Keep compiled variants warm when only site metadata or lists change.
	view := p.activeEngine
	var v store.RuntimeVersion
	prepare := func(candidate *engine.Engine, reused bool) (*engine.Engine, error) {
		for _, site := range m {
			if !site.Enabled || (len(site.excl) == 0 && len(site.uploadPolicies) == 0) {
				continue
			}
			old := oldSites[site.ID]
			if reused && old != nil && old.Enabled && old.WAFMode == site.WAFMode &&
				slices.Equal(old.excl, site.excl) && (len(old.uploadPolicies) != 0 || len(site.uploadPolicies) == 0) {
				continue
			}
			if candidate == p.activeEngine {
				candidate = candidate.ForkRuntime()
			}
			if err := candidate.PrepareExclusions(site.WAFMode, site.excl, len(site.uploadPolicies) != 0); err != nil {
				return nil, fmt.Errorf("站点 %s 豁免或上传引擎构建失败: %w", site.Domain, err)
			}
		}
		return candidate, nil
	}
	if view == nil || cfg.Settings["allowed_content_types"] != p.activeConfig.Settings["allowed_content_types"] || cfg.Settings["body_scan_kb"] != p.activeConfig.Settings["body_scan_kb"] {
		var err error
		view, err = p.Engine.RuntimeSnapshotWithCommit(engine.ParseContentTypes(cfg.Settings["allowed_content_types"]), scanLimit(cfg.Settings["body_scan_kb"]), func(candidate *engine.Engine) error {
			if _, err := prepare(candidate, false); err != nil {
				return err
			}
			v, err = record()
			return err
		})
		if err != nil {
			return fmt.Errorf("应用引擎配置失败: %w", err)
		}
	} else {
		var err error
		view, err = prepare(view, true)
		if err != nil {
			return err
		}
		v, err = record()
		if err != nil {
			return err
		}
	}
	trusted := engine.ParseTrustedProxies(cfg.Settings["trusted_proxies"])
	for _, site := range m {
		site.trusted = trusted
		site.runtimeEngine = view
		site.settings = cfg.Settings
	}
	p.mu.Lock()
	p.upstreamPools = pools
	for _, policy := range oldCCBans {
		policy.retired.Store(true)
	}
	for _, version := range oldShields {
		version.retired.Store(true)
	}
	if len(oldShields) != 0 {
		// Drain retired mutations and free their slots before publishing new snapshots.
		p.Limiter.purgeRetiredShields()
	}
	p.initIngressTraffic(m)
	p.sites, p.blackNet, p.whiteNet, p.blackIP, p.whiteIP = m, bn, wn, bi, wi
	p.siteAliases = aliases
	p.trustedNet = trusted
	p.certs = certs
	p.managedCerts = managedCerts
	p.dynBlack = bans
	p.activeConfig = cfg
	p.activeEngine = view
	p.publication.Version = v.Version
	p.publication.ProgramVersion = v.ProgramVersion
	p.publication.PublishedAt = v.PublishedAt
	p.publication.CheckedAt = time.Now()
	p.publication.Error = ""
	p.pruneDynPools(m)
	p.mu.Unlock()
	if refreshCrawlers {
		p.crawlers.refreshIfDue()
	}
	return nil
}
