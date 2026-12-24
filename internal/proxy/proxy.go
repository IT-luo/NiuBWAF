package proxy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"runtime"

	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"niubwaf/internal/apispec"
	"niubwaf/internal/background"
	"niubwaf/internal/engine"
	"niubwaf/internal/metrics"
	"niubwaf/internal/store"
)

type cachedSite struct {
	ccBan         *ccBanPolicy
	runtimeEngine *engine.Engine
	trusted       []*net.IPNet
	settings      map[string]string
	store.Site
	upstreamManager
	excl           []engine.Exclusion
	rules          []engine.CompiledRule
	rateRules      []engine.CompiledRule
	shieldRules    []engine.CompiledRule
	shieldVersions map[int64]*shieldRuleVersion
	shadowRules    []cachedShadowRule
	apiPolicy      *apispec.Policy
	apiDigest      [sha256.Size]byte
	uploadPolicies map[uploadRoute]store.UploadPolicy
	verifyCrawlers bool
	botPathLimit   int
	ingressSeen    *atomic.Int64
}

type Hub struct {
	mu         sync.Mutex
	subs       map[chan []byte]struct{}
	relay      *hubRelayPeer
	ratePaused bool
}

func NewHub() *Hub { return &Hub{subs: map[chan []byte]struct{}{}} }

func (h *Hub) Subscribe() chan []byte {
	ch := make(chan []byte, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *Hub) Unsubscribe(ch chan []byte) {
	h.mu.Lock()
	delete(h.subs, ch)
	h.mu.Unlock()
}

func (h *Hub) Broadcast(v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ratePaused {
		if event, ok := v.(map[string]any); ok && event["type"] == "qps" {
			return
		}
	}
	h.broadcastLocked(data)
	if h.relay != nil {
		h.relay.enqueue(data)
	}
}

func (h *Hub) broadcastLocked(data []byte) {
	for ch := range h.subs {
		select {
		case ch <- data:
		default:
		}
	}
}

type Proxy struct {
	DROP              *DROPFeed
	healthCursor      atomic.Uint64
	Tasks             *background.Registry
	Store             *store.Store
	Engine            *engine.Engine
	Geo               *GeoIP
	IDC               *IDCMatcher
	Tor               *TorList
	Limiter           *Limiter
	Cap               *Captcha
	Hub               *Hub
	Ana               *Analytics
	threat            *ThreatIntel
	crawlers          *crawlerVerifier
	botPaths          botPathTracker
	upstreamLimit     int
	upstreamPools     upstreamPools
	upstreamTransport *http.Transport
	uploadBudget      uploadBudget
	inspectionBytes   atomic.Int64
	largeScans        largeScanQueue
	responseBytes     atomic.Int64
	siteAuthInFlight  atomic.Int32
	diagnostics       diagnosticCache
	ingress           ingressVerifier
	// HTTPSAddr 提供 HTTP→HTTPS 跳转使用的对外端口。
	HTTPSAddr string
	HTTPAddr  string

	activeConfig *store.RuntimeConfig
	activeEngine *engine.Engine
	publication  ConfigStatus
	reloadMu     sync.Mutex
	mu           sync.RWMutex
	sites        map[string]*cachedSite
	siteAliases  map[string]*cachedSite
	blackNet     []*net.IPNet
	whiteNet     []*net.IPNet
	trustedNet   []*net.IPNet // 可信代理网段：仅这些对端追加的 XFF 才被采信
	blackIP      map[string]bool
	whiteIP      map[string]bool
	dynBlack     map[string]int64 // IP 信誉自动封禁：ip → unix 到期秒
	certs        map[string]*tls.Certificate
	managedCerts map[string]*tls.Certificate
	defaultCert  *tls.Certificate

	dynSecret []byte
	dynMu     sync.Mutex
	dynPools  map[int64]*dynNoncePool

	lastRepLogID atomic.Int64 // 上次信誉聚合时的最大攻击日志 ID，用于空闲跳过
	repIdle      atomic.Int32 // 连续空闲周期计数

	alertMu             sync.Mutex
	lastAlert           time.Time
	lastSubscribedSpike time.Time
	lastSiteSpike       map[int64]time.Time
	shieldAlerts        map[int64]shieldAlert
	shieldAlertDropped  uint64
	shieldRoutesMu      sync.Mutex
	shieldAlertSites    map[int64]bool
	lastShield          map[int64]time.Time

	backgroundMu   sync.Mutex
	stopWorker     context.CancelFunc
	workerJobs     sync.WaitGroup
	activeJobs     sync.WaitGroup
	stopBackground context.CancelFunc
	drainShield    chan struct{}
	shieldDone     chan struct{}
	cancelShield   context.CancelFunc
}

func New(st *store.Store, eng *engine.Engine, geo *GeoIP, idc *IDCMatcher, tor *TorList, secret string) *Proxy {
	return NewWithUpstreamLimit(st, eng, geo, idc, tor, secret, DefaultUpstreamConnections)
}

func NewWithUpstreamLimit(st *store.Store, eng *engine.Engine, geo *GeoIP, idc *IDCMatcher, tor *TorList, secret string, limit int) *Proxy {
	p := NewWithPausedBackgroundJobs(st, eng, geo, idc, tor, secret, limit)
	p.ResumeBackgroundJobs()
	return p
}

// NewWithPausedBackgroundJobs initializes a worker without running global
// reputation calculations or alerts before that worker is active.
func NewWithPausedBackgroundJobs(st *store.Store, eng *engine.Engine, geo *GeoIP, idc *IDCMatcher, tor *TorList, secret string, limit int) *Proxy {
	return NewPausedWithTasks(st, eng, geo, idc, tor, secret, limit, new(background.Registry))
}

func NewPausedWithTasks(st *store.Store, eng *engine.Engine, geo *GeoIP, idc *IDCMatcher, tor *TorList, secret string, limit int, tasks *background.Registry) *Proxy {
	if limit < 0 {
		limit = DefaultUpstreamConnections
	}
	p := &Proxy{
		Tasks: tasks,
		Store: st, Engine: eng, Geo: geo, IDC: idc, Tor: tor,
		Limiter: NewLimiter(), Cap: NewCaptcha(secret), Hub: NewHub(),
		Ana:       NewAnalytics(st, geo),
		dynSecret: []byte(secret), threat: NewThreatIntel(st), crawlers: newCrawlerVerifier(),
		upstreamLimit: limit, upstreamTransport: newUpstreamTransport(limit),
	}
	p.Hub.pauseRateFeed(true)
	p.Reload()
	p.RefreshShieldAlertRoutes()
	ctx, cancel := context.WithCancel(context.Background())
	p.stopWorker = cancel
	start := func(name string, interval time.Duration, run func() error) {
		t := background.Open(p.Tasks.Context(ctx), name)
		p.workerJobs.Go(func() {
			defer t.Close()
			periodically(ctx, interval, func() { t.Begin(); t.End(ctx, run()) })
		})
	}
	start("proxy.reload", 30*time.Second, p.ApplyConfig)
	start("proxy.cc-bans", ccBanSyncInterval, p.refreshSiteCCBans)
	start("proxy.qps", time.Second, func() error { p.broadcastQPS(); return nil })
	start("proxy.analytics", time.Minute, p.Ana.Persist)
	start("proxy.limiter", 5*time.Minute, func() error {
		p.Limiter.gc()
		return p.Store.PruneSiteCCBans(time.Now())
	})
	start("proxy.health", 5*time.Second, func() error { p.refreshHealth(ctx); return nil })
	return p
}

// ResumeBackgroundJobs schedules the recurring operations owned by the active
// worker. Reloads, health checks and request handling run in every worker.
func (p *Proxy) ResumeBackgroundJobs() {
	p.backgroundMu.Lock()
	defer p.backgroundMu.Unlock()
	if p.stopBackground != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.stopBackground = cancel
	ctx = p.Tasks.Context(ctx)
	p.Hub.pauseRateFeed(false)
	p.RefreshShieldAlertRoutes()
	p.activeJobs.Go(func() { p.reputationLoop(ctx) })
	p.activeJobs.Go(func() { p.alertLoop(ctx) })
	if p.shieldDone == nil {
		shieldCtx, cancelShield := context.WithCancel(context.Background())
		shieldCtx = p.Tasks.Context(shieldCtx)
		drain, done := make(chan struct{}), make(chan struct{})
		p.drainShield, p.shieldDone, p.cancelShield = drain, done, cancelShield
		go func() {
			defer close(done)
			p.shieldAlertLoop(shieldCtx, drain)
		}()
	}
}

// RetireBackgroundJobs stops active-worker jobs while letting this worker
// deliver shield activations from its existing proxy connections.
func (p *Proxy) RetireBackgroundJobs() {
	p.backgroundMu.Lock()
	defer p.backgroundMu.Unlock()
	p.stopActiveJobs()
}

// PauseBackgroundJobs cancels background delivery immediately.
func (p *Proxy) PauseBackgroundJobs() {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.backgroundMu.Lock()
	defer p.backgroundMu.Unlock()
	p.stopActiveJobs()
	p.finishShield(ctx)
}

// FinishBackgroundJobs drains this worker's final shield batch before its store
// closes. Process shutdown can cancel pending delivery through ctx.
func (p *Proxy) FinishBackgroundJobs(ctx context.Context) error {
	p.backgroundMu.Lock()
	defer p.backgroundMu.Unlock()
	if p.stopWorker != nil {
		p.stopWorker()
	}
	p.stopActiveJobs()
	p.finishShield(ctx)
	p.workerJobs.Wait()
	if p.Ana != nil {
		return p.Ana.Persist()
	}
	return nil
}

func (p *Proxy) finishShield(ctx context.Context) {
	if p.shieldDone == nil {
		return
	}
	if ctx.Err() != nil {
		p.cancelShield()
	}
	stop := context.AfterFunc(ctx, p.cancelShield)
	close(p.drainShield)
	<-p.shieldDone
	stop()
	p.cancelShield()
	p.drainShield, p.shieldDone, p.cancelShield = nil, nil, nil
}

func (p *Proxy) stopActiveJobs() {
	if p.stopBackground != nil {
		p.stopBackground()
		p.activeJobs.Wait()
		p.stopBackground = nil
	}
}

const healthCheckUserAgent = "NiuBWAF-HealthCheck/1.0"

func periodically(ctx context.Context, interval time.Duration, run func()) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if ctx.Err() == nil {
				run()
			}
		}
	}
}

func (p *Proxy) refreshHealth(ctx context.Context) {
	round, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ups := p.checkUpstreams(round)
	if ctx.Err() == nil {
		metrics.Default.SetUpstreams(ups)
	}
}

const healthProbeWorkers = 8

func (p *Proxy) checkUpstreams(ctx context.Context) []metrics.UpstreamSample {
	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	p.mu.RLock()
	type job struct {
		domain string
		target *upstreamTarget
	}
	var jobs []job
	for _, site := range p.sites {
		if site.Enabled {
			for _, target := range site.targets {
				jobs = append(jobs, job{site.Domain, target})
			}
		}
	}
	p.mu.RUnlock()
	sort.SliceStable(jobs, func(i, j int) bool {
		if jobs[i].domain != jobs[j].domain {
			return jobs[i].domain < jobs[j].domain
		}
		return jobs[i].target.u.String() < jobs[j].target.u.String()
	})
	start := 0
	if len(jobs) > 0 {
		start = int(p.healthCursor.Load() % uint64(len(jobs)))
	}
	dispatched := uint64(0)
	indices := make(chan int)
	var workers sync.WaitGroup
	for range min(healthProbeWorkers, len(jobs)) {
		workers.Go(func() {
			for i := range indices {
				if ctx.Err() != nil {
					return
				}
				j := jobs[i]
				j.target.probe(ctx, client)
			}
		})
	}
dispatch:
	for i := range jobs {
		select {
		case <-ctx.Done():
			break dispatch
		case indices <- (start + i) % len(jobs):
			dispatched++
		}
	}
	close(indices)
	workers.Wait()
	p.healthCursor.Add(dispatched)
	if ctx.Err() == context.Canceled {
		return nil
	}
	ups := make([]metrics.UpstreamSample, 0, len(jobs))
	for _, j := range jobs {
		status := j.target.healthStatus()
		if status.CheckedAt != nil {
			ups = append(ups, metrics.UpstreamSample{Site: j.domain, URL: status.URL, Up: status.Up, CheckedAt: *status.CheckedAt})
		}
	}
	return ups
}

func probeUpstream(ctx context.Context, client *http.Client, target, host string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Host = host
	req.Header.Set("User-Agent", healthCheckUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	// Redirects (without following them) and 4xx such as authentication or
	// a missing root route still establish reachability. 5xx indicates failure.
	if resp.StatusCode/100 == 5 {
		return fmt.Errorf("upstream probe returned HTTP %d", resp.StatusCode)
	}
	return nil
}

type TargetStatus struct {
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	URL       string     `json:"url"`
	Up        bool       `json:"up"`
}

type UpstreamStatus struct {
	SiteID  int64          `json:"site_id"`
	Domain  string         `json:"domain"`
	Targets []TargetStatus `json:"targets"`
}

func (p *Proxy) UpstreamHealth() []UpstreamStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := []UpstreamStatus{}
	for _, s := range p.sites {
		st := UpstreamStatus{SiteID: s.ID, Domain: s.Domain, Targets: s.status()}
		out = append(out, st)
	}
	return out
}

func (p *Proxy) SetDefaultCert(certPEM, keyPEM []byte) error {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.defaultCert = &cert
	p.mu.Unlock()
	return nil
}

func (p *Proxy) HasCerts() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.defaultCert != nil || len(p.certs) > 0
}

func (p *Proxy) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
			p.mu.RLock()
			cert := p.certs[name]
			managed := p.managedCerts[name]
			def := p.defaultCert
			p.mu.RUnlock()
			if managed != nil {
				now := time.Now()
				if !now.Before(managed.Leaf.NotBefore) && now.Before(managed.Leaf.NotAfter) {
					return managed, nil
				}
			}
			if cert != nil {
				return cert, nil
			}
			if def != nil {
				return def, nil
			}
			return nil, fmt.Errorf("站点 %s 未配置证书", hello.ServerName)
		},
	}
}

func (p *Proxy) matchIP(ip string, nets []*net.IPNet, exact map[string]bool) bool {
	if exact[ip] {
		return true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

func stripPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

func httpsRedirectHost(host, listenAddr string) string {
	_, service, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return ""
	}
	port, err := net.LookupPort("tcp", service)
	if err != nil || port == 0 {
		return ""
	}
	// Use the request host and only the port from the listener configuration.
	target := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
	return strings.TrimSuffix(target, ":443")
}

const publicServerName = "NiuBWAF"

func (p *Proxy) engineFor(site *cachedSite) *engine.Engine {
	if site.runtimeEngine != nil {
		return site.runtimeEngine
	}
	return p.Engine
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", publicServerName)
	if r.Method == http.MethodConnect {
		http.Error(w, "CONNECT is not supported", http.StatusMethodNotAllowed)
		return
	}
	host := strings.TrimSuffix(strings.ToLower(stripPort(r.Host)), ".")

	p.mu.RLock()
	trusted := p.trustedNet
	ip := engine.ClientIP(r, trusted)
	site := p.sites[host]
	if site == nil {
		site = p.siteAliases[host]
	}
	black := p.matchIP(ip, p.blackNet, p.blackIP)
	white := p.matchIP(ip, p.whiteNet, p.whiteIP)
	repBanned := p.dynBlack[ip] > time.Now().Unix()
	p.mu.RUnlock()

	start := time.Now()
	metricSite, metricBlocked := "", false
	var escapedPath string
	var sw *statusWriter
	defer func() {
		if sw != nil && sw.diagnostic.Module == "resp" && sw.diagnostic.Outcome == "blocked" {
			metricBlocked = true
		}
		metrics.Default.ObserveDuration(time.Since(start).Seconds())
		if metricSite != "" {
			result := "allowed"
			if metricBlocked {
				result = "blocked"
			}
			metrics.Default.IncRequest(metricSite, result)
		}
		if sw != nil {
			sw.diagnostic.complete(sw.code)
			p.emitDROP(ip, site.Domain, sw.diagnostic.ReqID, sw.diagnostic.Outcome, sw.code)
			p.diagnostics.record(sw.diagnostic)
			refHost, refPage := externalReferer(r.Referer(), metricSite)
			p.Ana.Record(ReqStat{
				IP: ip, Host: metricSite, Path: truncStr(r.URL.Path, pathMaxLen), Page: visitedPage(usesTLS(r, site.trusted), metricSite, escapedPath),
				UA: r.Header.Get("User-Agent"), Referer: refHost, RefererPage: refPage,
				Status: sw.code, Blocked: metricBlocked,
			})
		}
	}()

	if r.URL.Path == "/__niubwaf/captcha" && r.Method == http.MethodPost {
		p.Cap.Verify(w, r, ip)
		return
	}

	metricSite = "unknown"
	reqID := newRequestID()
	escapedPath = r.URL.EscapedPath()
	w.Header().Set(requestDiagnosticHeader, reqID)
	if site == nil {
		metricBlocked = true
		d := RequestDiagnostic{ReqID: reqID, TS: start, Method: diagnosticMethod(r.Method), Path: escapedPath, Status: http.StatusNotFound}
		d.setWAFDecision("rejected", "未找到该域名对应的防护站点", "routing", 0)
		p.diagnostics.record(d)
		WriteBlock(w, http.StatusNotFound, RenderBlockPage("", map[string]string{
			"REQ_ID": reqID, "REASON": d.Reason,
			"CLIENT_IP": ip, "DOMAIN": host, "TIME": nowStr(),
		}))
		return
	}
	metricSite = host
	site.noteIngressTraffic(start, r)
	sw = &statusWriter{ResponseWriter: w, diagnostic: RequestDiagnostic{
		ReqID: reqID, TS: start, Domain: site.Domain, Method: diagnosticMethod(r.Method),
		Path: escapedPath,
	}}
	w = sw

	if len(r.Header.Values(ingressVerificationHeader)) != 0 {
		if probe := p.claimIngressProbe(r, site, ip, reqID, white); probe != nil {
			r = probe.attach(r)
			defer func() { probe.finish(sw.code) }()
			if probe.block {
				sw.diagnostic.setWAFDecision("blocked", "接入验收测试拦截", "ingress_verification", 0)
				writeIngressBlock(w, reqID, ip, host)
				return
			}
		}
	}

	if site.Enabled && site.HTTPRedirect && p.HTTPSAddr != "" && !usesTLS(r, site.trusted) {
		if target := httpsRedirectHost(host, p.HTTPSAddr); target != "" {
			sw.diagnostic.setWAFDecision("redirected", "站点配置将 HTTP 重定向至 HTTPS", "routing", 0)
			p.Store.AddTraffic(site.ID, false, 0)
			http.Redirect(w, r, "https://"+target+r.URL.RequestURI(), http.StatusMovedPermanently)
			return
		}
	}

	block := func(status int, action, reason string, ruleID int) {
		metricBlocked = true
		sw.diagnostic.setWAFDecision("blocked", DiagnosticRuleReason(action, status), action, ruleID)
		sw.diagnostic.SetAttackDescription(action, ruleID, reason)
		if status == http.StatusRequestEntityTooLarge && ruleID == 0 {
			sw.diagnostic.Reason = reason
		}
		p.logAttack(site, ip, r, action, reason, ruleID, status, reqID)
		if action == "waf" || action == "semantic" {
			reason = AttackDescription(action, ruleID, reason)
		}
		WriteBlock(w, status, RenderBlockPage(site.settings["block_page"], map[string]string{
			"REQ_ID": reqID, "REASON": reason, "CLIENT_IP": ip,
			"DOMAIN": host, "TIME": nowStr(), "RULE_ID": fmt.Sprintf("%d", ruleID),
		}))
		p.Store.AddTraffic(site.ID, true, 0)
	}
	logEvent := func(outcome, action, msg string, ruleID, status int) {
		if outcome == "observed" {
			sw.diagnostic.observe(action, ruleID)
		} else {
			sw.diagnostic.setWAFDecision(outcome, DiagnosticRuleReason(action, status), action, ruleID)
		}
		p.logAttack(site, ip, r, action, msg, ruleID, status, reqID)
	}

	if !site.Enabled || white {
		p.forward(w, r, site, ip, reqID, site.Enabled)
		return
	}
	if black {
		block(http.StatusForbidden, "blacklist", "客户端 IP 位于黑名单", 0)
		return
	}
	if repBanned && site.settings["reputation_enabled"] != "off" {
		block(http.StatusForbidden, "reputation", "IP 信誉自动封禁：近期攻击行为过多", 0)
		return
	}

	ccKey := ccBanKey{policy: site.ccBan}
	ccBanned := func(until time.Time) {
		metricBlocked = true
		sw.diagnostic.setWAFDecision("blocked", DiagnosticRuleReason("cc_ban", http.StatusTooManyRequests), "cc_ban", 0)
		p.Store.AddTraffic(site.ID, true, 0)
		metrics.Default.IncRateLimited("site")
		writeCCBanResponse(w, until)
	}
	if p.Limiter != nil && (site.ccBan != nil || p.Limiter.ccActiveCount.Load() != 0) {
		ccKey.ip, _ = netip.ParseAddr(ip)
		if ccKey.ip.IsValid() {
			if until := p.Limiter.ccBanUntil(site.ID, ccKey.ip, time.Now()); !until.IsZero() {
				ccBanned(until)
				return
			}
		}
	}

	geoMode := site.settings["geoip_mode"]
	geoCountries := site.settings["geoip_countries"]
	if !p.Geo.Check(ip, geoMode, geoCountries) {
		block(http.StatusForbidden, "geo", "基于地理位置的访问控制：该区域被限制访问", 0)
		return
	}

	var rateRule, shieldRule *engine.CompiledRule
	if len(site.rules) > 0 || len(site.shadowRules) > 0 || len(site.rateRules) > 0 || len(site.shieldRules) > 0 {
		in := &engine.RuleInput{
			ClientIP: ip, Method: r.Method, Path: r.URL.Path, EscapedPath: escapedPath, URL: r.URL.RequestURI(),
			Header: r.Header, Query: r.URL.Query(), Country: p.Geo.Country(ip),
			LookupCity: sync.OnceValue(func() string { return p.Geo.cityInfo(ip).City }),
		}
		// 全部影子规则独立评估完成后，才进入原有真实规则动作链。
		evaluateShadowRules(site.shadowRules, in)
		if hit := engine.MatchRule(site.rules, in); hit != nil {
			rid := customRuleIDBase + int(hit.ID)
			switch hit.Action {
			case "allow":
				p.forward(w, r, site, ip, reqID, true)
				return
			case "block":
				reason := hit.ActionParam
				if reason == "" {
					reason = "命中自定义规则：" + hit.Name
				}
				block(http.StatusForbidden, "custom", reason, rid)
				return
			case "redirect":
				if target := SafeRedirect(hit.ActionParam); target != "" {
					logEvent("redirected", "custom", "自定义规则重定向："+hit.Name, rid, http.StatusFound)
					p.Store.AddTraffic(site.ID, false, 0)
					http.Redirect(w, r, target, http.StatusFound)
					return
				}
			case "captcha":
				purpose := "rule-" + strconv.FormatInt(hit.ID, 10)
				if !p.Cap.ValidCookie(r, ip, site.ID, purpose) {
					metricBlocked = true
					p.Store.AddTraffic(site.ID, true, 0)
					logEvent("challenged", "custom", "命中自定义规则，触发人机验证："+hit.Name, rid, http.StatusTooManyRequests)
					p.Cap.Issue(w, ip, host, site.ID, purpose, r.URL.RequestURI())
					return
				}
			case "log":
				logEvent("observed", "custom", "命中自定义规则（观察）："+hit.Name, rid, http.StatusOK)
			}
		}
		rateRule = engine.MatchRule(site.rateRules, in)
		shieldRule = engine.MatchRule(site.shieldRules, in)
	}

	// 反爬 Bot 防护：内置爬虫 UA 特征库，命中恶意/自动化客户端按站点动作处置。
	// 置于自定义规则之后（放行规则可豁免特定 UA）、CC 与扫体之前（低成本前置过滤）。
	// 善意爬虫（搜索引擎等）默认放行，仅严格模式处置。
	if site.BotMode != "" && site.BotMode != "off" {
		kind, sig := classifyBotUA(r.Header.Get("User-Agent"))
		verified := false
		if site.verifyCrawlers && kind == "good" {
			match, available := p.crawlers.verified(sig, ip)
			verified = available && match
			if available && !match {
				kind, sig = "bad", sig+" 来源未通过验证"
			}
		}
		identified := kind == "bad" || (kind == "good" && site.BotStrict)
		pathLimited, first := false, false
		if !identified && !verified && site.botPathLimit > 0 {
			pathLimited, first = p.botPaths.limitNewPath(site.ID, ip, r.URL.Path, site.botPathLimit, time.Now().Unix())
			if pathLimited {
				sig = "短时间访问不同路径过多"
			}
		}
		if identified || pathLimited {
			reason := "Bot 防护：" + sig
			switch site.BotMode {
			case "block":
				status := http.StatusForbidden
				if pathLimited {
					status = http.StatusTooManyRequests
					w.Header().Set("Retry-After", strconv.Itoa(botPathWindowSeconds))
				}
				block(status, "bot", reason, botRuleID)
				return
			case "captcha":
				if !p.Cap.ValidCookie(r, ip, site.ID, captchaBot) {
					metricBlocked = true
					p.Store.AddTraffic(site.ID, true, 0)
					logEvent("challenged", "bot", reason+"，触发人机验证", botRuleID, http.StatusTooManyRequests)
					p.Cap.Issue(w, ip, host, site.ID, captchaBot, r.URL.RequestURI())
					return
				}
			case "log":
				if identified || first {
					logEvent("observed", "bot", "Bot 防护观察："+sig, botRuleID, http.StatusOK)
				}
			}
		}
	}

	if shieldRule != nil {
		key := ip + "|" + strconv.FormatInt(site.ID, 10) + "|" + strconv.FormatInt(shieldRule.ID, 10)
		allowed, activated := p.Limiter.checkAutoShield(key, site.shieldVersions[shieldRule.ID], time.Now())
		if activated {
			p.queueShieldAlert(site.ID, site.Domain, shieldRule.ID)
		}
		if !allowed {
			metricBlocked = true
			metrics.Default.IncRateLimited("rule")
			p.Store.AddTraffic(site.ID, true, 0)
			logEvent("blocked", "auto_shield", "接口自动加盾限流："+shieldRule.Name, customRuleIDBase+int(shieldRule.ID), http.StatusTooManyRequests)
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-NiuB-WAF", "blocked")
			http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
			return
		}
	}

	if site.CCRate > 0 || rateRule != nil {
		rate, burst := site.CCRate, site.CCBurst
		key := ip + "|" + strconv.FormatInt(site.ID, 10)
		scope, reason, ruleID := "site", "访问频率超出限制（CC 防护）", 0
		if rateRule != nil {
			rate, burst = rateRule.Rate, rateRule.Burst
			key += "|" + strconv.FormatInt(rateRule.ID, 10)
			scope, reason, ruleID = "rule", "接口访问频率超出限制："+rateRule.Name, customRuleIDBase+int(rateRule.ID)
		}
		if !p.Limiter.Allow(key, rate, burst) {
			if rateRule == nil && site.ccBan != nil && ccKey.ip.IsValid() {
				until, triggered := p.Limiter.noteCCRejection(ccKey, reqID, time.Now(), p.activateSiteCCBan)
				if !until.IsZero() {
					if triggered {
						p.logAttack(site, ip, r, "cc_ban", ccBanReason(site.ccBan, until), 0, http.StatusTooManyRequests, reqID)
					}
					ccBanned(until)
					return
				}
				if triggered {
					// The request still takes its regular CC path; this event is a policy observation.
					p.logAttack(site, ip, r, "cc_ban", ccBanReason(site.ccBan, until), 0, http.StatusOK, "")
				}
			}
			metrics.Default.IncRateLimited(scope)
			w.Header().Set("Retry-After", "1")
			if site.Captcha && !p.Cap.ValidCookie(r, ip, site.ID, captchaRate) {
				metricBlocked = true
				p.Store.AddTraffic(site.ID, true, 0)
				logEvent("challenged", "cc", reason+"，触发人机验证", ruleID, http.StatusTooManyRequests)
				p.Cap.Issue(w, ip, host, site.ID, captchaRate, r.URL.RequestURI())
				return
			}
			block(http.StatusTooManyRequests, "cc", reason, ruleID)
			return
		}
	}

	if !p.requireSiteAuth(w, r, site) {
		return
	}
	for _, encoding := range r.Header.Values("Content-Encoding") {
		if !strings.EqualFold(strings.TrimSpace(encoding), "identity") {
			block(http.StatusUnsupportedMediaType, "waf", "防护站点仅接受未压缩的请求体", 0)
			return
		}
	}
	defaultLimit := min(inspectLimit(site.settings["body_inspect_kb"]), int64(p.engineFor(site).ScanLimit()))
	limit := defaultLimit
	route := uploadRoute{method: r.Method, path: escapedPath}
	uploadPolicy, matchedUpload := site.uploadPolicies[route]
	var boundary string
	if matchedUpload {
		limit = int64(uploadPolicy.MaxBodyMiB) << 20
		sw.diagnostic.BodyLimitKind = "upload_policy"
		if limit > bufferedUploadLimit {
			boundary = uploadBoundary(r.Header.Get("Content-Type"))
			if boundary == "" {
				limit = bufferedUploadLimit
				sw.diagnostic.BodyLimitKind = "non_multipart"
			}
		}
	} else {
		sw.diagnostic.BodyLimitKind = "inspection"
	}
	sw.diagnostic.BodyLimitBytes = limit
	if r.ContentLength > 0 {
		sw.diagnostic.BodyBytes = r.ContentLength
		sw.diagnostic.BodyBytesKind = "declared"
	}
	rejectSize := func(maxBytes int64) {
		reason := uploadLimitMessage(maxBytes)
		if sw.diagnostic.BodyLimitKind == "non_multipart" {
			reason += "，更大文件请使用 multipart/form-data"
		}
		block(http.StatusRequestEntityTooLarge, "waf", reason, 0)
	}
	if r.ContentLength > limit {
		rejectSize(limit)
		return
	}
	var body []byte
	var upload *io.SectionReader
	var inspected *inspectedBody
	var scanDeadline time.Time
	rejectInspectionBusy := func(reason, diagnostic string) {
		metrics.Default.IncOverloadRejected(reason)
		sw.diagnostic.setWAFDecision("rejected", diagnostic, reason, 0)
		w.Header().Set("Retry-After", "1")
		http.Error(w, "请求体检测繁忙，请稍后重试", http.StatusServiceUnavailable)
		p.Store.AddTraffic(site.ID, false, 0)
	}
	if r.Body != nil && r.Body != http.NoBody {
		largeUpload := matchedUpload && (r.ContentLength < 0 || r.ContentLength > defaultLimit)
		if largeUpload {
			reserve := limit
			if r.ContentLength >= 0 {
				reserve = r.ContentLength
			}
			key := uploadRouteKey{siteID: site.ID, route: route}
			if !p.uploadBudget.acquire(key, uploadPolicy, reserve) {
				metrics.Default.IncOverloadRejected("upload_capacity")
				sw.diagnostic.setWAFDecision("rejected", "大文件上传并发槽位或在途请求体容量已满", "upload_capacity", 0)
				w.Header().Set("Retry-After", "1")
				WriteBlock(w, http.StatusServiceUnavailable, RenderBlockPage(site.settings["block_page"], map[string]string{
					"REQ_ID": reqID, "REASON": "大文件上传繁忙，请稍后重试",
					"CLIENT_IP": ip, "DOMAIN": host, "TIME": nowStr(),
				}))
				p.Store.AddTraffic(site.ID, false, 0)
				return
			}
			inspected = &inspectedBody{release: func() { p.uploadBudget.release(key, reserve) }}
			// 已知长度时按实际长度限制读取，分块上传按策略上限预留。
			limit = reserve
		} else {
			if r.ContentLength > 0 {
				limit = r.ContentLength
			}
			// Reserve a minimum for buffer growth and hold the reservation while
			// inspection and origin retries can still use the buffered body.
			reserve := max(limit, 4<<10)
			if p.inspectionBytes.Add(reserve) > inspectionBodyBudget {
				p.inspectionBytes.Add(-reserve)
				rejectInspectionBusy("inspection_capacity", "在途请求体检测容量已满")
				return
			}
			inspected = &inspectedBody{release: func() { p.inspectionBytes.Add(-reserve) }}
		}
		defer inspected.finish()
		if !largeUpload && r.ContentLength >= largeScanThreshold {
			scanDeadline = time.Now().Add(largeScanWait)
			release := p.largeScans.acquireReadAhead(r.Context(), r.ContentLength, largeScanWait)
			if release == nil {
				if r.Context().Err() == nil {
					rejectInspectionBusy("inspection_read_ahead", "大请求体读取队列超时")
				}
				return
			}
			releaseBytes := inspected.release
			inspected.release = func() {
				releaseBytes()
				release()
			}
		}
		boundedBody := http.MaxBytesReader(sw.ResponseWriter, r.Body, limit)
		var err error
		if largeUpload {
			controller := http.NewResponseController(w)
			if controller.SetReadDeadline(time.Now().Add(uploadReadTimeout)) == nil {
				defer controller.SetReadDeadline(time.Time{})
			}
		}
		if largeUpload && limit > bufferedUploadLimit {
			err = inspected.spool(boundedBody, r.ContentLength)
			if err == nil {
				body = inspected.data
				upload = io.NewSectionReader(inspected.file, 0, inspected.size)
				if inspected.size > bufferedUploadLimit {
					err = checkUploadParts(io.NewSectionReader(inspected.file, 0, inspected.size), boundary)
				}
			}
		} else {
			body, err = readRequestBody(boundedBody, r.ContentLength, largeUpload)
			inspected.data, inspected.size = body, int64(len(body))
			if err == nil && r.ContentLength > 0 && inspected.size != r.ContentLength {
				err = io.ErrUnexpectedEOF
			}
		}
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				if largeUpload && tooLarge.Limit != sw.diagnostic.BodyLimitBytes {
					sw.diagnostic.BodyLimitKind = "declared_upload"
				}
				sw.diagnostic.BodyLimitBytes = tooLarge.Limit
				sw.diagnostic.BodyBytes = tooLarge.Limit + 1
				sw.diagnostic.BodyBytesKind = "at_least"
				rejectSize(tooLarge.Limit)
			} else if errors.Is(err, multipart.ErrMessageTooLarge) {
				sw.diagnostic.BodyBytes, sw.diagnostic.BodyBytesKind = inspected.size, "read"
				sw.diagnostic.BodyLimitKind = "multipart_fields"
				block(http.StatusRequestEntityTooLarge, "waf", "大文件表单最多 1000 个分段，普通字段与分段头部各合计最多 1 MiB", 0)
			} else if uploadStorageError(err) {
				metrics.Default.IncOverloadRejected("upload_capacity")
				sw.diagnostic.setWAFDecision("rejected", "上传临时存储不可用", "upload_capacity", 0)
				w.Header().Set("Retry-After", "5")
				http.Error(w, "上传临时存储不可用，请稍后重试", http.StatusServiceUnavailable)
				p.Store.AddTraffic(site.ID, false, 0)
			} else if largeUpload && errors.Is(err, os.ErrDeadlineExceeded) {
				block(http.StatusRequestTimeout, "waf", "上传请求体读取超时", 0)
			} else {
				block(http.StatusBadRequest, "waf", "请求体读取失败", 0)
			}
			return
		}
		sw.diagnostic.BodyBytes = inspected.size
		sw.diagnostic.BodyBytesKind = "read"
		r.Body.Close()
		if inspected.size == 0 {
			r.Body, r.GetBody = http.NoBody, nil
			inspected.finish()
		} else {
			r.Body, _ = inspected.open()
			defer r.Body.Close()
			r.GetBody = inspected.open
		}
		r.ContentLength = inspected.size
		r.TransferEncoding = nil
		r.Trailer = nil
		r.Header.Del("Transfer-Encoding")
		r.Header.Del("Trailer")
		// 请求体已接收；回源时避免上游再发一次 100 Continue。
		r.Header.Del("Expect")
		r.Header.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}

	// Raw-body buffering and rule evaluation have different costs. Admit large
	// in-memory scans after reading the body, so slow clients cannot hold a scan
	// reservation. Keep a separate budget so small requests can still proceed.
	var finishScan func()
	if len(body) >= largeScanThreshold && upload == nil {
		wait := largeScanWait
		if !scanDeadline.IsZero() {
			wait = time.Until(scanDeadline)
		}
		finishScan = p.largeScans.acquire(r.Context(), int64(len(body)), wait)
		if finishScan == nil {
			if r.Context().Err() != nil {
				return
			}
			rejectInspectionBusy("inspection_compute", "大请求体检测容量已满")
			return
		}
		defer finishScan()
	}
	// Go 将 Host 提升至 r.Host，需补回供 CRS 协议检查（920280 等）使用
	hdr := r.Header.Clone()
	hdr.Set("Host", r.Host)
	requestInfo := &engine.RequestInfo{
		ClientIP: ip, ServerIP: "127.0.0.1",
		Method: r.Method, URL: r.URL.RequestURI(), Proto: r.Proto,
		Headers: hdr, Body: body, Upload: upload,
	}
	detect := func(info *engine.RequestInfo) engine.Result {
		if matchedUpload {
			return p.engineFor(site).DetectUpload(site.WAFMode, site.excl, info, int(limit))
		}
		return p.engineFor(site).Detect(site.WAFMode, site.excl, info)
	}
	res := detect(requestInfo)
	if !res.Blocked && len(body) > 0 {
		if reviewCT := bodyReviewContentType(r.Header.Get("Content-Type"), body); reviewCT != "" {
			// Coraza 对未识别的 Content-Type 不运行正文处理器。保留上述原始头/URI检测，
			// 再用实际正文适配的处理器复核，避免伪造 binary 类型令 ARGS/REQUEST_BODY 为空。
			reviewHeaders := hdr.Clone()
			reviewHeaders.Set("Content-Type", reviewCT)
			reviewInfo := *requestInfo
			reviewInfo.Headers = reviewHeaders
			review := detect(&reviewInfo)
			if review.Blocked || (review.LogOnly && !res.LogOnly) {
				res = review
			}
		}
	}
	if res.Blocked {
		block(res.Status, "waf", res.Msg, res.RuleID)
		return
	}
	if res.LogOnly {
		logEvent("observed", "waf", res.Msg+semanticReviewAllowed, res.RuleID, http.StatusOK)
	}

	if diagnostic := site.apiPolicy.Check(r, body); diagnostic != "" {
		if site.apiPolicy.Mode == "block" {
			block(http.StatusBadRequest, "api_schema", diagnostic, 0)
			return
		}
		logEvent("observed", "api_schema", "API 契约观察："+diagnostic, 0, http.StatusOK)
	}

	semMode := site.settings["semantic_mode"]
	if semMode == "" {
		semMode = "observe"
	}
	if semMode != "off" {
		if hit := p.engineFor(site).Semantic(site.excl, r.URL.RequestURI(), body); hit != nil {
			if semMode == "block" {
				block(http.StatusForbidden, "semantic", hit.Msg, hit.RuleID)
				return
			}
			logEvent("observed", "semantic", hit.Msg, hit.RuleID, http.StatusOK)
		}
	}

	if finishScan != nil {
		finishScan()
	}

	// 动态防护要求写操作携带由植入 JS 签发的动态令牌。
	nextDynToken := ""
	if site.DynamicMode != "" && site.DynamicMode != "off" && isStateChanging(r.Method) {
		if !p.consumeRequestToken(r, body, upload, ip, site.ID) {
			if site.DynamicMode == "block" {
				block(http.StatusForbidden, "dynamic", "动态防护：缺少有效动态令牌，疑似自动化或重放请求", dynRuleID)
				return
			}
			logEvent("observed", "dynamic", "动态防护（观察）：写操作缺少有效动态令牌", dynRuleID, http.StatusOK)
		} else {
			nextDynToken = p.issueDynToken(ip, site.ID)
		}
	}

	requestInfo.Body, requestInfo.Upload = nil, nil
	p.forwardWithDynToken(w, r, site, ip, reqID, true, nextDynToken, inspected)
}

const (
	DefaultUpstreamConnections = 256
	upstreamSlotWait           = time.Second
	upstreamDialTimeout        = 5 * time.Second
	upstreamErrorLogInterval   = 5 * time.Second
	proxyResponseBufferSize    = 32 << 10
)

var (
	upstreamDialer      = net.Dialer{Timeout: upstreamDialTimeout, KeepAlive: 30 * time.Second}
	upstreamDialSlots   = make(chan struct{}, 64)
	errDialQueueTimeout = errors.New("等待上游拨号名额超时")
	errUpstreamBusy     = errors.New("上游连接池已满")
	responseBuffers     = proxyBufferPool{pool: sync.Pool{
		New: func() any { return new([proxyResponseBufferSize]byte) },
	}}
)

func upstreamOrigin(u *url.URL) string {
	return u.Scheme + "://" + upstreamAddress(u)
}

func upstreamAddress(u *url.URL) string {
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	host, zone, scoped := strings.Cut(u.Hostname(), "%")
	host = strings.ToLower(host)
	if scoped {
		host += "%" + zone
	}
	return net.JoinHostPort(host, port)
}

// dialUpstream 限制同时建连的数量，已建立的连接继续服务请求与长流。
func dialUpstream(ctx context.Context, network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, upstreamDialTimeout)
	defer cancel()
	select {
	case upstreamDialSlots <- struct{}{}:
		defer func() { <-upstreamDialSlots }()
	case <-ctx.Done():
		return nil, errDialQueueTimeout
	}
	conn, err := upstreamDialer.DialContext(ctx, network, address)
	if errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EADDRNOTAVAIL) ||
		// Windows reports WSAEADDRINUSE / WSAEADDRNOTAVAIL with Winsock error numbers.
		(runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(10048)) || errors.Is(err, syscall.Errno(10049)))) {
		return nil, fmt.Errorf("%w: %w", errUpstreamBusy, err)
	}
	return conn, err
}

type proxyBufferPool struct{ pool sync.Pool }

func (p *proxyBufferPool) Get() []byte {
	return p.pool.Get().(*[proxyResponseBufferSize]byte)[:]
}

func (p *proxyBufferPool) Put(buf []byte) {
	p.pool.Put((*[proxyResponseBufferSize]byte)(buf))
}

// 取消活跃连接上限时仍保留有界的空闲连接池。
// ResponseHeaderTimeout 仅约束响应头到达，不限制 SSE/WebSocket 的后续流式 body。
func newUpstreamTransport(limit int) *http.Transport {
	idleLimit := limit
	if idleLimit == 0 {
		idleLimit = DefaultUpstreamConnections
	}
	return &http.Transport{
		DialContext:           dialUpstream,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          max(512, limit),
		MaxIdleConnsPerHost:   idleLimit,
		MaxConnsPerHost:       limit,
	}
}

var upstreamTransport = newUpstreamTransport(DefaultUpstreamConnections)

const inspectionBodyBudget int64 = 32 << 20

// bodyInspectLimit 返回请求体缓冲上限，完整检查还受引擎送检上限约束。
func (p *Proxy) bodyInspectLimit() int64 { return inspectLimit(p.Store.GetSetting("body_inspect_kb")) }
func inspectLimit(value string) int64 {
	kb := 2048
	if v := value; v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			kb = n
		}
	}
	return int64(kb) << 10
}

// bodyScanLimit 返回送检上限（字节）。默认 16KB，可由设置 body_scan_kb 调整（16KB–1MB）。
func scanLimit(value string) int {
	kb := 16
	if v := value; v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			kb = n
		}
	}
	return kb << 10
}

// bodyReviewContentType 为没有 CRS 正文处理器的类型选择仅用于检测的处理器。
// 返回空串表示原请求已具备 JSON/XML/表单处理器，无需第二次送检。
func bodyReviewContentType(contentType string, body []byte) string {
	mediaType := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(mediaType, ';'); i >= 0 {
		mediaType = strings.TrimSpace(mediaType[:i])
	}
	if mediaType == "application/x-www-form-urlencoded" || mediaType == "multipart/form-data" ||
		mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") ||
		mediaType == "application/xml" || mediaType == "text/xml" || strings.HasSuffix(mediaType, "+xml") {
		return ""
	}
	if json.Valid(body) {
		return "application/json"
	}
	return "application/x-www-form-urlencoded"
}

func isSafeRetryMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	return false
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, site *cachedSite, ip, reqID string, countTraffic bool) {
	if p.requireSiteAuth(w, r, site) {
		p.forwardWithDynToken(w, r, site, ip, reqID, countTraffic, "", nil)
	}
}

const maxSiteAuthChecks = 8

// A trusted TLS terminator must replace, rather than append to, the incoming
// X-Forwarded-Proto header. Direct HTTP clients cannot assert HTTPS.
func (p *Proxy) requestUsesTLS(r *http.Request) bool {
	p.mu.RLock()
	trusted := p.trustedNet
	p.mu.RUnlock()
	return usesTLS(r, trusted)
}
func usesTLS(r *http.Request, nets []*net.IPNet) bool {
	directTLS := r.TLS != nil
	proto := r.Header.Values("X-Forwarded-Proto")
	if len(proto) != 1 {
		return directTLS
	}
	scheme := strings.ToLower(strings.TrimSpace(proto[0]))
	if scheme != "http" && scheme != "https" {
		return directTLS
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return directTLS
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return directTLS
	}
	for _, trusted := range nets {
		if trusted.Contains(ip) {
			return scheme == "https"
		}
	}
	return directTLS
}

func (p *Proxy) requireSiteAuth(w http.ResponseWriter, r *http.Request, site *cachedSite) bool {
	if site.AuthUser == "" {
		return true
	}
	if !usesTLS(r, site.trusted) {
		if sw, ok := w.(*statusWriter); ok {
			sw.diagnostic.setWAFDecision("rejected", "站点身份认证要求 HTTPS", "site_auth_tls", 0)
		}
		http.Error(w, "403 Forbidden - NiuB WAF 站点身份认证要求 HTTPS", http.StatusForbidden)
		p.Store.AddTraffic(site.ID, false, 0)
		return false
	}
	if user, pass, ok := r.BasicAuth(); ok && subtle.ConstantTimeCompare([]byte(user), []byte(site.AuthUser)) == 1 {
		// PBKDF2 is CPU-bound. Leave capacity for proxy traffic and other sites.
		limit := int32(max(1, min(runtime.GOMAXPROCS(0)/2, maxSiteAuthChecks)))
		if p.siteAuthInFlight.Add(1) > limit {
			p.siteAuthInFlight.Add(-1)
			if sw, ok := w.(*statusWriter); ok {
				sw.diagnostic.setWAFDecision("rejected", "站点身份认证繁忙", "site_auth_capacity", 0)
			}
			w.Header().Set("Retry-After", "1")
			http.Error(w, "503 Service Unavailable - NiuB WAF 站点身份认证繁忙", http.StatusServiceUnavailable)
			p.Store.AddTraffic(site.ID, false, 0)
			return false
		}
		if r.Context().Err() != nil {
			p.siteAuthInFlight.Add(-1)
			return false
		}
		passOK, _ := store.VerifyPass(pass, site.AuthPass)
		p.siteAuthInFlight.Add(-1)
		if passOK {
			return true
		}
	}
	if sw, ok := w.(*statusWriter); ok {
		sw.diagnostic.setWAFDecision("rejected", "未通过站点身份认证", "site_auth", 0)
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="NiuB WAF Authentication"`)
	http.Error(w, "401 Unauthorized - NiuB WAF 身份认证", http.StatusUnauthorized)
	p.Store.AddTraffic(site.ID, false, 0)
	return false
}

func (p *Proxy) forwardWithDynToken(w http.ResponseWriter, r *http.Request, site *cachedSite, ip, reqID string, countTraffic bool, nextDynToken string, inspected *inspectedBody) {
	if r.Context().Err() != nil {
		return
	}
	sw, _ := w.(*statusWriter)
	transport := p.upstreamTransport
	if transport == nil {
		transport = upstreamTransport
	}
	needResp := site.RespDetect && site.Enabled
	needDyn := site.DynamicMode != "" && site.DynamicMode != "off" && site.Enabled
	var hdr http.Header
	if needResp {
		hdr = r.Header.Clone()
		hdr.Set("Host", r.Host)
	}
	attempts := 1
	if isSafeRetryMethod(r.Method) {
		attempts = len(site.targets)
	}
	for i := 0; i < attempts; i++ {
		t := site.pick()
		if t == nil {
			break
		}
		if err := t.acquire(r.Context()); err != nil {
			if errors.Is(err, errUpstreamBusy) {
				p.writeUpstreamBusy(w, site.ID, nextDynToken, countTraffic, "origin_queue")
			}
			return
		}
		var respBlocked bool
		var responseBlock engine.Result
		var upstreamErr error
		var targetTransport http.RoundTripper = transport
		if t.static != nil {
			targetTransport = staticSiteTransport{file: http.NewFileTransportFS(t.static)}
		}
		rp := &httputil.ReverseProxy{
			Transport:  targetTransport,
			BufferPool: &responseBuffers,
			Rewrite: func(pr *httputil.ProxyRequest) {
				if inspected != nil && pr.In.ContentLength > 0 {
					// The body is fully buffered. Let the transport close its
					// reader when the upload ends, even during a long response.
					pr.Out.Body = pr.In.Body
				}
				// 保留原有上游路由行为：仅替换 scheme/host，不拼接上游路径。
				pr.Out.URL.Scheme = t.u.Scheme
				pr.Out.URL.Host = t.dialAddress
				if pr.Out.URL.Host == "" {
					pr.Out.URL.Host = t.u.Host
				}
				pr.Out.Host = t.u.Host
				if site.PreserveHost && t.static == nil {
					pr.Out.Host = pr.In.Host
				}
				if needDyn && site.DynamicMode == "block" {
					pr.Out.Header.Set("Accept-Encoding", "identity")
				}

				// Rewrite 在逐跳头清理后执行。先清除所有客户端可伪造的转发身份，
				// 再用 WAF 已解析的客户端与入站协议重建，避免 Connection 指定这些头后被剥离。
				for _, h := range []string{
					"Forwarded", "X-Forwarded", "X-Forwarded-For", "X-Forwarded-Host",
					"X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server",
					"X-Forwarded-Ssl", "X-Original-Forwarded-For", "X-Real-IP",
					requestDiagnosticHeader, ingressVerificationHeader, dynamicTokenHeader,
				} {
					pr.Out.Header.Del(h)
				}
				filterProxyCookies(pr.Out.Header, "Cookie", true)
				if site.AuthUser != "" {
					pr.Out.Header.Del("Authorization")
				}
				proto := "http"
				if usesTLS(pr.In, site.trusted) {
					proto = "https"
				}
				pr.Out.Header.Set("X-Forwarded-For", ip)
				pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
				pr.Out.Header.Set("X-Forwarded-Proto", proto)
				pr.Out.Header.Set("X-Real-IP", ip)
				pr.Out.Header.Set(requestDiagnosticHeader, reqID)
			},
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
				// 客户端取消请求不会降低上游健康状态，也无需继续尝试。
				if r.Context().Err() != nil {
					return
				}
				// ReverseProxy clears the header map after forwarding a 1xx.
				w.Header().Set("Server", publicServerName)
				if errors.Is(err, errResponseInspectionBlocked) {
					msg := AttackDescription("resp", responseBlock.RuleID, responseBlock.Msg)
					WriteBlock(w, responseBlock.Status, RenderBlockPage(site.settings["block_page"], map[string]string{
						"REQ_ID": reqID, "REASON": msg, "CLIENT_IP": ip,
						"DOMAIN": site.Domain, "TIME": nowStr(), "RULE_ID": strconv.Itoa(responseBlock.RuleID),
					}))
					return
				}
				upstreamErr = err
				if !errors.Is(err, errDialQueueTimeout) && !errors.Is(err, errUpstreamBusy) && !errors.Is(err, errResponseBudget) {
					var timeout net.Error
					if errors.As(err, &timeout) && timeout.Timeout() {
						metrics.Default.IncUpstreamTimeout()
					}
					t.recordFailure(err)
				}
				if nextDynToken != "" {
					w.Header().Set(dynamicTokenHeader, nextDynToken)
					w.Header().Set("Cache-Control", "no-store")
				}
			},
		}
		rp.ModifyResponse = func(resp *http.Response) error {
			observeIngressOrigin(r, resp.StatusCode)
			if sw != nil {
				sw.diagnostic.UpstreamStatus = resp.StatusCode
			}
			filterOriginResponseHeaders(resp.Header)
			if nextDynToken != "" {
				resp.Header.Set(dynamicTokenHeader, nextDynToken)
				resp.Header.Set("Cache-Control", "no-store")
			}
			if needResp {
				res, err := p.inspectUpstreamResponse(r, site, &engine.RequestInfo{
					ClientIP: ip, Method: r.Method, URL: r.URL.RequestURI(), Proto: r.Proto, Headers: hdr,
				}, resp)
				if res.Blocked {
					respBlocked = true
					responseBlock = res
					if sw != nil {
						sw.diagnostic.setWAFDecision("blocked", DiagnosticRuleReason("resp", res.Status), "resp", res.RuleID)
					}
					p.logAttack(site, ip, r, "resp", res.Msg, res.RuleID, res.Status, reqID)
					return errResponseInspectionBlocked
				}
				if err != nil {
					return err
				}
			}
			// Response inspection still sees the original upstream headers.
			// The proxy adds upstream headers to the existing response, so
			// remove all upstream Server values before copying (including 101).
			resp.Header.Del("Server")
			w.Header().Set("Server", publicServerName)
			if needDyn {
				reason, err := p.injectDynamicResponse(resp, r, ip, site.ID)
				if sw != nil {
					sw.diagnostic.DynamicSkipReason = reason
				}
				if err != nil {
					return err
				}
			}
			filterOriginResponseTrailers(resp.Trailer)
			if resp.StatusCode != http.StatusSwitchingProtocols && resp.Body != nil && resp.Body != http.NoBody {
				resp.Body = &originTrailerFilter{ReadCloser: resp.Body, response: resp}
			}
			inspected.finish()
			return nil
		}

		if i > 0 && r.GetBody != nil {
			r.Body, _ = r.GetBody()
		}
		if sw != nil {
			sw.diagnostic.UpstreamAttempted = true
			sw.diagnostic.UpstreamStatus = 0
		}
		rec := &countWriter{ResponseWriter: w}
		t.serve(rp, rec, r)
		if inspected != nil && r.Body != nil {
			_ = r.Body.Close()
		}
		if r.Context().Err() != nil {
			return
		}
		if upstreamErr == nil {
			metrics.Default.AddResponseBytes(rec.n)
			if countTraffic {
				p.Store.AddTraffic(site.ID, respBlocked, rec.n)
			}
			return
		}
		if errors.Is(upstreamErr, errDialQueueTimeout) {
			p.writeUpstreamBusy(w, site.ID, nextDynToken, countTraffic, "dial_queue")
			return
		}
		if errors.Is(upstreamErr, errUpstreamBusy) {
			p.writeUpstreamBusy(w, site.ID, nextDynToken, countTraffic, "dial_capacity")
			return
		}
		if errors.Is(upstreamErr, errResponseBudget) {
			p.writeUpstreamBusy(w, site.ID, nextDynToken, countTraffic, "response_budget")
			return
		}
		// 请求体无法回卷时不再重试，避免向上游发送残缺请求
		// （ContentLength!=0 涵盖已知长度>0 与 chunked 未知长度-1 两种有体情形）
		if r.GetBody == nil && r.ContentLength != 0 {
			break
		}
	}
	if sw != nil {
		sw.diagnostic.Source, sw.diagnostic.Outcome = "upstream", "upstream_error"
		sw.diagnostic.Reason, sw.diagnostic.Module = "回源失败，WAF 未能转发有效的上游响应", "upstream_unavailable"
	}
	WriteBlock(w, http.StatusBadGateway, RenderBlockPage("", map[string]string{
		"REQ_ID": reqID, "REASON": "上游站点无法访问", "CLIENT_IP": ip,
		"DOMAIN": site.Domain, "TIME": nowStr(),
	}))
	if countTraffic {
		p.Store.AddTraffic(site.ID, false, 0)
	}
}

func (p *Proxy) writeUpstreamBusy(w http.ResponseWriter, siteID int64, nextDynToken string, countTraffic bool, reason string) {
	if sw, ok := w.(*statusWriter); ok {
		sw.diagnostic.Source, sw.diagnostic.Outcome = "upstream", "rejected"
		sw.diagnostic.Reason, sw.diagnostic.Module = "回源连接池繁忙，WAF 拒绝请求", reason
		if reason == "response_budget" {
			sw.diagnostic.Source = "waf"
			sw.diagnostic.Reason = "响应缓冲额度已满"
		}
	}
	metrics.Default.IncOverloadRejected(reason)
	w.Header().Set("Retry-After", "1")
	if nextDynToken != "" {
		w.Header().Set(dynamicTokenHeader, nextDynToken)
		w.Header().Set("Cache-Control", "no-store")
	}
	http.Error(w, "上游连接池繁忙，请稍后重试", http.StatusServiceUnavailable)
	if countTraffic {
		p.Store.AddTraffic(siteID, false, 0)
	}
}

func filterProxyCookies(h http.Header, header string, request bool) {
	values := h.Values(header)
	if len(values) == 0 {
		return
	}
	h.Del(header)
	for _, value := range values {
		if !request {
			name, _, _ := strings.Cut(value, "=")
			if !isProxyCookie(strings.TrimSpace(name)) {
				h.Add(header, value)
			}
			continue
		}
		var cookies []string
		for _, cookie := range strings.Split(value, ";") {
			name, _, _ := strings.Cut(cookie, "=")
			if !isProxyCookie(strings.TrimSpace(name)) {
				cookies = append(cookies, strings.TrimSpace(cookie))
			}
		}
		if len(cookies) > 0 {
			h.Add(header, strings.Join(cookies, "; "))
		}
	}
}

// WallboardCookieName is reserved for the management wallboard.
const WallboardCookieName = "niub_screen"

func isProxyCookie(name string) bool {
	return name == "niub_admin" || name == WallboardCookieName ||
		name == "niub_pass" || strings.HasPrefix(name, "niub_pass_")
}

func filterOriginResponseHeaders(h http.Header) {
	h.Del(requestDiagnosticHeader)
	h.Del(dynamicTokenHeader)
	h.Del("X-NiuB-WAF")
	filterProxyCookies(h, "Set-Cookie", false)
}

func filterOriginResponseTrailers(h http.Header) {
	filterOriginResponseHeaders(h)
	h.Del("Server")
}

// The transport can populate additional trailer fields after ModifyResponse.
// Filter them before ReverseProxy copies them to the client.
type originTrailerFilter struct {
	io.ReadCloser
	response *http.Response
}

func (b *originTrailerFilter) Close() error {
	err := b.ReadCloser.Close()
	filterOriginResponseTrailers(b.response.Trailer)
	return err
}

type countWriter struct {
	http.ResponseWriter
	n int64
}

func (c *countWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		// Informational responses bypass ReverseProxy.ModifyResponse.
		filterOriginResponseHeaders(c.Header())
		c.Header().Set("Server", publicServerName)
	}
	c.ResponseWriter.WriteHeader(code)
}

// statusWriter 记录响应状态码供流量分析聚合（未显式 WriteHeader 视为 200）
type statusWriter struct {
	http.ResponseWriter
	code       int
	diagnostic RequestDiagnostic
}

func (s *statusWriter) WriteHeader(code int) {
	if s.code != 0 {
		return // 与 net/http 一致：重复 WriteHeader 忽略，避免 superfluous 日志
	}
	if s.diagnostic.ReqID != "" {
		s.Header().Set(requestDiagnosticHeader, s.diagnostic.ReqID)
	}
	// 103 等临时状态之后仍需记录并发送真正响应。
	if code >= 200 || code == http.StatusSwitchingProtocols {
		s.code = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.code == 0 {
		if s.diagnostic.ReqID != "" {
			s.Header().Set(requestDiagnosticHeader, s.diagnostic.ReqID)
		}
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := s.ResponseWriter.(http.Hijacker); ok {
		conn, rw, err := h.Hijack()
		if err == nil && s.code == 0 {
			// 劫持成功（如 WebSocket 升级）记为 101，流量分析不再出现状态码 0
			s.code = http.StatusSwitchingProtocols
		}
		return conn, rw, err
	}
	return nil, nil, fmt.Errorf("niubwaf: 底层 ResponseWriter 不支持连接劫持")
}

func truncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func (c *countWriter) Write(b []byte) (int, error) {
	n, err := c.ResponseWriter.Write(b)
	c.n += int64(n)
	return n, err
}

// Unwrap 让 http.ResponseController 穿透包装层触达底层 Flusher/Hijacker/超时控制
func (c *countWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// Flush 透传流式刷新，支持 SSE / chunked 长连接
func (c *countWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack 透传连接劫持，支持 WebSocket / HTTP Upgrade
func (c *countWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := c.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("niubwaf: 底层 ResponseWriter 不支持连接劫持")
}

func (p *Proxy) logAttack(site *cachedSite, ip string, r *http.Request, action, msg string, ruleID, status int, reqID string) {
	if probe, _ := r.Context().Value(ingressProbeKey{}).(*ingressProbe); probe != nil && probe.session.status.Source == "local" {
		return
	}
	observation := status == http.StatusOK
	if !observation {
		metrics.Default.IncAttack(action)
	}
	geo := p.Geo.CityInfo(ip)
	lat, lon := geo.Coordinates()
	logURL := r.URL.EscapedPath()
	if !observation {
		p.Ana.Event(EvStat{IP: ip, Action: action, Msg: msg, RuleID: ruleID, Status: status, Country: geo.Country, City: geo.City, Lat: lat, Lon: lon, URL: logURL, Domain: site.Domain})
	}
	l := &store.AttackLog{
		SiteID: site.ID, Domain: site.Domain, ClientIP: ip, Country: geo.Country,
		Method: r.Method, URL: logURL, QueryRedacted: r.URL.RawQuery != "", Action: action,
		RuleID: ruleID, Msg: msg, Severity: severityOf(action), Status: status, ReqID: reqID,
	}
	if err := p.Store.LogAttack(l); err != nil {
		log.Printf("写入攻击日志失败: %v", err)
	}
	eventType := "attack"
	if observation {
		eventType = "observation"
	}
	p.Hub.Broadcast(map[string]any{
		"type": eventType, "ts": nowStr(), "domain": site.Domain, "ip": ip,
		"country": geo.Country, "country_name": CountryDisplayName(geo.Country), "city": geo.City, "method": r.Method, "url": l.URL,
		"action": action, "rule_id": ruleID, "msg": msg, "description": AttackDescription(action, ruleID, msg),
		"status": status, "lat": lat, "lon": lon, "req_id": reqID,
	})
}

func severityOf(action string) string {
	switch action {
	case "waf", "resp":
		return "CRITICAL"
	case "cc", "cc_ban", "auto_shield", "semantic", "reputation", "custom", "dynamic", "bot":
		return "WARNING"
	default:
		return "NOTICE"
	}
}

// customRuleIDBase 自定义规则日志规则号偏移，避免与 CRS/语义规则号冲突
const customRuleIDBase = 200000

// SafeRedirect 仅允许站内相对路径（单 / 开头）或 http(s) 绝对地址，杜绝 //evil.com 与 javascript: 开放重定向
func SafeRedirect(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") && !strings.HasPrefix(target, "/\\") {
		return target
	}
	if u, err := url.Parse(target); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		return target
	}
	return ""
}
