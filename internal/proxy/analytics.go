package proxy

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"niubwaf/internal/store"
)

// 分析聚合：小时桶内存累加 + SQLite 落盘，支撑流量分析 / 安全态势 / 大屏攻击轨迹。
// 分类计数和小时 UV 样本均有上限。

const (
	mapCap      = 512
	keepHours   = 24 * 7 // 落盘保留 7 天
	topN        = 10
	trafficTopN = 50
	arcTopN     = 12
	pathMaxLen  = 128
	pageMaxLen  = 512
	referMaxLen = 128
)

type arcSrc struct {
	Label   string  `json:"label"`
	Country string  `json:"country"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	N       int64   `json:"n"`
}

type hourBucket struct {
	TS          int64                       `json:"ts"`
	Req         int64                       `json:"req"`
	Blocked     int64                       `json:"blocked"`
	C4xx        int64                       `json:"c4xx"`
	C5xx        int64                       `json:"c5xx"`
	UV          int64                       `json:"uv"`
	Status      map[int]int64               `json:"status,omitempty"`
	OS          map[string]int64            `json:"os,omitempty"`
	Browser     map[string]int64            `json:"browser,omitempty"`
	Tool        map[string]int64            `json:"tool,omitempty"`
	Referer     map[string]int64            `json:"referer,omitempty"`
	RefererPage map[string]int64            `json:"referer_page,omitempty"`
	Host        map[string]int64            `json:"host,omitempty"`
	Path        map[string]int64            `json:"path,omitempty"`
	Page        map[string]int64            `json:"page,omitempty"`
	Country     map[string]int64            `json:"country,omitempty"`
	CnBlock     map[string]int64            `json:"country_blocked,omitempty"`
	Prov        map[string]int64            `json:"province,omitempty"`
	ProvBlock   map[string]int64            `json:"province_blocked,omitempty"`
	Module      map[string]int64            `json:"module,omitempty"`
	Category    map[string]int64            `json:"category,omitempty"`
	AttackIP    map[string]int64            `json:"attack_ip,omitempty"`
	AtkPath     map[string]int64            `json:"attack_path,omitempty"`
	AtkHost     map[string]int64            `json:"attack_host,omitempty"`
	ModIP       map[string]map[string]int64 `json:"mod_ip,omitempty"`
	Arc         map[string]*arcSrc          `json:"arc,omitempty"`

	AttacksFiltered bool `json:"attacks_filtered,omitempty"`

	uvSet
	Sample      *uvSample `json:"uv_sample_v1,omitempty"`
	Period      periodUV  `json:"uv_hll_v1,omitempty"`
	PeriodKeyID uint64    `json:"uv_hll_key,omitempty"`
	sealed      bool      `json:"-"`
}

func newBucket(hour int64) *hourBucket {
	return &hourBucket{
		TS: hour, Status: map[int]int64{}, OS: map[string]int64{}, Browser: map[string]int64{},
		Tool: map[string]int64{}, Referer: map[string]int64{}, RefererPage: map[string]int64{},
		Host: map[string]int64{}, Path: map[string]int64{}, Page: map[string]int64{},
		Country: map[string]int64{}, CnBlock: map[string]int64{}, Prov: map[string]int64{}, ProvBlock: map[string]int64{},
		Module: map[string]int64{}, Category: map[string]int64{}, AttackIP: map[string]int64{},
		AtkPath: map[string]int64{}, AtkHost: map[string]int64{},
		ModIP: map[string]map[string]int64{}, Arc: map[string]*arcSrc{}, AttacksFiltered: true,
	}
}

func incMap(m map[string]int64, k string) {
	if k == "" {
		return
	}
	if v, ok := m[k]; ok {
		m[k] = v + 1
	} else if len(m) < mapCap {
		m[k] = 1
	}
}

// ReqStat 单请求维度（ServeHTTP 收尾埋点）
type ReqStat struct {
	IP, Host, Path, Page, UA, Referer, RefererPage string
	Status                                         int
	Blocked                                        bool
}

// EvStat 单安全事件维度（logAttack 埋点，geo 已含回退坐标）
type EvStat struct {
	IP, Action, Msg string
	RuleID, Status  int
	Country, City   string
	Lat, Lon        float64
	URL, Domain     string
}

// geoLookup 抽象地理查询，便于单测用探针验证查询在全局锁外执行
type geoLookup interface {
	CityInfo(ip string) GeoCity
}

type analyticsStore interface {
	AnalyticsKey() []byte
	SaveAnalyticsWorker(ts int64, worker, data string) error
	EachAnalyticsPart(since int64, exclude string, visit func(int64, string, bool)) error
	RepairAnalyticsHour(ts int64, original, repaired string) error
	PruneAnalytics(before int64) error
	EachAttackForAnalytics(from, to time.Time, fn func(store.AttackLog)) error
}

type Analytics struct {
	uvKey        []byte
	uvHashers    sync.Pool
	periodKeyID  uint64
	flushMu      sync.Mutex // orders checkpoints from the same writer, including rotation
	worker       string
	started      int64
	refreshSince int64
	external     []*hourBucket
	pending      []*hourBucket
	mu           sync.Mutex
	st           analyticsStore
	geo          geoLookup
	cur          *hourBucket
	hist         []*hourBucket
	secs         [120]SecPoint // 秒级环形桶（仅内存，重启清零），支撑实时 QPS
}

func NewAnalytics(st analyticsStore, geo *GeoIP) *Analytics {
	hour := hourOf(time.Now())
	key := st.AnalyticsKey()
	a := &Analytics{
		st: st, cur: newBucket(hour), worker: rand.Text(), started: hour,
		refreshSince: hour - 3600, uvKey: key, periodKeyID: uvHash(key, -2, "period-key"),
	}
	if geo != nil {
		a.geo = geo // 仅在非 nil 时装箱，避免接口包裹 nil 指针后判空失效
	}
	if err := a.refreshExternal(time.Now().Add(-keepHours * time.Hour).Unix()); err != nil {
		log.Printf("读取历史统计失败: %v", err)
		a.refreshSince = time.Now().Add(-keepHours * time.Hour).Unix()
	}
	return a
}

func (a *Analytics) refreshExternal(since int64) error {
	var parts []*hourBucket
	var repairs []func() error
	err := a.st.EachAnalyticsPart(since, a.worker, func(ts int64, data string, legacy bool) {
		b := &hourBucket{sealed: true}
		if json.Unmarshal([]byte(data), b) != nil || b.TS != ts {
			return
		}
		parts = append(parts, b)
		if legacy && !b.AttacksFiltered {
			repairs = append(repairs, func() error { return a.rebuildAttackStats(b, data) })
		}
	})
	if err != nil {
		return err
	}
	// Close the read cursor before repairing legacy rows on the same connection.
	for _, repair := range repairs {
		if err := repair(); err != nil {
			return err
		}
	}
	a.mu.Lock()
	cut := time.Now().Add(-keepHours * time.Hour).Unix()
	for _, b := range a.external {
		if b.TS >= cut && b.TS < since {
			parts = append(parts, b)
		}
	}
	a.external = parts
	a.mu.Unlock()
	return nil
}

// rebuildAttackStats 利用保留的原始日志修复旧版混入观察事件的攻击汇总。
func (a *Analytics) rebuildAttackStats(b *hourBucket, original string) error {
	if len(b.Module) == 0 {
		b.AttacksFiltered = true
		return nil
	}
	from := time.Unix(b.TS, 0)
	rebuilt := newBucket(b.TS)
	err := a.st.EachAttackForAnalytics(from, from.Add(time.Hour), func(l store.AttackLog) {
		var geo GeoCity
		if a.geo != nil {
			geo = a.geo.CityInfo(l.ClientIP)
		}
		if geo.Country == "" {
			geo.Country = l.Country
		}
		lat, lon := geo.Coordinates()
		rebuilt.recordAttack(EvStat{IP: l.ClientIP, Action: l.Action, Msg: l.Msg, RuleID: l.RuleID, Status: l.Status,
			Country: geo.Country, City: geo.City, Lat: lat, Lon: lon, URL: l.URL, Domain: l.Domain})
	})
	if err != nil {
		return err
	}
	b.Module, b.Category, b.AttackIP = rebuilt.Module, rebuilt.Category, rebuilt.AttackIP
	b.AtkPath, b.AtkHost, b.ModIP, b.Arc = rebuilt.AtkPath, rebuilt.AtkHost, rebuilt.ModIP, rebuilt.Arc
	b.AttacksFiltered = true
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return a.st.RepairAnalyticsHour(b.TS, original, string(data))
}

func hourOf(t time.Time) int64 {
	return t.Unix() / 3600 * 3600
}

// touch 调用方持锁；跨小时则封存当前桶，并返回待落盘的封存桶（调用方解锁后写库）
func (a *Analytics) touch() (cur, sealed *hourBucket) {
	return a.touchHour(hourOf(time.Now()))
}

func (a *Analytics) touchHour(now int64) (cur, sealed *hourBucket) {
	if a.cur.TS != now {
		old := a.cur
		a.sealLocked(old)
		a.cur = newBucket(now)
		return a.cur, old
	}
	return a.cur, nil
}

// sealLocked 只做内存操作：封存后桶不可变，序列化与写库在锁外进行
func (a *Analytics) sealLocked(b *hourBucket) {
	if b.sealed || (b.Req == 0 && len(b.Module) == 0) {
		return
	}
	b.UV = b.count()
	b.Sample = b.sample()
	b.ips = nil
	b.sealed = true
	a.hist = append(a.hist, b)
	a.pending = append(a.pending, b)
}

// persistSealed 锁外落盘封存桶（不可变，序列化安全），避免磁盘 I/O 停顿请求路径
func (a *Analytics) persistSealed(b *hourBucket) {
	a.flushMu.Lock()
	defer a.flushMu.Unlock()
	if err := a.flushSealed(); err != nil {
		log.Printf("分析桶落盘失败(ts=%d): %v", b.TS, err)
	}
	if err := a.st.PruneAnalytics(time.Now().Add(-keepHours * time.Hour).Unix()); err != nil {
		log.Printf("分析数据清理失败: %v", err)
	}
}

// Failed (including ambiguously acknowledged) writes remain retryable. Replaying
// the same cumulative contribution replaces exactly the same writer's row.
func (a *Analytics) flushSealed() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for len(a.pending) > 0 {
		b := a.pending[0]
		a.mu.Unlock()
		data, err := json.Marshal(b)
		if err == nil {
			err = a.st.SaveAnalyticsWorker(b.TS, a.worker, string(data))
		}
		a.mu.Lock()
		if err != nil {
			return err
		}
		a.pending = a.pending[1:]
	}
	return nil
}

// Persist 周期落盘当前桶（重启最多丢一个 tick 间隔的数据）
func (a *Analytics) Persist() error {
	a.flushMu.Lock()
	defer a.flushMu.Unlock()
	a.mu.Lock()
	a.touch()
	cut := time.Now().Add(-keepHours * time.Hour).Unix()
	for len(a.hist) > 0 && a.hist[0].TS < cut {
		a.hist[0] = nil
		a.hist = a.hist[1:]
	}
	for len(a.pending) > 0 && a.pending[0].TS < cut {
		a.pending[0] = nil
		a.pending = a.pending[1:]
	}
	a.mu.Unlock()
	pruneErr := a.st.PruneAnalytics(cut)
	if err := a.flushSealed(); err != nil {
		return errors.Join(err, pruneErr)
	}
	a.mu.Lock()
	b := a.cur
	if b.Req == 0 && len(b.Module) == 0 {
		a.mu.Unlock()
		return errors.Join(pruneErr, a.refreshExternal(max(a.refreshSince, cut)))
	}
	b.UV = b.count()
	b.Sample = b.sample()
	// 当前桶仍被并发写入，必须持锁序列化；仅写库移出锁外
	data, err := json.Marshal(b)
	a.mu.Unlock()
	if err != nil {
		log.Printf("分析桶序列化失败(ts=%d): %v", b.TS, err)
		return err
	}
	if err := a.st.SaveAnalyticsWorker(b.TS, a.worker, string(data)); err != nil {
		log.Printf("分析桶落盘失败(ts=%d): %v", b.TS, err)
		return err
	}
	return errors.Join(pruneErr, a.refreshExternal(max(a.refreshSince, cut)))
}

func (a *Analytics) Record(rs ReqStat) {
	if a == nil {
		return
	}
	// UA 分类与地理查询在锁外完成（对齐 logAttack 模式），锁内只做计数，
	// 避免所有请求在单个互斥锁上串行化
	os, browser, tool := classifyUA(rs.UA)
	var g GeoCity
	if a.geo != nil {
		g = a.geo.CityInfo(rs.IP)
	}
	hashHour := hourOf(time.Now())
	visitor, periodHash := a.visitorHashes(hashHour, rs.IP)
	a.mu.Lock()
	nowSec := time.Now().Unix()
	slot := nowSec % int64(len(a.secs))
	if a.secs[slot].TS != nowSec {
		a.secs[slot] = SecPoint{TS: nowSec}
	}
	a.secs[slot].Req++
	if rs.Blocked {
		a.secs[slot].Blocked++
	}
	b, sealed := a.touch()
	b.Req++
	if rs.Blocked {
		b.Blocked++
	}
	switch {
	case rs.Status >= 400 && rs.Status < 500:
		b.C4xx++
	case rs.Status >= 500:
		b.C5xx++
	}
	if b.TS != hashHour {
		visitor = uvHash(a.uvKey, b.TS, rs.IP)
	}
	b.add(visitor)
	if b.Period == nil {
		b.Period = make(periodUV, periodRegisters)
		b.PeriodKeyID = a.periodKeyID
	}
	b.Period.add(periodHash)
	if v, ok := b.Status[rs.Status]; ok {
		b.Status[rs.Status] = v + 1
	} else if len(b.Status) < 64 {
		b.Status[rs.Status] = 1
	}
	incMap(b.OS, os)
	incMap(b.Browser, browser)
	incMap(b.Tool, tool)
	incMap(b.Referer, rs.Referer)
	incMap(b.RefererPage, rs.RefererPage)
	incMap(b.Host, rs.Host)
	incMap(b.Path, rs.Path)
	incMap(b.Page, rs.Page)
	country := g.Country
	if country == "" {
		country = "UNKNOWN"
	}
	incMap(b.Country, country)
	if rs.Blocked {
		incMap(b.CnBlock, country)
	}
	if country == "CN" && g.Region != "" {
		incMap(b.Prov, g.Region)
		if rs.Blocked {
			incMap(b.ProvBlock, g.Region)
		}
	}
	a.mu.Unlock()
	if sealed != nil {
		a.persistSealed(sealed)
	}
}

func (a *Analytics) Event(ev EvStat) {
	if a == nil || ev.Status == http.StatusOK {
		return
	}
	a.mu.Lock()
	b, sealed := a.touch()
	b.recordAttack(ev)
	a.mu.Unlock()
	if sealed != nil {
		a.persistSealed(sealed)
	}
}

func (b *hourBucket) recordAttack(ev EvStat) {
	mod := moduleOf(ev.Action)
	incMap(b.Module, mod)
	if ev.Status == http.StatusTooManyRequests {
		incMap(b.Module, "人机验证")
	}
	incMap(b.Category, categoryOf(ev.Action, ev.RuleID, ev.Msg))
	incMap(b.AttackIP, ev.IP)
	path, _, _ := strings.Cut(ev.URL, "?")
	incMap(b.AtkPath, truncStr(path, pathMaxLen))
	incMap(b.AtkHost, ev.Domain)
	if m, ok := b.ModIP[mod]; ok {
		incMap(m, ev.IP)
	} else if len(b.ModIP) < mapCap {
		b.ModIP[mod] = map[string]int64{ev.IP: 1}
	}
	if ev.Lat != 0 || ev.Lon != 0 {
		label := ev.City
		if label == "" {
			label = CountryDisplayName(ev.Country)
		}
		if label == "" {
			label = ev.IP
		}
		if s, ok := b.Arc[label]; ok {
			s.N++
		} else if len(b.Arc) < mapCap {
			b.Arc[label] = &arcSrc{Label: label, Country: ev.Country, Lat: ev.Lat, Lon: ev.Lon}
			b.Arc[label].N = 1
		}
	}
}

func moduleOf(action string) string {
	switch action {
	case "waf", "semantic", "resp":
		return "攻击防护"
	case "blacklist":
		return "IP 黑名单"
	case "reputation":
		return "信誉封禁"
	case "cc", "cc_ban", "auto_shield":
		return "CC 限流"
	case "bot":
		return "Bot 防护"
	case "dynamic":
		return "动态防护"
	case "custom":
		return "自定义规则"
	case "geo":
		return "地域管控"
	case "api_schema":
		return "API 契约"
	}
	return action
}

func categoryOf(action string, ruleID int, msg string) string {
	switch action {
	case "bot":
		return "Bot 爬虫"
	case "cc", "cc_ban":
		return "CC 攻击"
	case "auto_shield":
		return "接口自动加盾"
	case "blacklist", "reputation", "geo":
		return "访问控制"
	case "dynamic":
		return "动态防护"
	case "custom":
		return "自定义规则"
	case "api_schema":
		return "API 契约"
	case "resp":
		return "信息泄露"
	}
	switch {
	case ruleID == 100200 || (ruleID >= 942000 && ruleID < 943000):
		return "SQL 注入"
	case ruleID == 100201 || (ruleID >= 941000 && ruleID < 942000):
		return "XSS"
	case ruleID == 100203 || (ruleID >= 932000 && ruleID < 933000):
		return "命令注入"
	case ruleID == 100202 || (ruleID >= 930000 && ruleID < 931000):
		return "目录穿越"
	case ruleID >= 933000 && ruleID < 935000:
		return "代码注入"
	case ruleID >= 951000 && ruleID < 953000:
		return "信息泄露"
	case ruleID >= 920000 && ruleID < 921000:
		return "协议异常"
	}
	if strings.Contains(msg, "SQL") {
		return "SQL 注入"
	}
	if strings.Contains(msg, "XSS") {
		return "XSS"
	}
	return "其他"
}

// classifyUA 从 User-Agent 提取操作系统 / 浏览器 / 自动化工具签名（复用 Bot 特征库）
func classifyUA(ua string) (os, browser, tool string) {
	low := strings.ToLower(ua)
	switch {
	case strings.Contains(low, "windows"):
		os = "Windows"
	case strings.Contains(low, "android"):
		os = "Android"
	case strings.Contains(low, "iphone"), strings.Contains(low, "ipad"):
		os = "iOS"
	case strings.Contains(low, "macintosh"):
		os = "macOS"
	case strings.Contains(low, "linux"):
		os = "Linux"
	default:
		os = "其他"
	}
	switch {
	case strings.Contains(low, "edg/"):
		browser = "Edge"
	case strings.Contains(low, "opr/"):
		browser = "Opera"
	case strings.Contains(low, "firefox"):
		browser = "Firefox"
	case strings.Contains(low, "chrome"):
		browser = "Chrome"
	case strings.Contains(low, "safari"):
		browser = "Safari"
	default:
		browser = "其他"
	}
	if kind, sig := classifyBotUA(ua); kind != "" {
		tool = sig
	}
	return
}

func externalReferer(referer, selfHost string) (host, page string) {
	if referer == "" || len(referer) > referMaxLen*4 {
		return "", ""
	}
	u, err := url.Parse(referer)
	if err != nil || u.Host == "" {
		return "", ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", ""
	}
	host = strings.ToLower(u.Hostname())
	if host == "" || host == strings.ToLower(stripPort(selfHost)) {
		return "", ""
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	page = truncStr(scheme+"://"+strings.ToLower(u.Host)+path, pageMaxLen)
	return host, page
}

func visitedPage(secure bool, host, path string) string {
	if host == "" {
		return ""
	}
	scheme := "http"
	if secure {
		scheme = "https"
	}
	if path == "" || path[0] != '/' {
		path = "/" + path
	}
	return truncStr(scheme+"://"+host+path, pageMaxLen)
}

type KV struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

type GeoKV struct {
	Key     string  `json:"key"`
	Name    string  `json:"name"`
	Count   int64   `json:"count"`
	Blocked int64   `json:"blocked"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
}

type AnaHourPoint struct {
	TS         int64            `json:"ts"`
	Unobserved bool             `json:"unobserved,omitempty"`
	Req        int64            `json:"req"`
	Blocked    int64            `json:"blocked"`
	UV         int64            `json:"uv"`
	C4xx       int64            `json:"c4xx"`
	C5xx       int64            `json:"c5xx"`
	Modules    map[string]int64 `json:"modules"`
	Categories map[string]int64 `json:"categories"`
}

type AnaTotals struct {
	Req         int64   `json:"req"`
	Blocked     int64   `json:"blocked"`
	UV          int64   `json:"uv"`
	UVHourlySum bool    `json:"uv_hourly_sum,omitempty"`
	C4xx        int64   `json:"c4xx"`
	C5xx        int64   `json:"c5xx"`
	BlockRate   float64 `json:"block_rate"`
	Rate4xx     float64 `json:"rate_4xx"`
	Rate5xx     float64 `json:"rate_5xx"`
}

type AnaSnapshot struct {
	Hours       []AnaHourPoint  `json:"hours"`
	Totals      AnaTotals       `json:"totals"`
	Status      []KV            `json:"status"`
	OS          []KV            `json:"os"`
	Browser     []KV            `json:"browser"`
	Tool        []KV            `json:"tool"`
	Referer     []KV            `json:"referer"`
	RefererPage []KV            `json:"referer_page"`
	Host        []KV            `json:"host"`
	Path        []KV            `json:"path"`
	Page        []KV            `json:"page"`
	Countries   []GeoKV         `json:"countries"`
	Provinces   []GeoKV         `json:"provinces"`
	Modules     []KV            `json:"modules"`
	Categories  []KV            `json:"categories"`
	AttackIPs   []KV            `json:"attack_ips"`
	AttackPaths []KV            `json:"attack_paths"`
	AttackHosts []KV            `json:"attack_hosts"`
	ModuleIPs   map[string][]KV `json:"module_ips"`
	Arcs        []GeoKV         `json:"arcs"`
	ArcSrcs     int             `json:"arc_srcs"` // 攻击源地域总数（arcs 按 arcTopN 截断前的去重数）
}

func topKV(m map[string]int64, n int) []KV {
	out := make([]KV, 0, len(m))
	for k, v := range m {
		out = append(out, KV{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func mergeAdd(dst map[string]int64, src map[string]int64) {
	for k, v := range src {
		dst[k] += v
	}
}

// Snapshot 聚合最近 hours 小时的小时桶（含当前未封存桶）
func (a *Analytics) Snapshot(hours int) *AnaSnapshot {
	if a == nil {
		return &AnaSnapshot{}
	}
	if hours < 1 {
		hours = 1
	}
	if hours > keepHours {
		hours = keepHours
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := hourOf(time.Now())
	cut := now - int64(hours-1)*3600
	firstHour := max(cut, a.started)

	s := &AnaSnapshot{ModuleIPs: map[string][]KV{}}
	status := map[int]int64{}
	osM, brM, toolM := map[string]int64{}, map[string]int64{}, map[string]int64{}
	refM, refPageM := map[string]int64{}, map[string]int64{}
	hostM, pathM, pageM := map[string]int64{}, map[string]int64{}, map[string]int64{}
	cnM, cnB, provM, provB := map[string]int64{}, map[string]int64{}, map[string]int64{}, map[string]int64{}
	modM, catM, atkM := map[string]int64{}, map[string]int64{}, map[string]int64{}
	atkPathM, atkHostM := map[string]int64{}, map[string]int64{}
	modIP := map[string]map[string]int64{}
	arcs := map[string]*arcSrc{}

	all := append(append([]*hourBucket{}, a.hist...), a.cur)
	all = append(all, a.external...)
	hoursByTS := make(map[int64]*AnaHourPoint)
	firstSamples := make(map[int64]*uvSample)
	unions := make(map[int64]*uvSet)
	var period periodUV
	for _, bk := range all {
		if bk.TS < cut || bk.TS > now {
			continue
		}
		firstHour = min(firstHour, bk.TS)
		if (bk.Req > 0 || bk.UV > 0) && !s.Totals.UVHourlySum {
			if len(bk.Period) != periodRegisters || bk.PeriodKeyID != a.periodKeyID {
				// Old checkpoints cannot participate in a cross-hour union.
				s.Totals.UVHourlySum = true
			} else if hours > 1 {
				if period == nil {
					period = make(periodUV, periodRegisters)
				}
				period.merge(bk.Period)
			}
		}
		// 当前桶的 map 仍会被并发写入，快照必须深拷贝
		h := hoursByTS[bk.TS]
		if h == nil {
			h = &AnaHourPoint{TS: bk.TS, Modules: map[string]int64{}, Categories: map[string]int64{}}
			hoursByTS[bk.TS] = h
		}
		h.Req += bk.Req
		h.Blocked += bk.Blocked
		sample := bk.Sample
		if !bk.sealed {
			sample = bk.sample()
		}
		if sample != nil {
			if first := firstSamples[bk.TS]; first == nil {
				firstSamples[bk.TS] = sample
			} else {
				if unions[bk.TS] == nil {
					unions[bk.TS] = &uvSet{}
					unions[bk.TS].merge(first)
				}
				unions[bk.TS].merge(sample)
			}
		} else {
			h.UV += bk.UV // Scalar-only historical contributions have unknown overlap.
		}
		h.C4xx += bk.C4xx
		h.C5xx += bk.C5xx
		mergeAdd(h.Modules, bk.Module)
		mergeAdd(h.Categories, bk.Category)
		s.Totals.Req += bk.Req
		s.Totals.Blocked += bk.Blocked
		s.Totals.C4xx += bk.C4xx
		s.Totals.C5xx += bk.C5xx
		for k, v := range bk.Status {
			status[k] += v
		}
		mergeAdd(osM, bk.OS)
		mergeAdd(brM, bk.Browser)
		mergeAdd(toolM, bk.Tool)
		mergeAdd(refM, bk.Referer)
		mergeAdd(refPageM, bk.RefererPage)
		mergeAdd(hostM, bk.Host)
		mergeAdd(pathM, bk.Path)
		mergeAdd(pageM, bk.Page)
		mergeAdd(cnM, bk.Country)
		mergeAdd(cnB, bk.CnBlock)
		mergeAdd(provM, bk.Prov)
		mergeAdd(provB, bk.ProvBlock)
		mergeAdd(modM, bk.Module)
		mergeAdd(catM, bk.Category)
		mergeAdd(atkM, bk.AttackIP)
		for rawPath, count := range bk.AtkPath {
			path, _, _ := strings.Cut(rawPath, "?")
			atkPathM[path] += count
		}
		mergeAdd(atkHostM, bk.AtkHost)
		for mod, ips := range bk.ModIP {
			if _, ok := modIP[mod]; !ok {
				modIP[mod] = map[string]int64{}
			}
			mergeAdd(modIP[mod], ips)
		}
		for k, v := range bk.Arc {
			if cur, ok := arcs[k]; ok {
				cur.N += v.N
			} else {
				cp := *v
				arcs[k] = &cp
			}
		}
	}
	activeHours := 0
	for ts := firstHour; ts <= now; ts += 3600 {
		point := hoursByTS[ts]
		if point == nil {
			// The live worker observes idle hours. Older holes may be downtime.
			s.Hours = append(s.Hours, AnaHourPoint{TS: ts, Unobserved: ts < a.started})
			continue
		}
		if point.Req > 0 {
			activeHours++
		}
		if u := unions[point.TS]; u != nil {
			point.UV += u.count()
		} else if first := firstSamples[point.TS]; first != nil {
			point.UV += int64(len(first.Hashes)) << first.Level
		}
		s.Totals.UV += point.UV
		s.Hours = append(s.Hours, *point)
	}
	if activeHours > 1 && !s.Totals.UVHourlySum {
		s.Totals.UV = min(period.count(), s.Totals.Req)
	}
	if s.Totals.Req > 0 {
		s.Totals.BlockRate = round2(float64(s.Totals.Blocked) * 100 / float64(s.Totals.Req))
		s.Totals.Rate4xx = round2(float64(s.Totals.C4xx) * 100 / float64(s.Totals.Req))
		s.Totals.Rate5xx = round2(float64(s.Totals.C5xx) * 100 / float64(s.Totals.Req))
	}
	stKv := make([]KV, 0, len(status))
	for k, v := range status {
		stKv = append(stKv, KV{Key: itoa(k), Count: v})
	}
	sort.Slice(stKv, func(i, j int) bool { return stKv[i].Count > stKv[j].Count })
	s.Status = stKv
	s.OS = topKV(osM, 8)
	s.Browser = topKV(brM, 8)
	s.Tool = topKV(toolM, 10)
	s.Referer = topKV(refM, trafficTopN)
	s.RefererPage = topKV(refPageM, trafficTopN)
	s.Host = topKV(hostM, trafficTopN)
	s.Path = topKV(pathM, topN)
	s.Page = topKV(pageM, trafficTopN)
	for code, c := range cnM {
		cent := countryCentroid[code]
		s.Countries = append(s.Countries, GeoKV{Key: code, Name: CountryDisplayName(code), Count: c, Blocked: cnB[code], Lat: cent[0], Lon: cent[1]})
	}
	sort.Slice(s.Countries, func(i, j int) bool { return s.Countries[i].Count > s.Countries[j].Count })
	for name, cnt := range provM {
		label := (GeoCity{Country: "CN", Region: name}).LocalizedRegion()
		s.Provinces = append(s.Provinces, GeoKV{Key: name, Name: label, Count: cnt, Blocked: provB[name]})
	}
	// 地域榜会在访问量和拦截量之间切换，由前端按选中指标截取前十。
	sort.Slice(s.Provinces, func(i, j int) bool { return s.Provinces[i].Count > s.Provinces[j].Count })
	s.Modules = topKV(modM, 12)
	s.Categories = topKV(catM, 10)
	s.AttackIPs = topKV(atkM, topN)
	s.AttackPaths = topKV(atkPathM, topN)
	s.AttackHosts = topKV(atkHostM, topN)
	for mod, ips := range modIP {
		s.ModuleIPs[mod] = topKV(ips, 5)
	}
	arcList := make([]*arcSrc, 0, len(arcs))
	for _, v := range arcs {
		arcList = append(arcList, v)
	}
	sort.Slice(arcList, func(i, j int) bool { return arcList[i].N > arcList[j].N })
	s.ArcSrcs = len(arcList)
	if len(arcList) > arcTopN {
		arcList = arcList[:arcTopN]
	}
	for _, v := range arcList {
		s.Arcs = append(s.Arcs, GeoKV{Key: v.Label, Name: v.Label, Count: v.N, Lat: v.Lat, Lon: v.Lon})
	}
	return s
}

func round2(f float64) float64 {
	return float64(int64(f*100+0.5)) / 100
}

// SecPoint 单秒请求计数
type SecPoint struct {
	TS      int64 `json:"ts"`
	Req     int64 `json:"req"`
	Blocked int64 `json:"blocked"`
}

// QPSSnapshot 实时速率快照：最近完整秒的原始值 + 5s 滚动均值 + 60s 峰值
type QPSSnapshot struct {
	TS         int64      `json:"ts"`
	QPS        float64    `json:"qps"`
	BlockedQPS float64    `json:"blocked_qps"`
	Peak       int64      `json:"peak"`
	Req        int64      `json:"req"`
	Blocked    int64      `json:"blocked"`
	Series     []SecPoint `json:"series,omitempty"`
}

// QPS 返回实时速率；withSeries 时附带近 60 个完整秒的序列（升序），供前端曲线播种
func (a *Analytics) QPS(withSeries bool) *QPSSnapshot {
	if a == nil {
		return &QPSSnapshot{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.qpsAt(time.Now().Unix(), withSeries)
}

func (a *Analytics) qpsAt(now int64, withSeries bool) *QPSSnapshot {
	last := now - 1
	s := &QPSSnapshot{TS: last}
	n := int64(len(a.secs))
	var sum5, sumB5 int64
	for i := int64(0); i < 60; i++ {
		ts := last - i
		slot := ts % n
		if slot < 0 {
			slot += n
		}
		var req, blk int64
		if a.secs[slot].TS == ts {
			req, blk = a.secs[slot].Req, a.secs[slot].Blocked
		}
		if i == 0 {
			s.Req, s.Blocked = req, blk
		}
		if i < 5 {
			sum5 += req
			sumB5 += blk
		}
		if req > s.Peak {
			s.Peak = req
		}
		if withSeries {
			s.Series = append(s.Series, SecPoint{TS: ts, Req: req, Blocked: blk})
		}
	}
	if withSeries {
		for i, j := 0, len(s.Series)-1; i < j; i, j = i+1, j-1 {
			s.Series[i], s.Series[j] = s.Series[j], s.Series[i]
		}
	}
	s.QPS = round2(float64(sum5) / 5)
	s.BlockedQPS = round2(float64(sumB5) / 5)
	return s
}

// qpsLoop 每秒向 SSE 订阅者推送速率帧（帧体小、复用既有长连接，不加轮询压力）
func (p *Proxy) broadcastQPS() {
	s := p.Ana.QPS(false)
	p.Hub.Broadcast(map[string]any{
		"type": "qps", "ts": s.TS, "qps": s.QPS, "blocked_qps": s.BlockedQPS,
		"peak": s.Peak, "req": s.Req, "blocked": s.Blocked,
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
