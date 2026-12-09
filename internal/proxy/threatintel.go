package proxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sync/singleflight"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"niubwaf/internal/store"
)

// 付费威胁情报框架（Phase 4）：可选接入商业情报 API，默认关闭、零密钥可运行。
// 情报仅作展示标签，不改变 A 期自动封禁判定（与 B 期 IDC/Tor 一致，避免误封合法云流量）。
// 待用户提供付费密钥后，generic provider 即插即用；后续可扩更多厂商。

const (
	threatTTL      = 24 * time.Hour  // 命中缓存有效期
	threatErrTTL   = 5 * time.Minute // 查询失败短缓存，避免反复打失败端点
	threatCacheMax = 20000
	threatBodyCap  = 64 << 10
)

// ThreatResult 归一化后的威胁标签与评分（0–100）
type ThreatResult struct {
	Unavailable bool     `json:"unavailable,omitempty"`
	Tags        []string `json:"tags"`
	Score       int      `json:"score"`
	Provider    string   `json:"provider"`
}

// ThreatProvider 厂商接入抽象，便于将来扩展专用 provider
type ThreatProvider interface {
	Name() string
	Lookup(ip string) (ThreatResult, error)
}

// genericProvider 通用 JSON HTTP 情报源：URL 模板含 {ip} 占位符，密钥走 Bearer 头。
// 响应解析容忍多种常见字段命名，归一化为标签 + 评分。
type genericProvider struct {
	name   string
	key    string
	url    string
	client *http.Client
}

func (g *genericProvider) Name() string { return g.name }

func (g *genericProvider) Lookup(ip string) (ThreatResult, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return ThreatResult{}, fmt.Errorf("情报查询需要有效 IP 地址")
	}
	endpoint := strings.ReplaceAll(g.url, "{ip}", addr.String())
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return ThreatResult{}, errors.New("情报接口地址无效")
	}
	req.Header.Set("Accept", "application/json")
	if g.key != "" {
		if req.URL.Scheme != "https" {
			return ThreatResult{}, fmt.Errorf("带凭据的情报请求要求 HTTPS")
		}
		req.Header.Set("Authorization", "Bearer "+g.key)
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return ThreatResult{}, errors.New("情报接口连接失败，请检查网络、地址和证书")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ThreatResult{}, &threatHTTPError{status: resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, threatBodyCap+1))
	if err != nil || len(body) > threatBodyCap {
		return ThreatResult{}, errors.New("情报响应读取失败或超过 64 KiB")
	}
	return decodeThreat(body, g.name)
}

type threatHTTPError struct{ status int }

func (e *threatHTTPError) Error() string {
	return fmt.Sprintf("情报接口返回 HTTP %d %s", e.status, http.StatusText(e.status))
}

// threatBoolFlags 常见布尔威胁标记，true 即归一化为同名标签
var threatBoolFlags = []string{"proxy", "vpn", "tor", "botnet", "malicious", "scanner", "hosting", "relay", "spam", "attack", "crawler"}

// parseThreatJSON 容忍顶层或单层嵌套（security/threat/data/result）的布尔标记、tags 数组与评分字段
func parseThreatJSON(body []byte, provider string) ThreatResult {
	r, _ := decodeThreat(body, provider)
	return r
}
func decodeThreat(body []byte, provider string) (ThreatResult, error) {
	recognized := false
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return ThreatResult{Provider: provider}, errors.New("情报接口未返回有效 JSON")
	}
	tagSet := map[string]bool{}
	score := 0
	walk := func(o map[string]any) {
		for _, f := range threatBoolFlags {
			if b, ok := o[f].(bool); ok {
				recognized = true
				if !b {
					continue
				}
				tagSet[f] = true
			}
		}
		if arr, ok := o["tags"].([]any); ok {
			recognized = true
			for _, t := range arr {
				if s, ok := t.(string); ok && s != "" {
					tagSet[strings.ToLower(strings.TrimSpace(s))] = true
				}
			}
		}
		for _, sk := range []string{"threat_score", "risk_score", "score", "risk", "threat_level"} {
			if v, ok := o[sk].(float64); ok {
				recognized = true
				n := int(v)
				if v > 0 && v <= 1 {
					n = int(v * 100)
				}
				if n > score {
					score = n
				}
			}
		}
	}
	walk(m)
	for _, nest := range []string{"security", "threat", "data", "result"} {
		if sub, ok := m[nest].(map[string]any); ok {
			walk(sub)
		}
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	tags := make([]string, 0, len(tagSet))
	for t := range tagSet {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	if !recognized {
		return ThreatResult{Provider: provider}, errors.New("响应缺少可识别的情报字段")
	}
	return ThreatResult{Tags: tags, Score: score, Provider: provider}, nil
}

type threatEntry struct {
	res     ThreatResult
	expires time.Time
}

// ThreatIntel 带 TTL 缓存的情报查询管理器，配置实时读自设置（改动即时生效）
type ThreatIntel struct {
	store      *store.Store
	mu         sync.Mutex
	cache      map[string]threatEntry
	active     [3]string
	generation uint64
	pending    singleflight.Group
	client     *http.Client
}

func NewThreatIntel(st *store.Store) *ThreatIntel {
	return &ThreatIntel{store: st, cache: map[string]threatEntry{}, client: &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (t *ThreatIntel) config() (provider, key, url string) {
	if t == nil || t.store == nil {
		return "off", "", ""
	}
	return t.store.IntelSettings()
}

// Enabled 仅当 provider=generic 且密钥与地址齐备才启用，否则零网络调用
func (t *ThreatIntel) Enabled() bool {
	p, k, u := t.config()
	return p == "generic" && k != "" && u != ""
}

// Probe always contacts the configured provider, including after a failed lookup.
func (t *ThreatIntel) Probe(ip string) (ThreatResult, error) {
	p, k, u := t.config()
	if p != "generic" || k == "" || u == "" {
		return ThreatResult{}, errors.New("情报接口未配置")
	}
	return (&genericProvider{name: p, key: k, url: u, client: t.client}).Lookup(ip)
}

// Rotate the cache and flight namespace together. Late responses cannot
// populate the cache for a different endpoint or credential.
func (t *ThreatIntel) syncConfigLocked() {
	p, k, u := t.config()
	cfg := [3]string{p, k, u}
	if cfg != t.active {
		clear(t.cache)
		t.generation++
		t.active = cfg
	}
}

func (t *ThreatIntel) Lookup(ip string) ThreatResult {
	if t == nil {
		return ThreatResult{}
	}
	t.mu.Lock()
	t.syncConfigLocked()
	cfg, gen := t.active, t.generation
	t.mu.Unlock()
	if cfg[0] != "generic" || cfg[1] == "" || cfg[2] == "" {
		return ThreatResult{}
	}
	value, _, _ := t.pending.Do(fmt.Sprintf("%d/%s", gen, ip), func() (any, error) {
		t.mu.Lock()
		e, ok := t.cache[ip]
		current := gen == t.generation
		t.mu.Unlock()
		if current && ok && time.Now().Before(e.expires) {
			return e.res, nil
		}
		prov := genericProvider{name: cfg[0], key: cfg[1], url: cfg[2], client: t.client}
		res, err := prov.Lookup(ip)
		ttl := threatTTL
		if err != nil {
			res = ThreatResult{Provider: cfg[0], Unavailable: true}
			ttl = threatErrTTL
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		if gen == t.generation {
			t.cache[ip] = threatEntry{res: res, expires: time.Now().Add(ttl)}
			if len(t.cache) > threatCacheMax {
				t.pruneLocked()
			}
		}
		return res, nil
	})
	return value.(ThreatResult)
}

func (t *ThreatIntel) pruneLocked() {
	now := time.Now()
	for ip, e := range t.cache {
		if now.After(e.expires) {
			delete(t.cache, ip)
		}
	}
	if len(t.cache) > threatCacheMax {
		// Evict the earliest expirations in batches to amortize sorting.
		keys := make([]string, 0, len(t.cache))
		for k := range t.cache {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return t.cache[keys[i]].expires.Before(t.cache[keys[j]].expires) })
		for _, k := range keys[:len(keys)-threatCacheMax*9/10] {
			delete(t.cache, k)
		}
	}
}

func (t *ThreatIntel) Status() map[string]any {
	t.mu.Lock()
	t.syncConfigLocked()
	p, k, u := t.active[0], t.active[1], t.active[2]
	n := len(t.cache)
	t.mu.Unlock()
	return map[string]any{
		"enabled":    p == "generic" && k != "" && u != "",
		"provider":   p,
		"key_set":    k != "",
		"url_set":    u != "",
		"cache_size": n,
	}
}
