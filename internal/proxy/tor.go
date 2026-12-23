package proxy

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"niubwaf/internal/torfeed"
)

//go:embed data/tor_exits.txt
var torBaseline string

const (
	torOfficialURL = torfeed.OfficialURL
	torMirrorURL   = "https://gitee.com/dklwj/NiuBWAF/raw/main/internal/proxy/data/tor_exits.txt"
	torOfficial    = "Tor Project 官方源"
	torGitee       = "国内镜像（Gitee 快照）"
	torCustom      = "自定义镜像"
)

// TorList 维护 Tor 出口节点集合，用于标记匿名出口流量
type TorList struct {
	intelRefresh
	mu         sync.RWMutex
	set        map[string]bool
	updated    string
	snapshotAt string
	source     string
	dataDir    string
}

func NewTorList(dataDir string) *TorList {
	return NewTorListContext(context.Background(), dataDir)
}

func NewTorListContext(ctx context.Context, dataDir string) *TorList {
	t := &TorList{dataDir: dataDir, source: "内置基线", updated: "内置快照"}
	t.set = parseTorLines(torBaseline)
	t.loadCache()
	t.startLoop(ctx, "intel.tor", time.Hour, t.Refresh)
	return t
}

func parseTorLines(text string) map[string]bool {
	set := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if ip := net.ParseIP(line); ip != nil {
			set[ip.String()] = true
		}
	}
	return set
}

func (t *TorList) Has(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.set[parsed.String()]
}

func (t *TorList) Status() map[string]any {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return map[string]any{"count": len(t.set), "updated": t.updated, "snapshot_at": t.snapshotAt, "source": t.source}
}

// Refresh 优先拉取 Tor 官方出口列表，失败后尝试镜像。
func (t *TorList) Refresh() {
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) >= 10 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	mirrorURL, mirrorSource := torMirrorURL, torGitee
	if configured := strings.TrimSpace(os.Getenv("NIUBWAF_TOR_MIRROR_URL")); configured != "" {
		u, err := url.Parse(configured)
		if err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil {
			mirrorURL, mirrorSource = configured, torCustom
		} else {
			log.Print("NIUBWAF_TOR_MIRROR_URL 无效，使用 Gitee 快照")
		}
	}
	t.refreshFrom(mirrorURL, mirrorSource, func(ctx context.Context, address string) (string, error) {
		return httpGetText(ctx, client, address)
	})
}

func (t *TorList) refreshFrom(mirrorURL, mirrorSource string, fetch func(context.Context, string) (string, error)) {
	if !t.begin() {
		return
	}
	defer t.writer.Unlock()
	t.task.Begin()
	ctx := t.context()
	load := func(address string) (map[string]bool, string, error) {
		body, err := fetch(ctx, address)
		if err != nil {
			return nil, "", err
		}
		set, err := torfeed.Parse(body)
		var stamp string
		if published := torfeed.SnapshotTime(body); !published.IsZero() {
			stamp = published.Format(time.RFC3339)
		}
		return set, stamp, err
	}
	source := torOfficial
	set, snapshot, err := load(torOfficialURL)
	if err != nil {
		if ctx.Err() != nil {
			t.task.End(ctx, err)
			return
		}
		log.Printf("Tor 官方源刷新失败，尝试镜像: %s", torRefreshFailure(err))
		source = mirrorSource
		set, snapshot, err = load(mirrorURL)
	}
	defer func() { t.task.End(ctx, err) }()
	if err != nil || ctx.Err() != nil {
		if ctx.Err() == nil {
			log.Printf("Tor 出口列表刷新失败（沿用现有数据）: %s", torRefreshFailure(err))
		}
		return
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	t.mu.Lock()
	t.set = set
	t.updated, t.source, t.snapshotAt = now, source, snapshot
	t.mu.Unlock()
	if err = t.saveCache(set, now, source, snapshot); err != nil {
		log.Printf("tor 内存已更新，磁盘缓存保存失败：%v", err)
	}
	log.Printf("Tor 出口列表已刷新（%s）：%d 个", source, len(set))
}

func torRefreshFailure(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "请求超时"
	}
	var requestErr *url.Error
	if errors.As(err, &requestErr) {
		return "连接或 TLS 请求失败"
	}
	return err.Error()
}

type torCache struct {
	Updated    string   `json:"updated"`
	SnapshotAt string   `json:"snapshot_at,omitempty"`
	Source     string   `json:"source,omitempty"`
	IPs        []string `json:"ips"`
}

func (t *TorList) cachePath() string { return filepath.Join(t.dataDir, "tor_cache.json") }

func (t *TorList) loadCache() {
	data, err := os.ReadFile(t.cachePath())
	if err != nil {
		return
	}
	var c torCache
	if json.Unmarshal(data, &c) != nil || len(c.IPs) == 0 {
		return
	}
	set := parseTorLines(strings.Join(c.IPs, "\n"))
	if len(set) == 0 {
		return
	}
	t.mu.Lock()
	t.set = set
	t.updated, t.source, t.snapshotAt = c.Updated, "磁盘缓存", c.SnapshotAt
	switch c.Source {
	case torOfficial, torGitee, torCustom:
		t.source += " · " + c.Source
	}
	t.mu.Unlock()
}

func (t *TorList) saveCache(set map[string]bool, updated, source, snapshot string) error {
	ips := make([]string, 0, len(set))
	for ip := range set {
		ips = append(ips, ip)
	}
	return writeIntelCache(t.cachePath(), torCache{Updated: updated, Source: source, SnapshotAt: snapshot, IPs: ips})
}
