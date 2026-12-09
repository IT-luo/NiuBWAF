package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"

	"niubwaf/internal/engine"
	"niubwaf/internal/store"
)

const (
	eventGroupLimit = 10000
	eventGroupPage  = 20
	logTimeLayout   = "2006-01-02 15:04:05"
)

// Keep on-demand log scans from exhausting the shared read pool.
var eventGroupSlots = make(chan struct{}, 2)

type securityEventGroup struct {
	Key    string             `json:"key"`
	Bucket string             `json:"bucket"`
	Count  int                `json:"count"`
	Latest describedAttackLog `json:"latest"`
}

func securityEventGroupKey(entry *store.AttackLog) (string, string) {
	bucket := entry.Ts
	if len(bucket) == len(logTimeLayout) && bucket[15] >= '0' && bucket[15] <= '9' {
		bucket = bucket[:15] + string('0'+(bucket[15]-'0')/5*5) + ":00"
	}
	identity := fmt.Sprintf("%s\x00%d\x00%s\x00%s\x00%s\x00%d",
		bucket, entry.SiteID, entry.Domain, entry.ClientIP, entry.Action, entry.RuleID)
	if entry.RuleID == 0 {
		identity += fmt.Sprintf("\x00%d\x00%s", entry.Status, strings.TrimSpace(entry.Msg))
	}
	digest := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(digest[:]), bucket
}

func (a *API) securityEventGroups(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	hours := 24
	if raw := q.Get("hours"); raw != "" {
		var err error
		hours, err = strconv.Atoi(raw)
		if err != nil || (hours != 1 && hours != 24 && hours != 168) {
			writeErr(w, http.StatusBadRequest, "事件归组时间范围无效")
			return
		}
	}
	now := time.Now()
	end := now.Add(-time.Second)
	var ids store.AttackLogIDs
	snapshot := q.Get("snapshot")
	if snapshot != "" {
		parts := strings.SplitN(snapshot, ":", 3)
		if len(parts) != 3 {
			writeErr(w, http.StatusBadRequest, "此查询已过期，请重新查询")
			return
		}
		unix, timeErr := strconv.ParseInt(parts[0], 10, 64)
		sqliteID, sqliteErr := strconv.ParseInt(parts[1], 10, 64)
		fileID, fileErr := strconv.ParseInt(parts[2], 10, 64)
		end = time.Unix(unix, 0).In(now.Location())
		if timeErr != nil || sqliteErr != nil || fileErr != nil || sqliteID < 0 || fileID < 0 ||
			end.After(now) || end.Before(now.Add(-15*time.Minute)) {
			writeErr(w, http.StatusBadRequest, "此查询已过期，请重新查询")
			return
		}
		ids = store.AttackLogIDs{SQLite: sqliteID, File: fileID}
	}
	page := 1
	if raw := q.Get("page"); raw != "" {
		number, err := strconv.Atoi(raw)
		if err != nil || number < 1 || number > eventGroupLimit/eventGroupPage+1 {
			writeErr(w, http.StatusBadRequest, "页码无效")
			return
		}
		page = number
	}
	selected := q.Get("group")
	if selected != "" {
		if _, err := hex.DecodeString(selected); len(selected) != sha256.Size*2 || err != nil {
			writeErr(w, http.StatusBadRequest, "事件组无效")
			return
		}
	}
	select {
	case eventGroupSlots <- struct{}{}:
		defer func() { <-eventGroupSlots }()
	default:
		w.Header().Set("Retry-After", "2")
		writeErr(w, http.StatusTooManyRequests, "事件查询繁忙，请稍后重试")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	if snapshot == "" {
		var err error
		ids, err = a.Store.AttackLogSnapshot(ctx)
		if err != nil {
			writeEventGroupQueryError(w, err)
			return
		}
		snapshot = fmt.Sprintf("%d:%d:%d", end.Unix(), ids.SQLite, ids.File)
	}
	query := store.ReplayLogQuery{
		From: end.Add(-time.Duration(hours) * time.Hour).Format(logTimeLayout), To: end.Format(logTimeLayout),
		IP: q.Get("ip"), Domain: q.Get("domain"), Action: q.Get("action"), Limit: eventGroupLimit,
		AttackOnly: true, Through: &ids,
	}
	groups := make(map[string]*securityEventGroup)
	entries := make([]describedAttackLog, 0, eventGroupPage)
	offset := (page - 1) * eventGroupPage
	matched, total := 0, 0
	truncated, err := a.Store.QueryContext(ctx, query, func(entry *store.AttackLog) error {
		total++
		key, bucket := securityEventGroupKey(entry)
		if selected != "" {
			if key == selected {
				if matched >= offset && len(entries) < eventGroupPage {
					entry.RedactQuery()
					row := describeAttackLog(*entry)
					row.ExternalIntel = a.Proxy.ExternalBlocklistMatch(entry.ClientIP)
					entries = append(entries, row)
				}
				matched++
			}
			return nil
		}
		group := groups[key]
		if group == nil {
			group = &securityEventGroup{Key: key, Bucket: bucket}
			groups[key] = group
		}
		group.Count++
		if group.Count == 1 || entry.Ts > group.Latest.Ts {
			entry.RedactQuery()
			group.Latest = describeAttackLog(*entry)
		}
		return nil
	})
	if err != nil {
		writeEventGroupQueryError(w, err)
		return
	}
	if selected != "" {
		writeJSON(w, map[string]any{"list": entries, "total": matched, "page": page, "size": eventGroupPage, "snapshot": snapshot, "truncated": truncated})
		return
	}
	sorted := make([]*securityEventGroup, 0, len(groups))
	for _, group := range groups {
		group.Latest.ExternalIntel = a.Proxy.ExternalBlocklistMatch(group.Latest.ClientIP)
		sorted = append(sorted, group)
	}
	sort.Slice(sorted, func(i, j int) bool {
		left, right := sorted[i].Latest, sorted[j].Latest
		if left.Ts != right.Ts {
			return left.Ts > right.Ts
		}
		if left.ID != right.ID {
			return left.ID > right.ID
		}
		return sorted[i].Key < sorted[j].Key
	})
	writeJSON(w, map[string]any{
		"groups":       sorted[min(offset, len(sorted)):min(offset+eventGroupPage, len(sorted))],
		"total_groups": len(sorted), "total_events": total, "truncated": truncated,
		"page": page, "size": eventGroupPage, "snapshot": snapshot, "hours": hours,
	})
}

func writeEventGroupQueryError(w http.ResponseWriter, err error) {
	if errors.Is(err, context.DeadlineExceeded) {
		writeErr(w, http.StatusGatewayTimeout, "事件查询超时，请缩小筛选范围")
		return
	}
	writeErr(w, http.StatusInternalServerError, "读取安全事件失败")
}

func (a *API) simulateRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Draft  store.CustomRule `json:"draft"`
		Sample struct {
			IP            string `json:"ip"`
			Method        string `json:"method"`
			URI           string `json:"uri"`
			QueryRedacted bool   `json:"query_redacted"`
		} `json:"sample"`
	}
	if !decodeJSON(w, r, &body, loginBodyLimit) {
		return
	}
	compiled, ok := compileReplayDraft(w, &body.Draft)
	if !ok {
		return
	}
	if compiled.SiteID != 0 {
		if site, err := a.Store.GetSite(compiled.SiteID); err != nil || site == nil {
			writeErr(w, http.StatusBadRequest, "规则作用站点不存在")
			return
		}
	}
	sample := body.Sample
	ip, ipErr := netip.ParseAddr(sample.IP)
	uri, uriErr := url.ParseRequestURI(sample.URI)
	if ipErr != nil || ip.Zone() != "" || len(sample.Method) > 32 || !httpguts.ValidHeaderFieldName(sample.Method) ||
		uriErr != nil || len(sample.URI) > 8192 || !strings.HasPrefix(sample.URI, "/") || strings.Contains(sample.URI, "#") {
		writeErr(w, http.StatusBadRequest, "请填写有效的来源 IP、请求方法和站内路径")
		return
	}
	input := engine.RuleInput{
		ClientIP: ip.Unmap().String(), Method: sample.Method,
		Path: uri.Path, EscapedPath: uri.EscapedPath(), URL: uri.RequestURI(),
		Query: uri.Query(), QueryRedacted: sample.QueryRedacted,
	}
	if a.Proxy != nil && a.Proxy.Geo != nil {
		input.Country = a.Proxy.Geo.Country(input.ClientIP)
	}
	result := "no_match"
	switch compiled.MatchReplay(&input) {
	case engine.MatchTrue:
		result = "match"
	case engine.MatchUnknown:
		result = "unknown"
	}
	writeJSON(w, map[string]string{"result": result, "action": compiled.Action})
}
