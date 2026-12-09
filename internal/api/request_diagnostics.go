package api

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"niubwaf/internal/proxy"
)

var requestDiagnosticID = regexp.MustCompile(`^[0-9a-f]{12}$`)

func (a *API) requestDiagnostics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("id")))
	if !requestDiagnosticID.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "请求 ID 应为 12 位十六进制字符")
		return
	}
	if a.Proxy != nil {
		if d, found := a.Proxy.FindRequestDiagnostic(id); found {
			writeJSON(w, d)
			return
		}
	}

	d, err := a.historicalRequestDiagnostic(r, id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "未找到该请求。近期诊断仅保留在接收请求的节点内存中，过期或服务重启后只可查询留存的防护事件")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取请求诊断失败")
		return
	}
	writeJSON(w, d)
}

func (a *API) historicalRequestDiagnostic(r *http.Request, id string) (proxy.RequestDiagnostic, error) {
	d := proxy.RequestDiagnostic{ReqID: id, Historical: true, Source: "waf"}
	item, err := a.Store.AttackByRequestID(r.Context(), id)
	if err != nil {
		return d, err
	}
	d.Domain, d.Method, d.Module = item.Domain, item.Method, item.Action
	// Legacy rows may contain a complete request target, including private query data.
	target, _, _ := strings.Cut(item.URL, "?")
	target, _, _ = strings.Cut(target, "#")
	if u, err := url.ParseRequestURI(target); err == nil {
		d.Path = u.EscapedPath()
	}
	d.RuleID, d.Status = item.RuleID, item.Status
	d.TS, _ = time.ParseInLocation(time.DateTime, item.Ts, time.Local)
	d.Outcome = "blocked"
	d.Reason = proxy.DiagnosticRuleReason(d.Module, d.Status)
	switch {
	case d.Status == http.StatusOK:
		d.Source, d.Outcome, d.Status = "unknown", "observed", 0
		d.Reason = "仅留存规则观察事件，最终响应和回源状态没有记录"
		d.Observations = []proxy.DiagnosticObservation{{Module: d.Module, RuleID: d.RuleID}}
		d.Module, d.RuleID = "", 0
	case d.Status >= 300 && d.Status < 400:
		d.Outcome = "redirected"
	case d.Status == http.StatusTooManyRequests && strings.Contains(item.Msg, "触发人机验证"):
		d.Outcome = "challenged"
	case d.Status == 0:
		d.Source, d.Outcome = "unknown", "unknown"
	}
	if d.Module == "resp" {
		d.UpstreamAttempted = true
	}
	if d.Outcome != "observed" {
		d.SetAttackDescription(item.Action, item.RuleID, item.Msg)
	}
	return d, nil
}
