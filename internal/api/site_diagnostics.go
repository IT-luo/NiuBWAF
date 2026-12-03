package api

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// Bound manual origin checks independently of request routing and health polling.
var siteDiagnosticSlots = make(chan struct{}, 2)

func (a *API) siteDiagnostics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeErr(w, http.StatusMethodNotAllowed, "请求方法不受支持")
		return
	}
	if r.Method == http.MethodPost && (r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		writeErr(w, http.StatusBadRequest, "源站检查仅使用绑定到站点的配置，无需参数")
		return
	}
	rawID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/sites/"), "/diagnostics")
	siteID, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || siteID <= 0 {
		writeErr(w, http.StatusNotFound, "站点不存在")
		return
	}
	site, err := a.Store.GetSite(siteID)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusNotFound, "站点不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取站点失败")
		return
	}
	checkOrigins := r.Method == http.MethodPost
	if checkOrigins {
		select {
		case siteDiagnosticSlots <- struct{}{}:
			defer func() { <-siteDiagnosticSlots }()
		default:
			w.Header().Set("Retry-After", "2")
			writeErr(w, http.StatusTooManyRequests, "源站检查繁忙，请稍后重试")
			return
		}
		a.audit(r, "执行站点源站检查", site.Domain)
	}
	writeJSON(w, a.Proxy.DiagnoseSite(r.Context(), site, checkOrigins))
}
