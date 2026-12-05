package api

import (
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func (a *API) ipPolicyLookup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query["site_id"]) != 1 || len(query["ip"]) != 1 {
		writeErr(w, http.StatusBadRequest, "需要一个站点 ID 和一个客户端 IP")
		return
	}
	siteID, err := strconv.ParseInt(query.Get("site_id"), 10, 64)
	if err != nil || siteID <= 0 {
		writeErr(w, http.StatusBadRequest, "站点 ID 无效")
		return
	}
	ip := net.ParseIP(strings.TrimSpace(query.Get("ip")))
	if ip == nil {
		writeErr(w, http.StatusBadRequest, "请输入有效的 IPv4 或 IPv6 地址")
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
	if a.Proxy != nil {
		if policy, ok := a.Proxy.LookupIPPolicy(siteID, site.Domain, ip.String()); ok {
			writeJSON(w, policy)
			return
		}
	}
	writeErr(w, http.StatusServiceUnavailable, "站点策略尚未加载，请稍后重试")
}
