package api

import (
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

func (a *API) activeSiteCCBans(w http.ResponseWriter, r *http.Request) {
	const pageSize = 25
	query := r.URL.Query()
	page := 1
	if raw := query.Get("page"); raw != "" {
		var err error
		page, err = strconv.Atoi(raw)
		if err != nil || page < 1 || page > 100000 {
			writeErr(w, http.StatusBadRequest, "页码无效")
			return
		}
	}
	ip := strings.TrimSpace(query.Get("ip"))
	if ip != "" {
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.Zone() != "" {
			writeErr(w, http.StatusBadRequest, "请输入有效的 IPv4 或 IPv6 地址")
			return
		}
		ip = addr.Unmap().String()
	}
	bans, err := a.Store.ListActiveSiteCCBans(r.Context(), time.Now(), ip, pageSize+1, (page-1)*pageSize)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取生效中的 CC 封禁失败")
		return
	}
	hasNext := len(bans) > pageSize
	if hasNext {
		bans = bans[:pageSize]
	}
	writeJSON(w, map[string]any{"list": bans, "has_next": hasNext})
}

func (a *API) unbanSiteCC(w http.ResponseWriter, r *http.Request) {
	var input struct {
		SiteID    int64  `json:"site_id"`
		IP        string `json:"ip"`
		RequestID string `json:"req_id"`
	}
	if !decodeJSON(w, r, &input, jsonBodyLimit) {
		return
	}
	ip, err := netip.ParseAddr(input.IP)
	if err != nil || ip.Zone() != "" || input.SiteID <= 0 || len(input.RequestID) != 12 {
		writeErr(w, http.StatusBadRequest, "站点、IP 或请求 ID 无效")
		return
	}
	released, err := a.Proxy.UnbanSiteCC(input.SiteID, ip.Unmap(), input.RequestID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "站点 CC 解封失败，请重试")
		return
	}
	if !released {
		writeErr(w, http.StatusConflict, "这条封禁已失效，请查看该 IP 的最新记录")
		return
	}
	a.audit(r, "站点 CC 解封", fmt.Sprintf("站点 ID %d，IP %s，请求 %s", input.SiteID, ip, input.RequestID))
	writeJSON(w, map[string]string{"ok": "true"})
}
