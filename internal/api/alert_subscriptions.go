package api

import (
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"niubwaf/internal/store"
)

func (a *API) alertSubscriptions(w http.ResponseWriter, r *http.Request) {
	const base = "/api/alert/subscriptions"
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/api/alert/deliveries":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeErr(w, http.StatusMethodNotAllowed, "请求方法无效")
			return
		}
		records, err := a.Store.ListAlertDeliveries(100)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "读取投递记录失败")
			return
		}
		writeJSON(w, records)
	case base:
		switch r.Method {
		case http.MethodGet:
			items, err := a.Store.ListAlertSubscriptions()
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "读取告警订阅失败")
				return
			}
			configured := make(map[string]bool)
			blocked := []string{}
			for _, channel := range store.AlertChannels() {
				endpoint := strings.TrimSpace(a.Store.GetSetting("alert_" + channel))
				configured[channel] = store.ValidAlertEndpoint(endpoint)
				if endpoint != "" && !configured[channel] {
					blocked = append(blocked, channel)
				}
			}
			writeJSON(w, map[string]any{
				"mode": a.Store.AlertRoutingMode(), "alert_enabled": a.Store.GetSetting("alert_enabled") == "on",
				"channels": configured, "blocked_channels": blocked, "subscriptions": items,
			})
		case http.MethodPost:
			a.saveAlertSubscription(w, r, 0)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeErr(w, http.StatusMethodNotAllowed, "请求方法无效")
		}
	case base + "/mode":
		if r.Method != http.MethodPut {
			w.Header().Set("Allow", "PUT")
			writeErr(w, http.StatusMethodNotAllowed, "请求方法无效")
			return
		}
		var input struct {
			Mode string `json:"mode"`
		}
		if !decodeJSON(w, r, &input, 4096) {
			return
		}
		if input.Mode != "legacy" && input.Mode != store.AlertSubscriptionsMode {
			writeErr(w, http.StatusBadRequest, "告警投递模式无效")
			return
		}
		if input.Mode == store.AlertSubscriptionsMode {
			items, err := a.Store.ListAlertSubscriptions()
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "读取告警订阅失败")
				return
			}
			if !slices.ContainsFunc(items, func(item store.AlertSubscription) bool {
				return item.Enabled && slices.ContainsFunc(item.Channels, func(channel string) bool {
					return store.ValidAlertEndpoint(strings.TrimSpace(a.Store.GetSetting("alert_" + channel)))
				})
			}) {
				writeErr(w, http.StatusConflict, "请先启用至少一条使用有效 HTTPS 渠道的订阅")
				return
			}
		}
		settings := map[string]string{"alert_routing_mode": input.Mode}
		if err := a.Store.SetSettingsWithAudit(settings, consoleUser(r).Username, "修改告警投递模式", input.Mode); err != nil {
			writeErr(w, http.StatusInternalServerError, "保存告警投递模式失败")
			return
		}
		writeJSON(w, input)
	default:
		id, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, base+"/"), 10, 64)
		if err != nil || id < 1 {
			writeErr(w, http.StatusBadRequest, "告警订阅编号无效")
			return
		}
		switch r.Method {
		case http.MethodPut:
			a.saveAlertSubscription(w, r, id)
		case http.MethodDelete:
			if err := a.Store.DeleteAlertSubscription(id); err != nil {
				writeAlertSubscriptionError(w, err)
				return
			}
			if a.Proxy != nil {
				a.Proxy.RefreshShieldAlertRoutes()
			}
			a.audit(r, "删除告警订阅", strconv.FormatInt(id, 10))
			writeJSON(w, map[string]bool{"ok": true})
		default:
			w.Header().Set("Allow", "PUT, DELETE")
			writeErr(w, http.StatusMethodNotAllowed, "请求方法无效")
		}
	}
}

func (a *API) saveAlertSubscription(w http.ResponseWriter, r *http.Request, id int64) {
	item := store.AlertSubscription{Enabled: true}
	if !decodeJSON(w, r, &item, 4096) {
		return
	}
	item.ID = id
	if item.Enabled {
		valid := store.AlertChannels()
		for _, channel := range item.Channels {
			if !slices.Contains(valid, channel) || !store.ValidAlertEndpoint(strings.TrimSpace(a.Store.GetSetting("alert_"+channel))) {
				writeErr(w, http.StatusBadRequest, "请选择已配置的通知渠道")
				return
			}
		}
	}
	if err := a.Store.SaveAlertSubscription(&item); err != nil {
		writeAlertSubscriptionError(w, err)
		return
	}
	if a.Proxy != nil {
		a.Proxy.RefreshShieldAlertRoutes()
	}
	a.audit(r, "保存告警订阅", strconv.FormatInt(item.ID, 10))
	writeJSON(w, item)
}

func writeAlertSubscriptionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrAlertSubscriptionInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrAlertSubscriptionConflict):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, http.StatusNotFound, "告警订阅不存在")
	default:
		writeErr(w, http.StatusInternalServerError, "保存告警订阅失败")
	}
}
