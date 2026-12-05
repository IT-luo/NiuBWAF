package api

import (
	"net/http"
	"time"

	"niubwaf/internal/proxy"
	"niubwaf/internal/store"
)

const screenAPIPath = "/api/screen/"

func (a *API) wallboardScope() string {
	// Rotate the scope once so previously exposed wallboard tokens are rejected.
	const prefix = "wallboard-v2:"
	if a.ConsoleSessionScope != "" {
		return prefix + a.ConsoleSessionScope
	}
	return prefix + a.screenScope
}

func (a *API) wallboardSession(r *http.Request) (store.ConsoleSession, bool) {
	cookie, err := r.Cookie(proxy.WallboardCookieName)
	if err != nil || cookie.Value == "" {
		return store.ConsoleSession{}, false
	}
	session, err := a.Store.ConsoleSession(a.wallboardScope(), cookie.Value)
	return session, err == nil && session.Role == roleAdmin && !session.MustChange
}

func (a *API) wallboardConsole(r *http.Request) (consoleIdentity, int) {
	identity, ok := a.authenticatedConsole(r)
	if !ok {
		return identity, http.StatusUnauthorized
	}
	if identity.Username == rootAccount && a.ConsoleSessionScope == "" {
		identity.MustChange = a.Store.GetSetting("must_change_pass") == "on"
	}
	if identity.MustChange || !permitConsoleRequest(identity.Role, http.MethodGet, "/api/events") {
		return identity, http.StatusForbidden
	}
	return identity, http.StatusOK
}

func (a *API) setWallboardCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: proxy.WallboardCookieName, Value: token, Path: screenAPIPath, MaxAge: maxAge,
		HttpOnly: true, Secure: a.AdminTLS || r.TLS != nil, SameSite: http.SameSiteStrictMode,
	})
}

type wallboardStatus struct {
	ExpiresAt *time.Time `json:"expires_at"`
	CanStart  bool       `json:"can_start"`
	Recover   bool       `json:"recover,omitempty"`
}

func (a *API) wallboardSessionStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	identity, status := a.wallboardConsole(r)
	result := wallboardStatus{CanStart: status == http.StatusOK && identity.Role == roleAdmin}
	if session, ok := a.wallboardSession(r); ok {
		result.ExpiresAt = &session.Expires
	} else if result.CanStart {
		if cookie, err := r.Cookie(consoleEventCookie); err == nil && cookie.Value != "" {
			result.Recover, err = a.Store.HasOwnedWallboardSession(a.wallboardScope(), cookie.Value)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "无法读取只读展示状态")
				return
			}
			result.CanStart = !result.Recover
		}
	}
	writeJSON(w, result)
}

func (a *API) startWallboardSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	a.accountMu.RLock()
	defer a.accountMu.RUnlock()
	identity, status := a.wallboardConsole(r)
	if status == http.StatusUnauthorized {
		writeErr(w, status, "请先登录管理控制台")
		return
	}
	if status != http.StatusOK || identity.Role != roleAdmin {
		writeErr(w, http.StatusForbidden, "请使用已完成密码设置的管理员账号")
		return
	}
	account, err := a.lookupConsoleAccount(identity.Username)
	if err != nil || !account.Enabled || account.Role != roleAdmin || account.MustChange {
		writeErr(w, http.StatusForbidden, "管理员账号不可用")
		return
	}
	if !a.checkCSRF(w, r) {
		return
	}
	var body struct {
		DurationHours int `json:"duration_hours"`
	}
	if !decodeJSON(w, r, &body, loginBodyLimit) {
		return
	}
	if body.DurationHours != 8 && body.DurationHours != 24 {
		writeErr(w, http.StatusBadRequest, "展示时长可选 8 小时或 24 小时")
		return
	}
	if _, ok := a.wallboardSession(r); ok {
		writeErr(w, http.StatusConflict, "请先结束当前只读展示")
		return
	}
	consoleCookie, err := r.Cookie(consoleEventCookie)
	if err != nil || consoleCookie.Value == "" {
		writeErr(w, http.StatusUnauthorized, "请先登录管理控制台")
		return
	}
	duration := time.Duration(body.DurationHours) * time.Hour
	token := store.RandToken()
	session := store.ConsoleSession{
		Username: account.Username, Role: account.Role,
		Expires: time.Now().Add(duration).Truncate(time.Second),
	}
	_ = a.Store.PurgeConsoleSessions()
	created, err := a.Store.SaveWallboardSession(a.wallboardScope(), token, consoleCookie.Value, session, account.PasswordHash)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "无法开启只读展示")
		return
	}
	if !created {
		writeErr(w, http.StatusConflict, "请先结束当前只读展示")
		return
	}
	a.setWallboardCookie(w, r, token, int(duration/time.Second))
	writeJSON(w, wallboardStatus{ExpiresAt: &session.Expires, CanStart: true})
}

func (a *API) endWallboardSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Header.Get("Origin") == "" || !a.validOrigin(r) {
		writeErr(w, http.StatusForbidden, "Origin 必须与管理端同源")
		return
	}
	identity, status := a.wallboardConsole(r)
	canStart := status == http.StatusOK && identity.Role == roleAdmin
	var revoked bool
	var err error
	if cookie, cookieErr := r.Cookie(proxy.WallboardCookieName); cookieErr == nil && cookie.Value != "" {
		revoked, err = a.Store.DeleteActiveConsoleSession(a.wallboardScope(), cookie.Value)
	}
	if err == nil && !revoked && r.Header.Get("X-NiuB-CSRF") != "" {
		if !canStart {
			if status == http.StatusOK {
				status = http.StatusForbidden
			}
			writeErr(w, status, "请通过管理员会话结束只读展示")
			return
		}
		if !a.checkCSRF(w, r) {
			return
		}
		if cookie, cookieErr := r.Cookie(consoleEventCookie); cookieErr == nil && cookie.Value != "" {
			err = a.Store.DeleteOwnedWallboardSession(a.wallboardScope(), cookie.Value)
		}
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "无法结束只读展示")
		return
	}
	a.setWallboardCookie(w, r, "", -1)
	writeJSON(w, wallboardStatus{CanStart: canStart})
}

func (a *API) wallboardAuthorized(w http.ResponseWriter, r *http.Request) bool {
	if _, ok := a.wallboardSession(r); ok {
		return true
	}
	_, status := a.wallboardConsole(r)
	if status != http.StatusOK {
		writeErr(w, status, "大屏会话不可用")
		return false
	}
	return true
}

func (a *API) wallboardData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.wallboardAuthorized(w, r) {
		return
	}
	switch r.PathValue("view") {
	case "stats":
		a.stats(w, r)
	case "sites":
		a.siteStats(w, r)
	case "analytics":
		snapshot := a.Proxy.Ana.Snapshot(24)
		writeJSON(w, map[string]any{
			"totals": map[string]any{"blocked": snapshot.Totals.Blocked},
			"arcs":   snapshot.Arcs, "arc_srcs": snapshot.ArcSrcs,
		})
	case "ips", "countries":
		a.top(w, r, r.PathValue("view"))
	case "qps":
		writeJSON(w, a.Proxy.Ana.QPS(true))
	case "history":
		a.screenHistory(w)
	default:
		writeErr(w, http.StatusNotFound, "大屏接口不存在")
	}
}

func (a *API) wallboardEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if _, ok := a.wallboardSession(r); ok {
		a.streamEvents(w, r, func(r *http.Request) (<-chan struct{}, time.Time, bool) {
			session, ok := a.wallboardSession(r)
			return nil, session.Expires, ok
		}, proxy.WallboardCookieName, true)
		return
	}
	if _, status := a.wallboardConsole(r); status != http.StatusOK {
		writeErr(w, status, "大屏会话不可用")
		return
	}
	a.streamEvents(w, r, a.eventSession, consoleEventCookie, true)
}
