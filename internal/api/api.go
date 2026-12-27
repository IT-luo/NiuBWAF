package api

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"niubwaf/internal/certmgr"
	"niubwaf/internal/engine"
	"niubwaf/internal/geodata"
	"niubwaf/internal/metrics"
	"niubwaf/internal/monitor"
	"niubwaf/internal/proxy"
	"niubwaf/internal/service"
	"niubwaf/internal/store"
)

type Inspector interface {
	Run(context.Context) bool
	Snapshot() monitor.Snapshot
	RecordBackupResult(string, error) error
}

type API struct {
	screenLocation      screenLocation
	screenScope         string
	Version             string
	Certificates        *certmgr.Manager
	Store               *store.Store
	Proxy               *proxy.Proxy
	Inspector           Inspector
	GeoDiscover         func(context.Context) error
	ProgramUpdate       http.Handler
	StartWindowsUpdate  func(source, target, digest, resultPath string) error
	GeoInstall          func(context.Context, geodata.Selection) (geodata.Selection, error)
	AdminTLS            bool   // 管理台是否运行于 TLS，决定会话 Cookie 的 Secure 标志
	DataDir             string // 数据目录，用于数据库热备份
	ScreenEgressEnabled bool

	ConsoleSessionScope string // non-empty for workers belonging to a running supervisor

	accountMu     sync.RWMutex
	mu            sync.Mutex
	sessions      map[string]time.Time
	identities    map[string]consoleIdentity
	csrfTokens    map[string]string // session token -> CSRF token
	eventDone     map[string]chan struct{}
	eventStreams  eventStreamSlots
	fails         map[string]*loginFail
	loginInFlight atomic.Int32
	logExports    atomic.Int32
}

type loginFail struct {
	count       int
	lockedUntil time.Time
	last        time.Time
	inFlight    int
}

func New(st *store.Store, p *proxy.Proxy) *API {
	return &API{Store: st, Proxy: p, screenScope: store.RandToken(), sessions: map[string]time.Time{}, csrfTokens: map[string]string{}, fails: map[string]*loginFail{}}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	writeJSON(w, map[string]string{"error": msg})
}

const (
	loginBodyLimit int64 = 64 << 10
	jsonBodyLimit  int64 = 2 << 20
)

// decodeJSON 统一限制所有管理 API 的 JSON 请求体，并拒绝可由表单触发的 text/plain。
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(contentType, "application/json") {
		writeErr(w, http.StatusUnsupportedMediaType, "Content-Type 必须为 application/json")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		writeJSONDecodeErr(w, err)
		return false
	}
	// 除了防止拼接多个 JSON 值，也确保单个值后的超长正文会被 MaxBytesReader 发现。
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			writeErr(w, http.StatusBadRequest, "请求体只能包含一个 JSON 值")
		} else {
			writeJSONDecodeErr(w, err)
		}
		return false
	}
	return true
}

func writeJSONDecodeErr(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeErr(w, http.StatusRequestEntityTooLarge, "请求体过大")
		return
	}
	writeErr(w, http.StatusBadRequest, "请求格式错误")
}

func (a *API) authed(r *http.Request) bool {
	_, ok := a.authenticatedConsole(r)
	return ok
}

const consoleIdleTimeout = 10 * time.Minute
const consoleIdleSeconds = int(consoleIdleTimeout / time.Second)

func (a *API) authenticatedConsole(r *http.Request) (consoleIdentity, bool) {
	ck, err := r.Cookie("niub_admin")
	if err != nil {
		return consoleIdentity{}, false
	}
	if a.ConsoleSessionScope != "" {
		session, err := a.Store.ConsoleSession(a.ConsoleSessionScope, ck.Value)
		return consoleIdentity{Username: session.Username, Role: session.Role, MustChange: session.MustChange, Expires: session.Expires}, err == nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	exp, ok := a.sessions[ck.Value]
	if !ok {
		return consoleIdentity{}, false
	}
	if time.Now().Before(exp) {
		identity, ok := a.identities[ck.Value]
		if !ok {
			identity = consoleIdentity{Username: rootAccount, Role: roleAdmin}
		}
		identity.Expires = exp
		return identity, true
	}
	a.deleteSessionLocked(ck.Value)
	return consoleIdentity{}, false
}

func (a *API) deleteSessionLocked(token string) {
	if done := a.eventDone[token]; done != nil {
		close(done)
		delete(a.eventDone, token)
	}
	delete(a.sessions, token)
	delete(a.csrfTokens, token)
	delete(a.identities, token)
}

// purgeExpiredSessionsLocked 清扫全部过期会话，防止 sessions map 随登录次数无界增长。
// 调用方必须持有 a.mu。
func (a *API) purgeExpiredSessionsLocked() {
	service.PurgeLocalSessions(time.Now(), a.sessions, a.csrfTokens, a.deleteSessionLocked)
}

// PurgeExpiredSessions 是过期会话清扫的加锁入口，供定期维护或测试调用。
func (a *API) PurgeExpiredSessions() {
	if err := a.Maintenance().PurgeSessions(); err != nil {
		log.Printf("清理过期控制台会话失败: %v", err)
	}
}

const (
	loginMaxFails       = 5
	maxConsoleLoginJobs = 4
)

func remoteKey(r *http.Request) string {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(host, "[]")
}

func (a *API) loginLocked(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.fails[key]
	return rec != nil && time.Now().Before(rec.lockedUntil)
}

// beginLogin 原子占用一次口令校验名额，避免并发请求都在失败计数前越过锁定检查。
// 返回的记录指针同时是作为代际标识：成功登录清除记录后，旧的并发尝试不能再污染新状态。
func (a *API) beginLogin(key string) (*loginFail, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if a.fails == nil {
		a.fails = map[string]*loginFail{}
	}
	rec := a.fails[key]
	if rec == nil {
		rec = &loginFail{}
		a.fails[key] = rec
	}
	if now.Before(rec.lockedUntil) {
		return nil, false
	}
	if !rec.lockedUntil.IsZero() {
		// 锁定期满后只放行一个在途尝试；失败则按原有递增策略再次锁定。
		rec.lockedUntil = time.Time{}
	}
	if rec.count >= loginMaxFails {
		if rec.inFlight >= 1 {
			return nil, false
		}
	} else if rec.count+rec.inFlight >= loginMaxFails {
		return nil, false
	}
	rec.inFlight++
	return rec, true
}

// recordLoginFailureLocked 累计真实失败，按每满 5 次翻倍锁定（1→2→4…封顶 60 分钟）。
// 返回本次失败是否造成了新的锁定状态。调用方必须持有 a.mu。
func (a *API) recordLoginFailureLocked(rec *loginFail) bool {
	now := time.Now()
	wasLocked := now.Before(rec.lockedUntil)
	rec.count++
	rec.last = now
	if rec.count >= loginMaxFails {
		shift := rec.count/loginMaxFails - 1
		if shift > 6 {
			shift = 6
		}
		mins := 1 << shift
		if mins > 60 {
			mins = 60
		}
		rec.lockedUntil = now.Add(time.Duration(mins) * time.Minute)
	}
	return !wasLocked && now.Before(rec.lockedUntil)
}

func (a *API) loginAttemptFailed(key string, attempt *loginFail) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.fails[key]
	if rec != attempt {
		return false
	}
	if rec.inFlight > 0 {
		rec.inFlight--
	}
	locked := a.recordLoginFailureLocked(rec)
	a.pruneLoginFailsLocked()
	return locked
}

// loginFailed 保留给维护与测试入口；HTTP 登录路径使用带在途占位的 loginAttemptFailed。
func (a *API) loginFailed(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fails == nil {
		a.fails = map[string]*loginFail{}
	}
	rec := a.fails[key]
	if rec == nil {
		rec = &loginFail{}
		a.fails[key] = rec
	}
	a.recordLoginFailureLocked(rec)
	a.pruneLoginFailsLocked()
}

func (a *API) pruneLoginFailsLocked() {
	if len(a.fails) > 10000 {
		cutoff := time.Now().Add(-24 * time.Hour)
		for k, v := range a.fails {
			if v.last.Before(cutoff) && v.inFlight == 0 {
				delete(a.fails, k)
			}
		}
	}
}

func (a *API) loginAttemptSucceeded(key string, attempt *loginFail) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fails[key] == attempt {
		delete(a.fails, key)
	}
}

func (a *API) loginSucceeded(key string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.fails, key)
}

func (a *API) issueConsoleSession(identity consoleIdentity) (string, string) {
	session, csrf := store.RandToken(), store.RandToken()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sessions == nil {
		a.sessions = map[string]time.Time{}
	}
	if a.csrfTokens == nil {
		a.csrfTokens = map[string]string{}
	}
	if a.identities == nil {
		a.identities = map[string]consoleIdentity{}
	}
	a.sessions[session] = time.Now().Add(consoleIdleTimeout)
	a.csrfTokens[session] = csrf
	a.identities[session] = identity
	a.purgeExpiredSessionsLocked()
	return session, csrf
}

func (a *API) createConsoleSession(identity consoleIdentity, hash string) (string, error) {
	if a.ConsoleSessionScope == "" {
		token, _ := a.issueConsoleSession(identity)
		return token, nil
	}
	token := store.RandToken()
	session := store.ConsoleSession{
		Username: identity.Username, Role: identity.Role, MustChange: identity.MustChange,
		CSRF: store.RandToken(), Expires: time.Now().Add(consoleIdleTimeout),
	}
	if err := a.Store.SaveConsoleSession(a.ConsoleSessionScope, token, session, hash); err != nil {
		return "", err
	}
	return token, nil
}

func (a *API) renewConsoleSession(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("niub_admin")
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	now := time.Now()
	expires := now.Add(consoleIdleTimeout)
	if a.ConsoleSessionScope != "" {
		err := a.Store.RenewConsoleSession(a.ConsoleSessionScope, cookie.Value, now, expires)
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusUnauthorized, "未登录")
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "刷新登录会话失败")
			return
		}
	} else {
		a.mu.Lock()
		previous := a.sessions[cookie.Value]
		if !time.Now().Before(previous) {
			a.deleteSessionLocked(cookie.Value)
			a.mu.Unlock()
			writeErr(w, http.StatusUnauthorized, "未登录")
			return
		}
		if expires.After(previous) {
			a.sessions[cookie.Value] = expires
		}
		a.mu.Unlock()
	}
	http.SetCookie(w, a.sessionCookie(cookie.Value, consoleIdleSeconds))
	writeJSON(w, map[string]int64{"idle_remaining_ms": consoleIdleTimeout.Milliseconds()})
}

func (a *API) revokeConsoleSessions(username string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for token := range a.sessions {
		identity, ok := a.identities[token]
		if identity.Username == username || (!ok && username == rootAccount) {
			a.deleteSessionLocked(token)
		}
	}
}

func (a *API) serveCSRF(w http.ResponseWriter, r *http.Request) {
	ck, err := r.Cookie("niub_admin")
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	if a.ConsoleSessionScope != "" {
		session, err := a.Store.ConsoleSession(a.ConsoleSessionScope, ck.Value)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "未登录")
			return
		}
		writeJSON(w, map[string]string{"token": session.CSRF})
		return
	}
	a.mu.Lock()
	exp, ok := a.sessions[ck.Value]
	if !ok || !time.Now().Before(exp) {
		a.deleteSessionLocked(ck.Value)
		a.mu.Unlock()
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	token := a.csrfTokens[ck.Value]
	if token == "" {
		// 兼容升级前已存在的会话以及测试中直接注入的会话。
		token = store.RandToken()
		if a.csrfTokens == nil {
			a.csrfTokens = map[string]string{}
		}
		a.csrfTokens[ck.Value] = token
	}
	a.mu.Unlock()
	writeJSON(w, map[string]string{"token": token})
}

func (a *API) validCSRF(r *http.Request) bool {
	ck, err := r.Cookie("niub_admin")
	if err != nil {
		return false
	}
	if a.ConsoleSessionScope != "" {
		session, err := a.Store.ConsoleSession(a.ConsoleSessionScope, ck.Value)
		return err == nil && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-NiuB-CSRF")), []byte(session.CSRF)) == 1
	}
	a.mu.Lock()
	expected := a.csrfTokens[ck.Value]
	a.mu.Unlock()
	matches := subtle.ConstantTimeCompare([]byte(r.Header.Get("X-NiuB-CSRF")), []byte(expected)) == 1
	return expected != "" && matches
}

func normalizedOriginPort(u *url.URL) (string, bool) {
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", false
		}
		return strconv.Itoa(n), true
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443", true
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80", true
	}
	return "", false
}

// validOrigin 校验浏览器 Origin 的 scheme/host/port；SameSite 不能替代同源校验。
func (a *API) validOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	o, err := url.Parse(origin)
	if err != nil || o.Host == "" || o.User != nil || o.Path != "" || o.RawQuery != "" || o.Fragment != "" ||
		(!strings.EqualFold(o.Scheme, "http") && !strings.EqualFold(o.Scheme, "https")) {
		return false
	}
	scheme := "http"
	if r.TLS != nil || a.AdminTLS {
		scheme = "https"
	}
	if !strings.EqualFold(o.Scheme, scheme) {
		return false
	}
	current := &url.URL{Scheme: scheme, Host: r.Host}
	if current.Hostname() == "" || !strings.EqualFold(o.Hostname(), current.Hostname()) {
		return false
	}
	originPort, ok := normalizedOriginPort(o)
	if !ok {
		return false
	}
	currentPort, ok := normalizedOriginPort(current)
	return ok && originPort == currentPort
}

func (a *API) checkCSRF(w http.ResponseWriter, r *http.Request) bool {
	if !a.validOrigin(r) {
		writeErr(w, http.StatusForbidden, "Origin 必须与管理端同源")
		return false
	}
	if !a.validCSRF(r) {
		writeErr(w, http.StatusForbidden, "CSRF token 无效")
		return false
	}
	return true
}

func safeAPIMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func (a *API) sessionCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: "niub_admin", Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: a.AdminTLS, SameSite: http.SameSiteStrictMode,
	}
}

func securityHeaders(next http.Handler, useTLS bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if useTLS {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) Handler(console http.Handler) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		// 登录不需要 CSRF token，但仍拒绝跨源浏览器表单/脚本提交。
		if !a.validOrigin(r) {
			writeErr(w, http.StatusForbidden, "Origin 必须与管理端同源")
			return
		}
		var body struct{ Username, Password string }
		if !decodeJSON(w, r, &body, loginBodyLimit) {
			return
		}
		// Per-source throttling does not bound aggregate password and database work.
		limit := int32(max(1, min(runtime.GOMAXPROCS(0)/2, maxConsoleLoginJobs)))
		if a.loginInFlight.Add(1) > limit {
			a.loginInFlight.Add(-1)
			w.Header().Set("Retry-After", "1")
			writeErr(w, http.StatusServiceUnavailable, "管理登录繁忙，请稍后再试")
			return
		}
		defer a.loginInFlight.Add(-1)
		if r.Context().Err() != nil {
			return
		}
		key := remoteKey(r)
		attempt, allowed := a.beginLogin(key)
		if !allowed {
			// 锁定/在途限流不是新的真实失败，不能为每个 429 永久写一条审计。
			writeErr(w, http.StatusTooManyRequests, "登录尝试过于频繁，请稍后再试")
			return
		}
		name := strings.ToLower(strings.TrimSpace(body.Username))
		if name == "" {
			name = rootAccount
		}
		a.accountMu.RLock()
		defer a.accountMu.RUnlock()
		account, accountErr := a.lookupConsoleAccount(name)
		hash := account.PasswordHash
		if accountErr != nil || !account.Enabled {
			hash = a.Store.GetSetting("admin_pass")
		}
		ok, needsRehash := store.VerifyPass(body.Password, hash)
		ok = ok && accountErr == nil && account.Enabled
		if !ok {
			newlyLocked := a.loginAttemptFailed(key, attempt)
			if !accountName.MatchString(name) {
				name = "invalid-account"
			}
			if newlyLocked {
				a.Store.Audit(name, "登录锁定", "密码错误达到锁定阈值 from "+key)
			} else {
				a.Store.Audit(name, "登录失败", "密码错误 from "+key)
			}
			writeErr(w, http.StatusUnauthorized, "密码错误")
			return
		}
		a.loginAttemptSucceeded(key, attempt)
		if needsRehash && name == rootAccount {
			hash = store.HashPass(body.Password)
			if err := a.Store.ReplaceRootConsolePassword(account.PasswordHash, hash, false); err != nil {
				writeErr(w, http.StatusInternalServerError, "更新登录凭据失败")
				return
			}
		}
		identity := consoleIdentity{Username: account.Username, Role: account.Role, MustChange: account.MustChange}
		token, err := a.createConsoleSession(identity, hash)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "创建登录会话失败")
			return
		}
		http.SetCookie(w, a.sessionCookie(token, consoleIdleSeconds))
		a.Store.Audit(name, "登录成功", key)
		writeJSON(w, map[string]any{"ok": "true", "must_change": identity.MustChange, "username": name, "role": identity.Role, "idle_remaining_ms": consoleIdleTimeout.Milliseconds()})
	})

	mux.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		if !a.authed(r) {
			writeErr(w, http.StatusUnauthorized, "未登录")
			return
		}
		if !a.checkCSRF(w, r) {
			return
		}
		if ck, err := r.Cookie("niub_admin"); err == nil {
			if a.ConsoleSessionScope != "" {
				if err := a.Store.DeleteConsoleSession(a.ConsoleSessionScope, ck.Value); err != nil {
					writeErr(w, http.StatusInternalServerError, "撤销登录会话失败")
					return
				}
			}
			a.mu.Lock()
			a.deleteSessionLocked(ck.Value)
			a.mu.Unlock()
		}
		http.SetCookie(w, a.sessionCookie("", -1))
		writeJSON(w, map[string]string{"ok": "true"})
	})

	mux.HandleFunc("GET /api/screen/session", a.wallboardSessionStatus)
	mux.HandleFunc("POST /api/screen/session", a.startWallboardSession)
	mux.HandleFunc("DELETE /api/screen/session", a.endWallboardSession)
	mux.HandleFunc("GET /api/screen/events", a.wallboardEvents)
	mux.HandleFunc("GET /api/screen/{view}", a.wallboardData)

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		identity, ok := a.authenticatedConsole(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "未登录")
			return
		}
		if !safeAPIMethod(r.Method) && !a.checkCSRF(w, r) {
			return
		}
		if identity.Username == rootAccount && a.ConsoleSessionScope == "" {
			identity.MustChange = a.Store.GetSetting("must_change_pass") == "on"
		}
		if identity.MustChange && r.URL.Path != "/api/csrf" && r.URL.Path != "/api/password" && r.URL.Path != "/api/me" && r.URL.Path != "/api/session/activity" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(403)
			writeJSON(w, map[string]string{"error": "请先修改默认管理密码", "must_change": "true"})
			return
		}
		if !permitConsoleRequest(identity.Role, r.Method, r.URL.Path) {
			writeErr(w, http.StatusForbidden, "当前账号没有此操作权限")
			return
		}
		a.route(w, withConsoleUser(r, identity))
	})

	mux.HandleFunc("/metrics", a.metricsHandler)
	mux.HandleFunc("GET /audit/events", a.auditFeed)

	for _, path := range []string{"/screen.html", "/screen-events.js"} {
		mux.Handle("GET "+path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			console.ServeHTTP(w, r)
		}))
	}
	mux.Handle("/", console)
	return securityHeaders(mux, a.AdminTLS)
}

// metricsHandler 暴露 Prometheus 抓取端点：配置 metrics_token 时校验 Bearer，
// 未配置时仅允许环回地址访问，避免指标（含站点/上游拓扑）泄露到公网。
func (a *API) metricsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := a.Store.GetSetting("metrics_token")
	if token != "" {
		scheme, got, ok := strings.Cut(r.Header.Get("Authorization"), " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeErr(w, http.StatusUnauthorized, "metrics token 无效")
			return
		}
	} else {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			writeErr(w, 403, "未配置 metrics_token 时仅允许本机访问 /metrics")
			return
		}
	}
	a.serveResourceMetrics(w, r)
}

func (a *API) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/api/me" && r.Method == "GET":
		identity := consoleUser(r)
		writeJSON(w, struct {
			consoleIdentity
			IdleRemainingMS int64 `json:"idle_remaining_ms"`
		}{identity, max(0, time.Until(identity.Expires).Milliseconds())})
	case path == "/api/session/activity" && r.Method == "POST":
		a.renewConsoleSession(w, r)
	case path == "/api/runtime-versions" && r.Method == "GET", strings.HasPrefix(path, "/api/runtime-versions/") && r.Method == "POST":
		a.runtimeVersions(w, r)
	case path == "/api/accounts" && (r.Method == "GET" || r.Method == "POST"):
		a.listOrCreateAccount(w, r)
	case strings.HasPrefix(path, "/api/accounts/") && (r.Method == "PUT" || r.Method == "DELETE"):
		a.updateConsoleAccount(w, r, strings.TrimPrefix(path, "/api/accounts/"))
	case path == "/api/csrf" && r.Method == "GET":
		a.serveCSRF(w, r)
	case path == "/api/intel/drop/status" && r.Method == "GET":
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, a.Proxy.ExternalBlocklistStatus())
	case path == "/api/stats" && r.Method == "GET":
		a.stats(w, r)
	case path == "/api/stats/sites" && r.Method == "GET":
		a.siteStats(w, r)
	case path == "/api/trend" && r.Method == "GET":
		hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
		if hours <= 0 || hours > 168 {
			hours = 24
		}
		t, err := a.Store.TrendContext(r.Context(), hours)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, t)
	case path == "/api/analytics" && r.Method == "GET":
		hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
		if hours <= 0 || hours > 168 {
			hours = 24
		}
		writeJSON(w, a.Proxy.Ana.Snapshot(hours))
	case path == "/api/qps" && r.Method == "GET":
		writeJSON(w, a.Proxy.Ana.QPS(true))
	case strings.HasPrefix(path, "/api/top/") && r.Method == "GET":
		a.top(w, r, strings.TrimPrefix(path, "/api/top/"))
	case path == "/api/sites" && r.Method == "GET":
		sites, err := a.Store.ListSites()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		response := make([]consoleSite, 0, len(sites))
		for _, site := range sites {
			item := siteForConsole(site, site.CertPEM != "" && site.KeyPEM != "")
			if site.Enabled && a.Proxy != nil {
				item.Ingress = a.Proxy.SiteIngressStatus(site.ID, site.Domain)
				item.TrafficObservedAt = a.Proxy.SiteTrafficObservedAt(site.ID, site.Domain)
			}
			response = append(response, item)
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, response)
	case path == "/api/upstreams" && r.Method == "GET":
		writeJSON(w, a.Proxy.UpstreamHealth())
	case path == "/api/config/export" && r.Method == "POST":
		a.exportConfig(w, r)
	case path == "/api/config/import/preview" && r.Method == "POST":
		a.previewConfigImport(w, r)
	case path == "/api/config/import/apply" && r.Method == "POST":
		a.applyConfigImport(w, r)
	case path == "/api/inspections" && r.Method == "GET":
		a.inspections(w)
	case path == "/api/inspections/run" && r.Method == "POST":
		a.runInspections(w, r)
	case path == "/api/program-update" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		if a.ProgramUpdate == nil {
			writeErr(w, http.StatusServiceUnavailable, "程序更新尚未就绪")
			return
		}
		a.ProgramUpdate.ServeHTTP(w, r)
	case path == "/api/geo-data/check" && r.Method == http.MethodPost:
		a.updateGeoData(w, r, false)
	case path == "/api/geo-data/update" && r.Method == http.MethodPost:
		a.updateGeoData(w, r, true)
	case path == "/api/backup" && r.Method == "POST":
		a.backup(w, r)
	case path == "/api/backups" && r.Method == "GET":
		a.listBackups(w, r)
	case path == "/api/sites" && r.Method == "POST":
		a.saveSite(w, r, 0)
	case strings.HasPrefix(path, "/api/sites/") && strings.HasSuffix(path, "/api-policy"):
		a.siteAPIPolicy(w, r)
	case strings.HasPrefix(path, "/api/sites/") && strings.HasSuffix(path, "/upload-policy"):
		a.siteUploadPolicy(w, r)
	case strings.HasPrefix(path, "/api/sites/") && strings.HasSuffix(path, "/diagnostics"):
		a.siteDiagnostics(w, r)
	case strings.HasPrefix(path, "/api/sites/") && strings.HasSuffix(path, "/ingress-verification"):
		a.siteIngressVerification(w, r)
	case strings.HasPrefix(path, "/api/sites/") && r.Method == "PUT":
		id, err := strconv.ParseInt(strings.TrimPrefix(path, "/api/sites/"), 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "站点 ID 无效")
			return
		}
		a.saveSite(w, r, id)
	case strings.HasPrefix(path, "/api/sites/") && r.Method == "DELETE":
		id, _ := strconv.ParseInt(strings.TrimPrefix(path, "/api/sites/"), 10, 64)
		if err := a.Proxy.EditRuntime(func(edit *store.RuntimeEdit) error { return edit.DeleteSite(id) }); err != nil {
			writeRuntimeEditError(w, err, "删除站点失败")
			return
		}
		a.audit(r, "删除站点", fmt.Sprintf("id=%d", id))
		writeJSON(w, map[string]string{"ok": "true"})
	case path == "/api/ip-policy" && r.Method == "GET":
		a.ipPolicyLookup(w, r)
	case path == "/api/logs/groups" && r.Method == "GET":
		a.securityEventGroups(w, r)
	case path == "/api/logs" && r.Method == "GET":
		a.logs(w, r)
	case path == "/api/request-diagnostics" && r.Method == "GET":
		a.requestDiagnostics(w, r)
	case path == "/api/logs" && r.Method == "DELETE":
		a.clearLogs(w, r)
	case path == "/api/logs/export" && r.Method == "GET":
		a.exportCSV(w, r)
	case path == "/api/report" && r.Method == "GET":
		a.report(w, r)
	case path == "/api/ips" && r.Method == "GET":
		list, err := a.Store.ListIPs(r.URL.Query().Get("kind"))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, list)
	case path == "/api/ips" && r.Method == "POST":
		var e store.IPEntry
		if !decodeJSON(w, r, &e, jsonBodyLimit) {
			return
		}
		if e.IP == "" || (e.Kind != "black" && e.Kind != "white") {
			writeErr(w, 400, "参数错误：需要 kind(black/white) 与 ip")
			return
		}
		if err := a.Store.AddIP(e.Kind, strings.TrimSpace(e.IP), e.Note, e.ExpiresAt); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		a.audit(r, "添加IP名单", e.Kind+" "+e.IP)
		if !a.applySavedConfig(w) {
			return
		}
		writeJSON(w, map[string]string{"ok": "true"})
	case strings.HasPrefix(path, "/api/ips/") && r.Method == "DELETE":
		id, _ := strconv.ParseInt(strings.TrimPrefix(path, "/api/ips/"), 10, 64)
		if err := a.Store.DeleteIP(id); err != nil {
			writeErr(w, 500, "删除 IP 名单失败")
			return
		}
		a.audit(r, "删除IP名单", fmt.Sprintf("id=%d", id))
		if !a.applySavedConfig(w) {
			return
		}
		writeJSON(w, map[string]string{"ok": "true"})
	case path == "/api/exclusions" && r.Method == "GET":
		list, err := a.Store.ListExclusions()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, list)
	case path == "/api/exclusions" && r.Method == "POST":
		a.addExclusion(w, r)
	case strings.HasPrefix(path, "/api/exclusions/") && r.Method == "DELETE":
		id, _ := strconv.ParseInt(strings.TrimPrefix(path, "/api/exclusions/"), 10, 64)
		if err := a.Proxy.EditRuntime(func(edit *store.RuntimeEdit) error { return edit.DeleteExclusion(id) }); err != nil {
			writeRuntimeEditError(w, err, "删除规则豁免失败")
			return
		}
		a.audit(r, "删除规则豁免", fmt.Sprintf("id=%d", id))
		writeJSON(w, map[string]string{"ok": "true"})
	case path == "/api/rules" && r.Method == "GET":
		list, err := a.Store.ListRules()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, list)
	case path == "/api/rules/shadow" && r.Method == "GET":
		a.listShadowRules(w, r)
	case path == "/api/rules/simulate" && r.Method == "POST":
		a.simulateRule(w, r)
	case path == "/api/rules/replay" && r.Method == "POST":
		a.replayRule(w, r)
	case path == "/api/rules" && r.Method == "POST":
		a.saveRule(w, r, 0)
	case strings.HasPrefix(path, "/api/rules/") && r.Method == "PUT":
		id, err := strconv.ParseInt(strings.TrimPrefix(path, "/api/rules/"), 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "规则编号无效")
			return
		}
		a.saveRule(w, r, id)
	case strings.HasPrefix(path, "/api/rules/") && r.Method == "DELETE":
		id, err := strconv.ParseInt(strings.TrimPrefix(path, "/api/rules/"), 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "规则编号无效")
			return
		}
		if err := a.Proxy.EditRuntime(func(edit *store.RuntimeEdit) error { return edit.DeleteRule(id) }); err != nil {
			writeRuntimeEditError(w, err, "删除自定义规则失败")
			return
		}
		a.audit(r, "删除自定义规则", fmt.Sprintf("id=%d", id))
		writeJSON(w, map[string]string{"ok": "true"})
	case path == "/api/alert/subscriptions" || strings.HasPrefix(path, "/api/alert/subscriptions/") || path == "/api/alert/deliveries":
		a.alertSubscriptions(w, r)
	case path == "/api/alert/test" && r.Method == "POST":
		res := a.Proxy.AlertTest()
		a.audit(r, "测试告警通知", strings.Join(keysOf(res), ","))
		writeJSON(w, res)
	case path == "/api/logs/cc-ban" && r.Method == "GET":
		a.activeSiteCCBans(w, r)
	case path == "/api/logs/cc-ban" && r.Method == "DELETE":
		a.unbanSiteCC(w, r)
	case path == "/api/reputation" && r.Method == "GET":
		list, err := a.Store.ListReputation(200)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, list)
	case path == "/api/reputation/lookup" && r.Method == "GET":
		a.reputationLookup(w, r)
	case path == "/api/intel/status" && r.Method == "GET":
		writeJSON(w, a.Proxy.IntelStatus())
	case path == "/api/intel/refresh" && r.Method == "POST":
		a.Proxy.IntelRefresh()
		a.audit(r, "刷新IP情报", "IDC/Tor 数据源")
		writeJSON(w, map[string]string{"ok": "true"})
	case path == "/api/intel/test" && r.Method == "POST":
		a.intelTest(w, r)
	case strings.HasPrefix(path, "/api/reputation/") && r.Method == "DELETE":
		ip := strings.TrimPrefix(path, "/api/reputation/")
		windowHours := 24
		if v := a.Store.GetSetting("rep_window"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				windowHours = n
			}
		}
		pardon := time.Now().Add(time.Duration(windowHours) * time.Hour).Format("2006-01-02 15:04:05")
		if err := a.Store.Unban(ip, pardon); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		a.Proxy.RefreshBans()
		a.audit(r, "信誉解封", ip+" 赦免至 "+pardon)
		writeJSON(w, map[string]string{"ok": "true"})
	case path == "/api/settings" && r.Method == "GET":
		a.getSettings(w)
	case path == "/api/settings" && r.Method == "PUT":
		a.putSettings(w, r)
	case path == "/api/certificates" || strings.HasPrefix(path, "/api/certificates/"):
		a.managedCertificates(w, r)
	case path == "/api/block-page/preview" && (r.Method == "GET" || r.Method == "POST"):
		a.previewBlockPage(w, r)
	case path == "/api/password" && r.Method == "PUT":
		a.changePass(w, r)
	case path == "/api/audit" && r.Method == "GET":
		list, err := a.Store.ListAudit(200)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, list)
	case path == "/api/audit/feed" && (r.Method == "GET" || r.Method == "PUT"):
		a.auditFeedSettings(w, r)
	case path == "/api/events" && r.Method == "GET":
		a.events(w, r)
	default:
		writeErr(w, 404, "接口不存在")
	}
}

func (a *API) inspections(w http.ResponseWriter) {
	if a.Inspector == nil {
		writeErr(w, http.StatusServiceUnavailable, "巡检模块尚未初始化")
		return
	}
	writeJSON(w, a.Inspector.Snapshot())
}

func (a *API) runInspections(w http.ResponseWriter, r *http.Request) {
	if a.Inspector == nil {
		writeErr(w, http.StatusServiceUnavailable, "巡检模块尚未初始化")
		return
	}
	if !a.Inspector.Run(r.Context()) {
		return
	}
	a.audit(r, "手动运行巡检", "")
	writeJSON(w, a.Inspector.Snapshot())
}

func (a *API) siteStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	stats, err := a.Store.SiteStats(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取站点统计失败")
		return
	}
	writeJSON(w, stats)
}

func (a *API) stats(w http.ResponseWriter, r *http.Request) {
	location := a.screenLocation.target(func(ctx context.Context) screenLocationResult {
		return resolveScreenLocation(ctx, a.Proxy.Geo, a.ScreenEgressEnabled)
	})
	st := a.Store.StatsContext(r.Context())
	sites, enabled, countErr := a.Store.CountSites(r.Context())
	writeJSON(w, map[string]any{
		"incomplete": st.Incomplete || countErr != nil, "site_counts_incomplete": countErr != nil, "today_reqs": st.TodayReqs, "today_blocks": st.TodayBlocks,
		"total_reqs": st.TotalReqs, "total_blocks": st.TotalBlocks,
		"dropped_attack_logs": st.DroppedAttackLogs,
		"sites":               sites, "sites_enabled": enabled,
		"geoip_available":     a.Proxy.Geo.Available(),
		"crs_version":         engine.CRSVersion,
		"runtime_config":      a.Proxy.ConfigStatus(),
		"version":             a.Version,
		"response_inspection": metrics.Default.ResponseInspectionCounts(),
		"screen_target":       location.point,
		"screen_egress_city":  location.egressCity,
	})
}

func (a *API) top(w http.ResponseWriter, r *http.Request, kind string) {
	var (
		list []store.KV
		err  error
	)
	switch kind {
	case "ips":
		list, err = a.Store.TopIPs(10)
	case "rules":
		list, err = a.Store.TopRules(10)
	case "domains":
		list, err = a.Store.TopDomains(10)
	case "countries":
		list, err = a.Store.TopCountries(10)
	default:
		writeErr(w, 404, "未知统计维度")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if kind == "ips" && a.Proxy.Geo.CityAvailable() {
		out := make([]map[string]any, 0, len(list))
		for _, kv := range list {
			out = append(out, map[string]any{"key": kv.Key, "count": kv.Count, "city": a.Proxy.Geo.CityInfo(kv.Key).City})
		}
		writeJSON(w, out)
		return
	}
	if kind == "countries" {
		type namedCountry struct {
			store.KV
			Name string `json:"name"`
		}
		out := make([]namedCountry, 0, len(list))
		for _, kv := range list {
			out = append(out, namedCountry{KV: kv, Name: proxy.CountryDisplayName(kv.Key)})
		}
		writeJSON(w, out)
		return
	}
	writeJSON(w, list)
}

type consoleSite struct {
	store.Site
	Revision          int64                    `json:"revision"`
	TLSConfigured     bool                     `json:"tls_configured"`
	UpstreamRedacted  bool                     `json:"upstream_redacted,omitempty"`
	Ingress           *proxy.SiteIngressStatus `json:"ingress,omitempty"`
	TrafficObservedAt *time.Time               `json:"traffic_observed_at,omitempty"`
}

func siteForConsole(site store.Site, tlsConfigured bool) consoleSite {
	var redacted bool
	site.Upstream, redacted = store.DisplayUpstreams(site.Upstream)
	return consoleSite{Site: site, Revision: site.Revision, TLSConfigured: tlsConfigured, UpstreamRedacted: redacted}
}

func (a *API) saveSite(w http.ResponseWriter, r *http.Request, id int64) {
	var input struct {
		store.Site
		CCAutoBan       *store.CCAutoBan `json:"cc_auto_ban"`
		DomainAliases   *string          `json:"domain_aliases"`
		PreserveHost    *bool            `json:"preserve_host"`
		AuthPass        string           `json:"auth_pass"`
		CertPEM         string           `json:"cert_pem"`
		KeyPEM          string           `json:"key_pem"`
		ClearTLS        bool             `json:"clear_tls"`
		ReplaceUpstream bool             `json:"replace_upstream"`
		Revision        json.RawMessage  `json:"revision"`
	}
	if !decodeJSON(w, r, &input, jsonBodyLimit) {
		return
	}
	s := input.Site
	var expected int64
	if id != 0 && input.Revision != nil && (json.Unmarshal(input.Revision, &expected) != nil || expected < 1) {
		writeErr(w, http.StatusBadRequest, "站点版本无效，请刷新站点列表后重新编辑")
		return
	}
	s.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Domain)), ".")
	if strings.HasSuffix(s.Domain, ".") {
		writeErr(w, http.StatusBadRequest, "站点域名无效")
		return
	}
	var previous *store.Site
	if id != 0 {
		var readErr error
		previous, readErr = a.Store.GetSite(id)
		if errors.Is(readErr, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "站点不存在")
			return
		}
		if readErr != nil {
			writeErr(w, http.StatusInternalServerError, "读取站点失败")
			return
		}
		s.DomainAliases = previous.DomainAliases
		s.CCAutoBan = previous.CCAutoBan
	}
	if input.CCAutoBan != nil {
		s.CCAutoBan = *input.CCAutoBan
	}
	if err := s.CCAutoBan.Validate(s.CCRate); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if input.DomainAliases != nil {
		s.DomainAliases = *input.DomainAliases
	}
	domainAliases, aliasErr := store.NormalizeDomainAliases(s.Domain, s.DomainAliases)
	if aliasErr != nil {
		writeErr(w, http.StatusBadRequest, aliasErr.Error())
		return
	}
	s.DomainAliases = domainAliases
	s.AuthPass = input.AuthPass
	s.CertPEM = strings.TrimSpace(input.CertPEM)
	s.KeyPEM = strings.TrimSpace(input.KeyPEM)
	if s.Name == "" || s.Domain == "" || s.Upstream == "" {
		writeErr(w, 400, "名称、域名、上游地址不能为空")
		return
	}
	upstream, err := store.NormalizeUpstreams(s.Upstream)
	if err != nil {
		writeErr(w, 400, "请输入不含凭据、查询参数或片段的 HTTP/HTTPS 上游地址，或选择有效的静态网站目录。")
		return
	}
	s.Upstream = upstream
	if input.PreserveHost != nil {
		s.PreserveHost = *input.PreserveHost
	}
	if _, static := store.StaticSiteFolder(s.Upstream); static {
		s.PreserveHost = false
	}
	if input.ClearTLS && (s.CertPEM != "" || s.KeyPEM != "") {
		writeErr(w, 400, "不能同时上传和移除证书")
		return
	}
	if (s.CertPEM == "") != (s.KeyPEM == "") {
		writeErr(w, 400, "证书与私钥必须同时配置")
		return
	}
	if s.CertPEM != "" {
		if err := validateSiteCertificate(s.CertPEM, s.KeyPEM, s.Domains()...); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if s.WAFMode != "strict" {
		s.WAFMode = "balanced"
	}
	switch s.DynamicMode {
	case "observe", "block":
	default:
		s.DynamicMode = "off"
	}
	switch s.BotMode {
	case "block", "captcha", "log":
	default:
		s.BotMode = "off"
	}
	if s.AuthPass != "" {
		s.AuthPass = store.HashPass(s.AuthPass)
	}
	tlsConfigured := s.CertPEM != ""
	action := "新增站点"
	if id == 0 {
		err = a.Proxy.EditRuntime(func(edit *store.RuntimeEdit) error { return edit.CreateSite(&s) })
	} else {
		s.ID = id
		action = "修改站点"
		replaceTLS := input.ClearTLS || tlsConfigured
		const conflict = "站点已更改，本次修改未保存。请刷新站点列表，重新打开并核对修改后再保存。"
		if expected != 0 && previous.Revision != expected {
			writeErr(w, http.StatusConflict, conflict)
			return
		}
		visible, redacted := store.DisplayUpstreams(previous.Upstream)
		keepUpstream := !input.ReplaceUpstream && redacted && visible == s.Upstream
		if !replaceTLS {
			if (!strings.EqualFold(strings.TrimSpace(previous.Domain), s.Domain) || previous.DomainAliases != s.DomainAliases) && previous.CertPEM != "" && previous.KeyPEM != "" {
				if err := validateSiteCertificate(previous.CertPEM, previous.KeyPEM, s.Domains()...); err != nil {
					writeErr(w, http.StatusBadRequest, "请替换或移除原站点证书: "+err.Error())
					return
				}
			}
		} else {
			previous = nil // No retained TLS pair to validate at write time.
		}
		err = a.Proxy.EditRuntime(func(edit *store.RuntimeEdit) error {
			var err error
			if input.PreserveHost == nil {
				if _, static := store.StaticSiteFolder(s.Upstream); !static {
					current, err := edit.GetSite(id)
					if err != nil {
						return err
					}
					s.PreserveHost = current.PreserveHost
				}
			}
			tlsConfigured, err = edit.UpdateSiteIfRevision(&s, replaceTLS, keepUpstream, previous, expected)
			return err
		})
		if errors.Is(err, sql.ErrNoRows) && !errors.Is(err, store.ErrRuntimeCandidate) {
			writeErr(w, http.StatusConflict, conflict)
			return
		}
	}
	if err != nil {
		writeRuntimeEditError(w, err, "保存失败（域名可能已存在）")
		return
	}
	a.audit(r, action, s.Domain)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, siteForConsole(s, tlsConfigured))
}

func validateSiteCertificate(cert, key string, domains ...string) error {
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil {
		return fmt.Errorf("证书或私钥无效: %w", err)
	}
	leaf := pair.Leaf
	if leaf == nil {
		leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return errors.New("无法解析站点证书")
		}
	}
	for _, domain := range domains {
		if err := leaf.VerifyHostname(domain); err != nil {
			return fmt.Errorf("证书未覆盖站点域名 %s", domain)
		}
	}
	return nil
}

var paramRe = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]+$`)

func (a *API) addExclusion(w http.ResponseWriter, r *http.Request) {
	var e store.Exclusion
	if !decodeJSON(w, r, &e, jsonBodyLimit) {
		return
	}
	e.URLPrefix = strings.TrimSpace(e.URLPrefix)
	e.Param = strings.TrimSpace(e.Param)
	e.Note = strings.TrimSpace(e.Note)
	if e.RuleID <= 0 || e.RuleID > 9999999 {
		writeErr(w, 400, "rule_id 无效")
		return
	}
	if e.SiteID < 0 {
		writeErr(w, 400, "site_id 无效（0=全局）")
		return
	}
	if len(e.URLPrefix) > 512 {
		writeErr(w, 400, "URL 前缀过长")
		return
	}
	if e.Param != "" && !paramRe.MatchString(e.Param) {
		writeErr(w, 400, "参数名仅允许字母、数字、_ . - [ ]")
		return
	}
	if err := a.Proxy.EditRuntime(func(edit *store.RuntimeEdit) error { return edit.AddExclusion(&e) }); err != nil {
		writeRuntimeEditError(w, err, "保存规则豁免失败")
		return
	}
	a.audit(r, "添加规则豁免", fmt.Sprintf("rule=%d site=%d prefix=%q param=%q", e.RuleID, e.SiteID, e.URLPrefix, e.Param))
	writeJSON(w, e)
}

func (a *API) saveRule(w http.ResponseWriter, r *http.Request, id int64) {
	var cr store.CustomRule
	if !decodeJSON(w, r, &cr, jsonBodyLimit) {
		return
	}
	cr.Name = strings.TrimSpace(cr.Name)
	cr.Note = strings.TrimSpace(cr.Note)
	cr.ActionParam = strings.TrimSpace(cr.ActionParam)
	if cr.Name == "" {
		writeErr(w, 400, "规则名称不能为空")
		return
	}
	if cr.SiteID < 0 {
		writeErr(w, 400, "site_id 无效（0=全局）")
		return
	}
	if cr.Priority < 0 || cr.Priority > 100000 {
		writeErr(w, 400, "priority 需在 0–100000 之间")
		return
	}
	switch cr.Action {
	case "allow", "block", "captcha", "log", "redirect", engine.RuleActionRateLimit:
	default:
		writeErr(w, 400, "action 必须是 allow/block/captcha/log/redirect/rate_limit")
		return
	}
	if cr.Logic != "and" && cr.Logic != "or" {
		cr.Logic = "and"
	}
	if cr.Action == "redirect" && proxy.SafeRedirect(cr.ActionParam) == "" {
		writeErr(w, 400, "重定向地址无效（需 / 开头的站内路径或 http(s) 绝对地址，禁止 // 与 javascript:）")
		return
	}
	compiled, err := engine.CompileRule(engine.RuleDef{
		ID: cr.ID, SiteID: cr.SiteID, Name: cr.Name, Priority: cr.Priority,
		Logic: cr.Logic, Conditions: cr.Conditions, Action: cr.Action, ActionParam: cr.ActionParam, Shadow: cr.Shadow,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cr.ID = id
	err = a.Proxy.EditRuntime(func(edit *store.RuntimeEdit) error {
		if compiled.AutoShield != nil {
			if _, err := edit.GetSite(cr.SiteID); err != nil {
				return err
			}
		}
		if id == 0 {
			return edit.CreateRule(&cr)
		}
		return edit.UpdateRule(&cr)
	})
	if errors.Is(err, sql.ErrNoRows) && !errors.Is(err, store.ErrRuntimeCandidate) {
		writeErr(w, http.StatusBadRequest, "规则所属站点不存在")
		return
	}
	if err != nil {
		writeRuntimeEditError(w, err, "保存自定义规则失败")
		return
	}
	if id == 0 {
		a.audit(r, "新增自定义规则", fmt.Sprintf("%s action=%s site=%d", cr.Name, cr.Action, cr.SiteID))
	} else {
		a.audit(r, "修改自定义规则", fmt.Sprintf("id=%d %s", id, cr.Name))
	}
	writeJSON(w, cr)
}

func (a *API) screenHistory(w http.ResponseWriter) {
	recent, err := a.Store.RecentAttackLogs(60)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]any{"list": a.logsWithCoordinates(recent)})
}

func (a *API) logs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("screen") == "1" {
		a.screenHistory(w)
		return
	}
	page, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("size"))
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 200 {
		size = 20
	}
	from, to := q.Get("from"), q.Get("to")
	if !validLogRange(from, to) {
		writeErr(w, http.StatusBadRequest, "日志时间范围无效")
		return
	}
	if page-1 > int(^uint(0)>>1)/size {
		writeErr(w, http.StatusBadRequest, "日志页码超出范围")
		return
	}
	ip, domain, action := q.Get("ip"), q.Get("domain"), q.Get("action")
	attackOnly := q.Get("attack_only") == "1"
	var list []store.AttackLog
	var total int
	var more bool
	var err error
	lookahead := q.Get("lookahead") == "1"
	snapshot := q.Get("snapshot")
	if lookahead {
		var ids store.AttackLogIDs
		if snapshot == "" {
			ids, err = a.Store.AttackLogSnapshot(r.Context())
			snapshot = fmt.Sprintf("%d:%d", ids.SQLite, ids.File)
		} else {
			left, right, found := strings.Cut(snapshot, ":")
			sqliteID, sqliteErr := strconv.ParseInt(left, 10, 64)
			fileID, fileErr := strconv.ParseInt(right, 10, 64)
			if !found || sqliteErr != nil || fileErr != nil || sqliteID < 0 || fileID < 0 {
				writeErr(w, http.StatusBadRequest, "日志分页快照无效，请重新查询")
				return
			}
			ids = store.AttackLogIDs{SQLite: sqliteID, File: fileID}
		}
		if err == nil {
			list, more, err = a.Store.QueryLogsWithNext(ip, domain, action, from, to, size, (page-1)*size, attackOnly, &ids)
		}
	} else {
		list, total, err = a.Store.QueryLogsInRange(ip, domain, action, from, to, size, (page-1)*size, attackOnly)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cityAvailable := a.Proxy.Geo.CityAvailable()
	for i := range list {
		entry := &list[i]
		if entry.City == "" && cityAvailable {
			entry.City = historicalAttackLocation(*entry, a.Proxy.Geo.CityInfo(entry.ClientIP)).City
		}
	}
	described := make([]describedAttackLog, 0, len(list))
	for _, entry := range list {
		row := describeAttackLog(entry)
		row.ExternalIntel = a.Proxy.ExternalBlocklistMatch(entry.ClientIP)
		described = append(described, row)
	}
	result := map[string]any{"list": described, "page": page, "size": size}
	if lookahead {
		result["has_more"] = more
		result["snapshot"] = snapshot
	} else {
		result["total"] = total
	}
	writeJSON(w, result)
}

type describedAttackLog struct {
	store.AttackLog
	ExternalIntel *proxy.DROPMatch `json:"external_intel,omitempty"`
	Description   string           `json:"description"`
	CountryName   string           `json:"country_name,omitempty"`
}

func describeAttackLog(entry store.AttackLog) describedAttackLog {
	if entry.City != "" {
		entry.City = (proxy.GeoCity{Country: entry.Country, City: entry.City}).LocalizedCity()
	}
	return describedAttackLog{
		AttackLog:   entry,
		Description: proxy.AttackDescription(entry.Action, entry.RuleID, entry.Msg),
		CountryName: proxy.CountryDisplayName(entry.Country),
	}
}

type locatedAttackLog struct {
	describedAttackLog
	Lat *float64 `json:"lat,omitempty"`
	Lon *float64 `json:"lon,omitempty"`
}

func (a *API) logsWithCoordinates(list []store.AttackLog) []locatedAttackLog {
	out := make([]locatedAttackLog, 0, len(list))
	locations := make(map[string]proxy.GeoCity, len(list))
	for _, entry := range list {
		geo, ok := locations[entry.ClientIP]
		if !ok {
			geo = a.Proxy.Geo.CityInfo(entry.ClientIP)
			locations[entry.ClientIP] = geo
		}
		out = append(out, locateAttackLog(entry, geo))
	}
	return out
}

func historicalAttackLocation(entry store.AttackLog, geo proxy.GeoCity) proxy.GeoCity {
	if entry.Country != "" && !strings.EqualFold(entry.Country, geo.Country) {
		// IP 归属会变动。历史事件应使用当时记录的国家。
		geo = proxy.GeoCity{Country: entry.Country, City: entry.City}
	}
	if entry.City != "" && (geo.City == "" || geo.City == proxy.CountryDisplayName(geo.Country)) {
		geo.City = entry.City
	}
	return geo
}

func locateAttackLog(entry store.AttackLog, geo proxy.GeoCity) locatedAttackLog {
	geo = historicalAttackLocation(entry, geo)
	entry.Country, entry.City = geo.Country, geo.City
	if geo.City != "" || geo.Region != "" {
		entry.City = geo.LocalizedCity()
	}
	lat, lon := geo.Coordinates()
	located := locatedAttackLog{describedAttackLog: describeAttackLog(entry)}
	if (lat != 0 || lon != 0) && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 {
		located.Lat, located.Lon = &lat, &lon
	}
	return located
}

// clearLogs 清空攻击日志（不影响审计日志与生效中的信誉封禁）
func (a *API) clearLogs(w http.ResponseWriter, r *http.Request) {
	n, err := a.Store.ClearLogs()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	a.audit(r, "清空攻击日志", fmt.Sprintf("%d 条", n))
	writeJSON(w, map[string]any{"ok": "true", "deleted": n})
}

// exportCSV 流式导出：逐行写入响应，不把结果集全量载入内存
func validLogRange(from, to string) bool {
	for _, value := range []string{from, to} {
		if value == "" {
			continue
		}
		parsed, err := time.Parse(time.DateTime, value)
		if err != nil || parsed.Format(time.DateTime) != value {
			return false
		}
	}
	return from == "" || to == "" || from <= to
}

func (a *API) exportCSV(w http.ResponseWriter, r *http.Request) {
	const maxLogExports = 2
	if a.logExports.Add(1) > maxLogExports {
		a.logExports.Add(-1)
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusTooManyRequests, "日志导出繁忙，请稍后重试")
		return
	}
	defer a.logExports.Add(-1)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	idle := time.AfterFunc(csvExportIdleTimeout, cancel)
	defer idle.Stop()
	nextProgress := time.Now().Add(time.Second)
	q := r.URL.Query()
	ip, domain, action := q.Get("ip"), q.Get("domain"), q.Get("action")
	from, to := q.Get("from"), q.Get("to")
	if !validLogRange(from, to) {
		writeErr(w, http.StatusBadRequest, "日志时间范围无效")
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=niubwaf-attack-logs.csv")
	output := &csvExportWriter{writer: w, controller: http.NewResponseController(w)}
	bw := bufio.NewWriterSize(output, 32*1024)
	if _, err := bw.WriteString("\uFEFF"); err != nil {
		return
	}
	writer := csv.NewWriter(bw)
	if err := writer.Write([]string{"时间", "站点域名", "客户端IP", "国家", "城市", "方法", "URL", "动作", "规则ID", "描述", "严重级别", "状态码", "请求ID", "原始说明", "国家代码"}); err != nil {
		return
	}
	cityOn := a.Proxy.Geo.CityAvailable()
	rows := 0
	scanProgress := func() {
		if now := time.Now(); !now.Before(nextProgress) {
			idle.Reset(csvExportIdleTimeout)
			nextProgress = now.Add(time.Second)
		}
	}
	err := a.Store.EachLogInRange(ctx, ip, domain, action, from, to, scanProgress, func(l *store.AttackLog) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		scanProgress()
		rows++
		if cityOn && l.City == "" {
			l.City = historicalAttackLocation(*l, a.Proxy.Geo.CityInfo(l.ClientIP)).City
		}
		displayLog := describeAttackLog(*l)
		return writer.Write([]string{
			csvText(l.Ts), csvText(l.Domain), csvText(l.ClientIP), csvText(displayLog.CountryName), csvText(displayLog.City),
			csvText(l.Method), csvText(l.URL), csvText(l.Action), strconv.Itoa(l.RuleID),
			csvText(displayLog.Description), csvText(l.Severity),
			strconv.Itoa(l.Status), csvText(l.ReqID), csvText(l.Msg), csvText(l.Country),
		})
	})
	if err == nil {
		writer.Flush()
		err = writer.Error()
	}
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		if flushErr := output.flush(); !errors.Is(flushErr, http.ErrNotSupported) {
			err = flushErr
		}
	}
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("导出攻击日志CSV失败: %v", err)
		}
		if output.committed {
			panic(http.ErrAbortHandler)
		}
		w.Header().Del("Content-Type")
		w.Header().Del("Content-Disposition")
		writeErr(w, http.StatusServiceUnavailable, "日志导出失败，请稍后重试")
		return
	}
	a.audit(r, "导出攻击日志CSV", fmt.Sprintf("%d 条", rows))
}

const csvExportIdleTimeout = 30 * time.Second

type csvExportWriter struct {
	writer     io.Writer
	controller *http.ResponseController
	committed  bool
}

func (w *csvExportWriter) Write(p []byte) (int, error) {
	if err := w.writeDeadline(); err != nil {
		return 0, err
	}
	defer w.controller.SetWriteDeadline(time.Time{})
	w.committed = true
	return w.writer.Write(p)
}

func (w *csvExportWriter) flush() error {
	if err := w.writeDeadline(); err != nil {
		return err
	}
	defer w.controller.SetWriteDeadline(time.Time{})
	return w.controller.Flush()
}

func (w *csvExportWriter) writeDeadline() error {
	err := w.controller.SetWriteDeadline(time.Now().Add(csvExportIdleTimeout))
	if errors.Is(err, http.ErrNotSupported) {
		return nil
	}
	return err
}

func csvText(s string) string {
	if strings.HasPrefix(s, "\r") || strings.HasPrefix(s, "\n") || strings.HasPrefix(s, "\t") {
		return "'" + s
	}
	initial, _ := utf8.DecodeRuneInString(strings.TrimLeftFunc(s, unicode.IsSpace))
	if strings.ContainsRune("=+-@＝＋－＠", initial) {
		return "'" + s
	}
	return s
}

func (a *API) getSettings(w http.ResponseWriter) {
	keys := []string{"block_page", "geoip_mode", "geoip_countries", "log_retention_days", "semantic_mode",
		"reputation_enabled", "rep_window", "rep_threshold", "rep_ban_ttl", "rep_max_ttl", "trusted_proxies",
		"alert_enabled", "alert_threshold", "alert_window", "alert_cooldown",

		"intel_provider", "body_inspect_kb", "body_scan_kb", "allowed_content_types",
		"bot_verify_crawlers", "bot_path_limit",
		"inspect_interval_sec", "inspect_cert_warn_days", "inspect_upstream_failures", "inspect_disk_free_percent",
		"inspect_disk_free_mb", "inspect_backup_max_age_hours", "inspect_geoip_max_age_days", "inspect_ip2region_max_age_days", "inspect_geo_warn_days", "inspect_cooldown_sec"}
	out := map[string]string{}
	for _, k := range keys {
		out[k] = a.Store.GetSetting(k)
	}
	for _, k := range []string{"metrics_token", "intel_api_key", "intel_api_url", "alert_webhook", "alert_dingtalk", "alert_wecom"} {
		out[k+"_configured"] = strconv.FormatBool(a.Store.GetSetting(k) != "")
	}
	if out["geoip_mode"] == "" {
		out["geoip_mode"] = "off"
	}
	if out["log_retention_days"] == "" {
		out["log_retention_days"] = "30"
	}
	if out["semantic_mode"] == "" {
		out["semantic_mode"] = "observe"
	}
	for k, def := range map[string]string{"reputation_enabled": "on", "rep_window": "24", "rep_threshold": "30", "rep_ban_ttl": "60", "rep_max_ttl": "1440",
		"alert_enabled": "off", "alert_threshold": "50", "alert_window": "60", "alert_cooldown": "300",
		"intel_provider": "off", "body_inspect_kb": "2048", "body_scan_kb": "16",
		"inspect_interval_sec": "60", "inspect_cert_warn_days": "14", "inspect_upstream_failures": "3",
		"inspect_disk_free_percent": "10", "inspect_disk_free_mb": "1024", "inspect_backup_max_age_hours": "26",
		"inspect_geoip_max_age_days": "35", "inspect_ip2region_max_age_days": "90", "inspect_geo_warn_days": "5", "inspect_cooldown_sec": "21600"} {
		if out[k] == "" {
			out[k] = def
		}
	}
	out["geoip_available"] = fmt.Sprintf("%v", a.Proxy.Geo.Available())
	out["bot_crawler_sources"] = strings.Join(a.Proxy.VerifiedCrawlerSources(), ", ")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, out)
}

func (a *API) putSettings(w http.ResponseWriter, r *http.Request) {
	var body map[string]string
	if !decodeJSON(w, r, &body, jsonBodyLimit) {
		return
	}
	allowed := map[string]bool{"block_page": true, "geoip_mode": true, "geoip_countries": true, "log_retention_days": true, "semantic_mode": true,
		"reputation_enabled": true, "rep_window": true, "rep_threshold": true, "rep_ban_ttl": true, "rep_max_ttl": true, "trusted_proxies": true,
		"alert_enabled": true, "alert_webhook": true, "alert_dingtalk": true, "alert_wecom": true, "alert_threshold": true, "alert_window": true, "alert_cooldown": true,
		"metrics_token":  true,
		"intel_provider": true, "intel_api_key": true, "intel_api_url": true, "body_inspect_kb": true, "body_scan_kb": true, "allowed_content_types": true,
		"bot_verify_crawlers": true, "bot_path_limit": true,
		"inspect_interval_sec": true, "inspect_cert_warn_days": true, "inspect_upstream_failures": true, "inspect_disk_free_percent": true,
		"inspect_disk_free_mb": true, "inspect_backup_max_age_hours": true, "inspect_geoip_max_age_days": true, "inspect_ip2region_max_age_days": true, "inspect_geo_warn_days": true, "inspect_cooldown_sec": true}
	numRange := map[string][2]int{"rep_window": {1, 168}, "rep_threshold": {1, 100000}, "rep_ban_ttl": {1, 10080}, "rep_max_ttl": {1, 43200},
		"alert_threshold": {1, 1000000}, "alert_window": {10, 3600}, "alert_cooldown": {10, 86400}, "body_inspect_kb": {64, 102400}, "body_scan_kb": {16, 1024},
		"inspect_interval_sec": {30, 3600}, "inspect_cert_warn_days": {1, 90}, "inspect_upstream_failures": {1, 20},
		"inspect_disk_free_percent": {1, 90}, "inspect_disk_free_mb": {0, 1048576}, "inspect_backup_max_age_hours": {7, 8760},
		"inspect_geoip_max_age_days": {1, 3650}, "inspect_ip2region_max_age_days": {1, 3650}, "inspect_geo_warn_days": {0, 3650}, "inspect_cooldown_sec": {300, 604800},
		"bot_path_limit": {0, 128}}
	repChanged := false
	updates := make(map[string]string, len(body))
	for k, v := range body {
		if !allowed[k] {
			continue
		}
		if k == "geoip_mode" && v != "off" && v != "block" && v != "allow" {
			writeErr(w, 400, "geoip_mode 必须是 off/block/allow")
			return
		}
		if k == "semantic_mode" && v != "off" && v != "observe" && v != "block" {
			writeErr(w, 400, "semantic_mode 必须是 off/observe/block")
			return
		}
		if k == "reputation_enabled" && v != "on" && v != "off" {
			writeErr(w, 400, "reputation_enabled 必须是 on/off")
			return
		}
		if k == "alert_enabled" && v != "on" && v != "off" {
			writeErr(w, 400, "alert_enabled 必须是 on/off")
			return
		}
		if k == "bot_verify_crawlers" {
			if v != "on" && v != "off" {
				writeErr(w, 400, "bot_verify_crawlers 必须是 on/off")
				return
			}
		}

		if k == "intel_provider" && v != "off" && v != "generic" {
			writeErr(w, 400, "intel_provider 必须是 off/generic")
			return
		}
		if k == "intel_api_url" && v != "" {
			if !strings.HasPrefix(v, "https://") {
				writeErr(w, 400, "intel_api_url 必须以 https:// 开头")
				return
			}
			if !strings.Contains(v, "{ip}") {
				writeErr(w, 400, "intel_api_url 必须包含 {ip} 占位符")
				return
			}
		}
		if k == "allowed_content_types" {
			n := 0
			for _, raw := range strings.Split(v, ",") {
				t := strings.ToLower(strings.TrimSpace(raw))
				if t == "" {
					continue
				}
				n++
				if !engine.ValidContentType(t) {
					writeErr(w, 400, "allowed_content_types 含非法 Content-Type（需形如 type/subtype）: "+raw)
					return
				}
			}
			if n > 32 {
				writeErr(w, 400, "allowed_content_types 最多 32 项")
				return
			}
		}
		if (k == "alert_webhook" || k == "alert_dingtalk" || k == "alert_wecom") && v != "" &&
			!strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
			writeErr(w, 400, k+" 必须以 http:// 或 https:// 开头")
			return
		}
		if k == "trusted_proxies" {
			for _, raw := range strings.Split(v, ",") {
				raw = strings.TrimSpace(raw)
				if raw == "" {
					continue
				}
				if strings.Contains(raw, "/") {
					_, n, err := net.ParseCIDR(raw)
					if err != nil {
						writeErr(w, 400, "trusted_proxies 含非法 CIDR: "+raw)
						return
					}
					if ones, _ := n.Mask.Size(); ones == 0 {
						writeErr(w, 400, "trusted_proxies 不能信任全部网段（"+raw+"），否则客户端可伪造 XFF 绕过访问控制")
						return
					}
				} else if net.ParseIP(raw) == nil {
					writeErr(w, 400, "trusted_proxies 含非法 IP: "+raw)
					return
				}
			}
		}
		if rg, ok := numRange[k]; ok {
			n, err := strconv.Atoi(v)
			if err != nil || n < rg[0] || n > rg[1] {
				writeErr(w, 400, fmt.Sprintf("%s 必须是 %d–%d 的整数", k, rg[0], rg[1]))
				return
			}
		}
		if strings.HasPrefix(k, "rep_") || k == "reputation_enabled" {
			repChanged = true
		}

		updates[k] = v
	}
	// Finish the SQLite write before runtime publication acquires the engine build lock.
	err := a.Store.SetSettingsWithAudit(updates, consoleUser(r).Username, "修改设置", strings.Join(keysOf(updates), ","))
	if err != nil {
		log.Printf("应用或保存设置失败: %v", err)
		writeErr(w, http.StatusInternalServerError, "应用或保存设置失败")
		return
	}
	if a.Proxy != nil && store.ChangesRuntimeSettings(updates) && !a.applySavedConfig(w) {
		return
	}
	if repChanged {
		go a.Proxy.RefreshReputation()
	}
	writeJSON(w, map[string]string{"ok": "true"})
}

func writeRuntimeEditError(w http.ResponseWriter, err error, message string) {
	if errors.Is(err, store.ErrRuntimeCandidate) {
		log.Printf("代理候选配置未提交: %v", err)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, map[string]any{"saved": false, "applied": false, "error": "配置未保存。代理未能校验并发布候选配置，请检查服务日志。"})
		return
	}
	writeErr(w, http.StatusInternalServerError, message)
}

// The transaction has committed. Clients must not repeat a create operation.
func (a *API) applySavedConfig(w http.ResponseWriter) bool {
	if err := a.Proxy.ApplyConfig(); err != nil {
		writeSavedConfigConflict(w)
		return false
	}
	return true
}

func keysOf(m map[string]string) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

func (a *API) changePass(w http.ResponseWriter, r *http.Request) {
	var body struct{ Old, New string }
	if !decodeJSON(w, r, &body, jsonBodyLimit) {
		return
	}
	a.accountMu.Lock()
	defer a.accountMu.Unlock()
	identity, valid := a.authenticatedConsole(r)
	if !valid {
		writeErr(w, http.StatusUnauthorized, "未登录")
		return
	}
	account, err := a.lookupConsoleAccount(identity.Username)
	if err != nil || !account.Enabled {
		writeErr(w, http.StatusForbidden, "无法修改此账号密码")
		return
	}
	if ok, _ := store.VerifyPass(body.Old, account.PasswordHash); !ok {
		writeErr(w, 403, "原密码错误")
		return
	}
	if len(body.New) < 8 {
		writeErr(w, 400, "新密码至少 8 位")
		return
	}
	if body.New == body.Old {
		writeErr(w, 400, "新密码不能与原密码相同")
		return
	}
	if body.New == "admin123" {
		writeErr(w, 400, "不能使用已废弃的默认密码")
		return
	}
	if !validConsolePassword(body.New) {
		writeErr(w, 400, "新密码须为 8–256 字节并同时包含字母和数字")
		return
	}
	newHash := store.HashPass(body.New)
	if account.Username == rootAccount {
		err = a.Store.ReplaceRootConsolePassword(account.PasswordHash, newHash, true)
	} else {
		err = a.Store.ReplaceConsoleAccountPassword(account.Username, account.PasswordHash, newHash)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "更新密码失败")
		return
	}
	a.revokeConsoleSessions(identity.Username)
	identity.MustChange = false
	token, err := a.createConsoleSession(identity, newHash)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "密码已更新，请重新登录")
		return
	}
	http.SetCookie(w, a.sessionCookie(token, consoleIdleSeconds))
	a.audit(r, "修改控制台密码", "")
	writeJSON(w, map[string]any{"ok": "true", "must_change": false, "idle_remaining_ms": consoleIdleTimeout.Milliseconds()})
}
