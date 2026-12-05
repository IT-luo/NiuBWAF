package api

import (
	"bufio"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/store"
)

func TestEndWallboardReportsStorageFailure(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	a := &API{Store: &store.Store{DB: db}}
	r := httptest.NewRequest(http.MethodDelete, "https://waf.example/api/screen/session", nil)
	r.Header.Set("Origin", "https://waf.example")
	r.AddCookie(&http.Cookie{Name: "niub_screen", Value: "test-cookie"})
	w := httptest.NewRecorder()
	a.endWallboardSession(w, r)
	if w.Code != http.StatusInternalServerError || len(w.Result().Cookies()) != 0 {
		t.Fatalf("storage failure returned %d with %d cookies, want 500 and retained cookie", w.Code, len(w.Result().Cookies()))
	}
	r = httptest.NewRequest(http.MethodDelete, "https://waf.example/api/screen/session", nil)
	r.Header.Set("Origin", "https://waf.example")
	r.Header.Set("X-NiuB-CSRF", "test-token")
	w = httptest.NewRecorder()
	a.endWallboardSession(w, r)
	if w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
		t.Fatalf("unavailable owner session returned %d with %d cookies, want 401 without clearing the cookie", w.Code, len(w.Result().Cookies()))
	}
}

func TestWallboardDisplaySession(t *testing.T) {
	a := fullTestAPI(t)
	h := a.Handler(http.NotFoundHandler())
	admin, csrf := a.issueConsoleSession(consoleIdentity{Username: rootAccount, Role: roleAdmin})
	adminCookie := &http.Cookie{Name: "niub_admin", Value: admin}
	request := func(method, path, body, origin, csrf string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://waf.example"+path, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-NiuB-CSRF", csrf)
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const sessionPath = "/api/screen/session"
	const origin = "https://waf.example"
	check := func(w *httptest.ResponseRecorder, want int) {
		t.Helper()
		if w.Code != want {
			t.Fatalf("status = %d, want %d, body %s", w.Code, want, w.Body)
		}
	}
	check(request("GET", "/api/screen/stats", "", "", "", adminCookie), 200)
	check(request("POST", sessionPath, `{"duration_hours":8}`, origin, "", adminCookie), 403)
	check(request("POST", sessionPath, `{"duration_hours":12}`, origin, csrf, adminCookie), 400)
	viewer, viewerCSRF := a.issueConsoleSession(consoleIdentity{Username: "viewer", Role: roleViewer})
	check(request("GET", "/api/screen/stats", "", "", "", &http.Cookie{Name: "niub_admin", Value: viewer}), 200)
	check(request("POST", sessionPath, `{"duration_hours":8}`, origin, viewerCSRF, &http.Cookie{Name: "niub_admin", Value: viewer}), 403)
	start := request("POST", sessionPath, `{"duration_hours":8}`, origin, csrf, adminCookie)
	check(start, 200)
	cookies := start.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected one display cookie, got %d", len(cookies))
	}
	display := cookies[0]
	if display.Name != "niub_screen" || display.Path != "/api/screen/" || !display.HttpOnly ||
		!display.Secure || display.SameSite != http.SameSiteStrictMode || display.MaxAge != 8*3600 {
		t.Fatal("invalid display cookie attributes")
	}
	a.mu.Lock()
	a.sessions[admin] = time.Now().Add(-time.Second)
	a.mu.Unlock()
	check(request("GET", "/api/screen/stats", "", "", "", adminCookie, display), 200)
	check(request("GET", "/api/screen/history", "", "", "", display), 200)
	check(request("GET", "/api/screen/analytics", "", "", "", display), 200)
	check(request("GET", "/api/stats", "", "", "", display), 401)
	check(request("GET", "/api/stats", "", "", "", &http.Cookie{Name: "niub_admin", Value: display.Value}), 401)
	check(request("POST", "/api/session/activity", "", origin, csrf, adminCookie, display), 401)
	check(request("GET", "/api/screen/settings", "", "", "", display), 404)
	check(request("DELETE", sessionPath, "", "", "", display), 403)
	check(request("DELETE", sessionPath, "", "https://another.example", "", display), 403)
	check(request("DELETE", sessionPath, "", origin, "", display), 200)
	check(request("GET", "/api/screen/stats", "", "", "", display), 401)
	check(request("GET", "/api/screen/events", "", "", "", display), 401)

	admin, csrf = a.issueConsoleSession(consoleIdentity{Username: rootAccount, Role: roleAdmin})
	adminCookie.Value = admin
	next := request("POST", sessionPath, `{"duration_hours":24}`, origin, csrf, adminCookie)
	check(next, 200)
	display = next.Result().Cookies()[0]
	if display.MaxAge != 24*3600 {
		t.Fatal("expected a 24-hour display cookie")
	}
	if _, err := a.Store.DB.Exec("UPDATE console_sessions SET expires=?", time.Now().Add(-time.Second).Unix()); err != nil {
		t.Fatal(err)
	}
	check(request("GET", "/api/screen/stats", "", "", "", display), 401)
	check(request("GET", "/api/screen/events", "", "", "", display), 401)
}

func TestWallboardDisplayStreamSurvivesConsoleLogoutAndStopsOnRevocation(t *testing.T) {
	worker, replacement := sharedSessionWorkers(t)
	handler := worker.Handler(http.NotFoundHandler())
	nextHandler := replacement.Handler(http.NotFoundHandler())
	admin, _ := loginCookie(t, handler, "TestPassword123")
	csrf := csrfToken(t, handler, admin)
	post := testJSONRequest(http.MethodPost, "/api/screen/session", `{"duration_hours":8}`)
	post.Header.Set("X-NiuB-CSRF", csrf)
	post.AddCookie(admin)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, post)
	if response.Code != http.StatusOK {
		t.Fatalf("start display: %d %s", response.Code, response.Body)
	}
	display := response.Result().Cookies()[0]

	logout := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	logout.Header.Set("X-NiuB-CSRF", csrf)
	logout.AddCookie(admin)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, logout)
	if response.Code != http.StatusOK {
		t.Fatalf("logout: %d %s", response.Code, response.Body)
	}

	server := httptest.NewServer(nextHandler)
	defer server.Close()
	req, err := http.NewRequest(http.MethodGet, server.URL+"/api/screen/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(display)
	client := &http.Client{Timeout: 5 * time.Second}
	stream, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	if stream.StatusCode != http.StatusOK {
		t.Fatalf("stream status: %d", stream.StatusCode)
	}
	scanner := bufio.NewScanner(stream.Body)
	readEvent := func(want string) {
		t.Helper()
		for scanner.Scan() {
			if line := scanner.Text(); line != "" {
				if !strings.Contains(line, want) {
					t.Fatalf("expected %s, got %q", want, line)
				}
				return
			}
		}
		t.Fatalf("missing event %s: %v", want, scanner.Err())
	}
	readEvent("hello")
	replacement.Proxy.Hub.Broadcast(map[string]string{"type": "alert"})
	replacement.Proxy.Hub.Broadcast(map[string]string{"type": "qps"})
	readEvent("qps")

	stop := httptest.NewRequest(http.MethodDelete, "https://waf.example/api/screen/session", nil)
	stop.Header.Set("Origin", "https://waf.example")
	stop.AddCookie(display)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, stop)
	if response.Code != http.StatusOK {
		t.Fatalf("end display: %d %s", response.Code, response.Body)
	}
	replacement.Proxy.Hub.Broadcast(map[string]string{"type": "attack"})
	for scanner.Scan() {
		if scanner.Text() != "" {
			t.Fatalf("revoked stream sent %q", scanner.Text())
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("revoked stream did not close: %v", err)
	}
}

func TestWallboardLegacyCredentialsAreInvalidAfterRotation(t *testing.T) {
	a := fullTestAPI(t)
	a.ConsoleSessionScope = "shared-test-supervisor"
	account, err := a.lookupConsoleAccount(rootAccount)
	if err != nil {
		t.Fatal(err)
	}
	legacyToken := store.RandToken()
	expires := time.Now().Add(time.Hour)
	legacy := store.ConsoleSession{Username: rootAccount, Role: roleAdmin, Expires: expires}
	if err := a.Store.SaveConsoleSession("wallboard:"+a.ConsoleSessionScope, legacyToken, legacy, account.PasswordHash); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/screen/stats", nil)
	r.AddCookie(&http.Cookie{Name: "niub_screen", Value: legacyToken})
	w := httptest.NewRecorder()
	a.Handler(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("legacy wallboard cookie returned %d, want 401", w.Code)
	}
}

func TestWallboardDisplayHasOneActiveSessionPerConsoleLogin(t *testing.T) {
	worker, replacement := sharedSessionWorkers(t)
	first := worker.Handler(http.NotFoundHandler())
	second := replacement.Handler(http.NotFoundHandler())
	admin, _ := loginCookie(t, first, "TestPassword123")
	csrf := csrfToken(t, first, admin)
	start := func(handler http.Handler, login *http.Cookie, token string) *httptest.ResponseRecorder {
		r := testJSONRequest(http.MethodPost, "/api/screen/session", `{"duration_hours":8}`)
		r.Header.Set("X-NiuB-CSRF", token)
		r.AddCookie(login)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	ready := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, 2)
	for _, handler := range []http.Handler{first, second} {
		go func() {
			<-ready
			responses <- start(handler, admin, csrf)
		}()
	}
	close(ready)
	winner, duplicate := <-responses, <-responses
	if winner.Code == http.StatusConflict {
		winner, duplicate = duplicate, winner
	}
	if winner.Code != http.StatusOK || duplicate.Code != http.StatusConflict {
		t.Fatalf("concurrent starts returned %d and %d", winner.Code, duplicate.Code)
	}
	display := winner.Result().Cookies()[0]
	other, _ := loginCookie(t, second, "TestPassword123")
	otherStart := start(second, other, csrfToken(t, second, other))
	if otherStart.Code != http.StatusOK {
		t.Fatalf("start from another console login: %d", otherStart.Code)
	}
	if otherStart.Result().Cookies()[0].Value == display.Value {
		t.Fatal("different console logins received the same display session")
	}
	end := httptest.NewRequest(http.MethodDelete, "https://waf.example/api/screen/session", nil)
	end.Header.Set("Origin", "https://waf.example")
	end.Header.Set("X-NiuB-CSRF", csrf)
	end.AddCookie(admin)
	end.AddCookie(&http.Cookie{Name: "niub_screen", Value: "stale-cookie"})
	status := httptest.NewRequest(http.MethodGet, "https://waf.example/api/screen/session", nil)
	status.AddCookie(admin)
	state := httptest.NewRecorder()
	second.ServeHTTP(state, status)
	if state.Code != http.StatusOK || !strings.Contains(state.Body.String(), `"recover":true`) {
		t.Fatalf("missing cookie recovery: %d %s", state.Code, state.Body.String())
	}
	w := httptest.NewRecorder()
	second.ServeHTTP(w, end)
	if w.Code != http.StatusOK {
		t.Fatalf("end display: %d", w.Code)
	}
	restarted := start(first, admin, csrf)
	if restarted.Code != http.StatusOK {
		t.Fatalf("restart display: %d", restarted.Code)
	}
	if restarted.Result().Cookies()[0].Value == display.Value {
		t.Fatal("restart reused the ended display credential")
	}
}
