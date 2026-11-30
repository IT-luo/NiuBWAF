package api

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRenewalKeepsConsoleEventStreamOpenPastOriginalDeadline(t *testing.T) {
	a := fullTestAPI(t)
	setTestAdminPass(a, "TestPassword123")
	h := a.Handler(http.NotFoundHandler())
	cookie, _ := loginCookie(t, h, "TestPassword123")
	csrf := csrfToken(t, h, cookie)
	deadline := time.Now().Add(time.Second)
	a.mu.Lock()
	a.sessions[cookie.Value] = deadline
	a.mu.Unlock()
	server := httptest.NewServer(h)
	defer server.Close()
	req, err := http.NewRequest(http.MethodGet, server.URL+"/api/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookie)
	res, err := (&http.Client{Timeout: 4 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	scanner := bufio.NewScanner(res.Body)
	if !scanner.Scan() || !strings.Contains(scanner.Text(), "hello") {
		t.Fatal("missing stream handshake")
	}
	activity := testJSONRequest(http.MethodPost, "/api/session/activity", "")
	activity.AddCookie(cookie)
	activity.Header.Set("X-NiuB-CSRF", csrf)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, activity)
	if rec.Code != 200 {
		t.Fatalf("renewal failed: %d", rec.Code)
	}
	time.Sleep(time.Until(deadline) + 25*time.Millisecond)
	a.Proxy.Hub.Broadcast(map[string]string{"type": "after-renewal"})
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "after-renewal") {
			return
		}
	}
	t.Fatalf("renewed stream did not deliver the event: %v", scanner.Err())
}

func TestConsoleSessionExpiresAfterTenMinutesWithoutActivity(t *testing.T) {
	for _, shared := range []bool{false, true} {
		name := "local"
		if shared {
			name = "shared"
		}
		t.Run(name, func(t *testing.T) {
			var first, second *API
			if shared {
				first, second = sharedSessionWorkers(t)
			} else {
				first = hardenAPI(t)
				setTestAdminPass(first, "TestPassword123")
				second = first
			}
			h := first.Handler(http.NotFoundHandler())
			cookie, _ := loginCookie(t, h, "TestPassword123")
			if cookie.MaxAge != 600 {
				t.Errorf("login cookie max age = %d, want 600", cookie.MaxAge)
			}
			csrf := csrfToken(t, h, cookie)
			setExpiry := func(expires time.Time) {
				if shared {
					if _, err := first.Store.DB.Exec("UPDATE console_sessions SET expires=?", expires.Unix()); err != nil {
						t.Fatal(err)
					}
					return
				}
				first.mu.Lock()
				first.sessions[cookie.Value] = expires
				first.mu.Unlock()
			}
			request := func(h http.Handler, method, path, csrf string) *httptest.ResponseRecorder {
				r := testJSONRequest(method, path, "")
				r.AddCookie(cookie)
				if csrf != "" {
					r.Header.Set("X-NiuB-CSRF", csrf)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w
			}
			remaining := func(rec *httptest.ResponseRecorder) int64 {
				t.Helper()
				var body struct {
					IdleRemainingMS int64 `json:"idle_remaining_ms"`
				}
				if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
					t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
				}
				return body.IdleRemainingMS
			}
			setExpiry(time.Now().Add(2 * time.Minute))
			if got := remaining(request(h, "GET", "/api/me", "")); got < 115000 || got > 120000 {
				t.Errorf("a read should not renew the session, remaining %d ms", got)
			}
			other := second.Handler(http.NotFoundHandler())
			if got := request(other, "POST", "/api/session/activity", "").Code; got != http.StatusForbidden {
				t.Errorf("activity without CSRF gave %d, want 403", got)
			}
			renewed := request(other, "POST", "/api/session/activity", csrf)
			if got := remaining(renewed); got < 598000 || got > 600000 {
				t.Errorf("activity should renew for ten minutes, remaining %d ms", got)
			}
			if got := adminCookie(t, renewed); got.Value != cookie.Value || got.MaxAge != 600 {
				t.Errorf("unexpected renewed cookie: max age %d", got.MaxAge)
			}
			if got := remaining(request(h, "GET", "/api/me", "")); got < 598000 {
				t.Error("the first worker did not see the renewed expiry")
			}
			setExpiry(time.Now().Add(-time.Second))
			if got := request(other, "POST", "/api/session/activity", csrf).Code; got != 401 {
				t.Errorf("expired session accepted renewal: %d", got)
			}
			if got := request(h, "GET", "/api/me", "").Code; got != 401 {
				t.Errorf("expired session is still authorized: %d", got)
			}
		})
	}
}

func TestPurgeExpiredSessions(t *testing.T) {
	a := hardenAPI(t)
	now := time.Now()
	a.mu.Lock()
	a.sessions["expired1"] = now.Add(-2 * time.Hour)
	a.sessions["expired2"] = now.Add(-time.Second)
	a.sessions["valid"] = now.Add(time.Hour)
	a.mu.Unlock()

	a.PurgeExpiredSessions()

	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.sessions["expired1"]; ok {
		t.Fatal("过期会话 expired1 应被清除")
	}
	if _, ok := a.sessions["expired2"]; ok {
		t.Fatal("过期会话 expired2 应被清除")
	}
	if _, ok := a.sessions["valid"]; !ok {
		t.Fatal("未过期会话 valid 不应被清除")
	}
	if len(a.sessions) != 1 {
		t.Fatalf("应仅剩 1 个有效会话, got %d", len(a.sessions))
	}
}

func TestAuthedLazyDeletesExpired(t *testing.T) {
	a := hardenAPI(t)
	a.mu.Lock()
	a.sessions["stale"] = time.Now().Add(-time.Hour)
	a.mu.Unlock()

	req := httptest.NewRequest("GET", "/api/sites", nil)
	req.AddCookie(&http.Cookie{Name: "niub_admin", Value: "stale"})

	if a.authed(req) {
		t.Fatal("过期会话不应通过鉴权")
	}
	a.mu.Lock()
	_, still := a.sessions["stale"]
	a.mu.Unlock()
	if still {
		t.Fatal("authed 应惰性删除已过期会话")
	}
}

func TestLoginSweepBoundsSessionMap(t *testing.T) {
	a := hardenAPI(t)
	// 预置大量过期会话，模拟长期运行后的陈旧累积
	a.mu.Lock()
	for i := 0; i < 50; i++ {
		a.sessions["old"+string(rune('a'+i%26))+string(rune('0'+i/26))] = time.Now().Add(-13 * time.Hour)
	}
	a.mu.Unlock()

	h := a.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	// 一次成功登录应顺带清扫全部过期会话
	loginCookie(t, h, "admin123")

	a.mu.Lock()
	n := len(a.sessions)
	a.mu.Unlock()
	if n != 1 {
		t.Fatalf("登录后应仅保留本次新会话, got %d", n)
	}
}
