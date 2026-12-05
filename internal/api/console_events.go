package api

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const (
	consoleEventCookie     = "niub_admin"
	maxEventStreams        = 64
	maxSessionEventStreams = 4
)

// eventStreamSlots caps the combined console and wallboard subscriptions of a worker.
type eventStreamSlots struct {
	mu       sync.Mutex
	active   int
	sessions map[[sha256.Size]byte]int
}

func (s *eventStreamSlots) acquire(key [sha256.Size]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= maxEventStreams || s.sessions[key] >= maxSessionEventStreams {
		return false
	}
	if s.sessions == nil {
		s.sessions = make(map[[sha256.Size]byte]int)
	}
	s.active++
	s.sessions[key]++
	return true
}

func (s *eventStreamSlots) release(key [sha256.Size]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	if s.sessions[key] == 1 {
		delete(s.sessions, key)
	} else {
		s.sessions[key]--
	}
}

// eventSession verifies the session at subscription time. Local sessions also
// have a revocation channel. Shared sessions are checked against the database
// before each event or heartbeat.
func (a *API) eventSession(r *http.Request) (<-chan struct{}, time.Time, bool) {
	cookie, err := r.Cookie(consoleEventCookie)
	if err != nil {
		return nil, time.Time{}, false
	}
	if a.ConsoleSessionScope != "" {
		session, err := a.Store.ConsoleSession(a.ConsoleSessionScope, cookie.Value)
		return nil, session.Expires, err == nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	expires, ok := a.sessions[cookie.Value]
	if !ok || !time.Now().Before(expires) {
		a.deleteSessionLocked(cookie.Value)
		return nil, time.Time{}, false
	}
	if a.eventDone == nil {
		a.eventDone = make(map[string]chan struct{})
	}
	done := a.eventDone[cookie.Value]
	if done == nil {
		done = make(chan struct{})
		a.eventDone[cookie.Value] = done
	}
	return done, expires, true
}

func (a *API) events(w http.ResponseWriter, r *http.Request) {
	a.streamEvents(w, r, a.eventSession, consoleEventCookie, false)
}

func (a *API) streamEvents(w http.ResponseWriter, r *http.Request, session func(*http.Request) (<-chan struct{}, time.Time, bool), cookieName string, wallboard bool) {
	w.Header().Set("Cache-Control", "no-store")
	if _, ok := w.(http.Flusher); !ok {
		writeErr(w, http.StatusInternalServerError, "不支持 SSE")
		return
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil || cookie.Value == "" {
		writeErr(w, http.StatusUnauthorized, "会话已过期或撤销")
		return
	}
	revoked, expires, ok := session(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "会话已过期或撤销")
		return
	}
	key := sha256.Sum256([]byte(cookieName + "\x00" + cookie.Value))
	if !a.eventStreams.acquire(key) {
		w.Header().Set("Retry-After", "5")
		writeErr(w, http.StatusTooManyRequests, "实时事件连接已达上限，请关闭其他标签页后重试")
		return
	}
	defer a.eventStreams.release(key)
	w.Header().Set("Content-Type", "text/event-stream")
	controller := http.NewResponseController(w)
	defer controller.SetWriteDeadline(time.Time{})
	send := func(format string, args ...any) bool {
		select {
		case <-revoked:
			return false
		case <-r.Context().Done():
			return false
		default:
		}
		_, currentExpiry, valid := session(r)
		if !valid {
			return false
		}
		deadline := time.Now().Add(5 * time.Second)
		if currentExpiry.Before(deadline) {
			deadline = currentExpiry
		}
		if err := controller.SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return false
		}
		_, err := fmt.Fprintf(w, format, args...)
		return err == nil && controller.Flush() == nil
	}
	ch := a.Proxy.Hub.Subscribe()
	defer a.Proxy.Hub.Unsubscribe(ch)
	if !send("data: {\"type\":\"hello\"}\n\n") {
		return
	}
	expiry := time.NewTimer(time.Until(expires))
	defer expiry.Stop()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-revoked:
			return
		case <-expiry.C:
			_, currentExpiry, valid := session(r)
			if !valid {
				return
			}
			expiry.Reset(time.Until(currentExpiry))
		case <-r.Context().Done():
			return
		case data := <-ch:
			if wallboard {
				var event struct{ Type string }
				if json.Unmarshal(data, &event) != nil || (event.Type != "attack" && event.Type != "qps") {
					continue
				}
			}
			if !send("data: %s\n\n", data) {
				return
			}
		case <-ping.C:
			if !send(": ping\n\n") {
				return
			}
		}
	}
}
