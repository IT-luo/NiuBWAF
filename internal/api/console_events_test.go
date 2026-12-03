package api

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEventStreamSlotsGlobalLimit(t *testing.T) {
	var slots eventStreamSlots
	for i := range maxEventStreams {
		if !slots.acquire([sha256.Size]byte{byte(i)}) {
			t.Fatalf("stream %d rejected before the global limit", i+1)
		}
	}
	next := [sha256.Size]byte{maxEventStreams}
	if slots.acquire(next) {
		t.Fatal("a new session exceeded the global limit")
	}
	slots.release([sha256.Size]byte{0})
	if !slots.acquire(next) {
		t.Fatal("a disconnected stream did not free a global slot")
	}
	for i := 1; i <= maxEventStreams; i++ {
		slots.release([sha256.Size]byte{byte(i)})
	}
	if slots.active != 0 || len(slots.sessions) != 0 {
		t.Fatal("released streams retained session state")
	}
}

func TestConsoleAndWallboardShareSessionStreamLimit(t *testing.T) {
	a := fullTestAPI(t)
	h := a.Handler(http.NotFoundHandler())
	token, _ := a.issueConsoleSession(consoleIdentity{Username: "viewer", Role: roleViewer})
	otherToken, _ := a.issueConsoleSession(consoleIdentity{Username: "other-viewer", Role: roleViewer})
	finished := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("notify") == "1" {
			defer close(finished)
		}
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	open := func(ctx context.Context, path, session string, want int) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.AddCookie(&http.Cookie{Name: consoleEventCookie, Value: session})
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { res.Body.Close() })
		if res.StatusCode != want {
			t.Fatalf("%s returned %d, want %d", path, res.StatusCode, want)
		}
		return res
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disconnectCtx, disconnect := context.WithCancel(ctx)
	defer disconnect()
	open(disconnectCtx, "/api/events?notify=1", token, http.StatusOK)
	for range maxSessionEventStreams - 1 {
		open(ctx, "/api/screen/events", token, http.StatusOK)
	}
	for _, path := range []string{"/api/events", "/api/screen/events"} {
		res := open(ctx, path, token, http.StatusTooManyRequests)
		if res.Header.Get("Retry-After") != "5" || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("limit response must tell clients when to retry and prevent caching")
		}
		res.Body.Close()
	}
	open(ctx, "/api/events", otherToken, http.StatusOK)
	disconnect()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("canceled stream did not finish")
	}
	open(ctx, "/api/screen/events", token, http.StatusOK)
}
