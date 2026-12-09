package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
)

func TestProgramHealthIsLocalAndChecksDatabase(t *testing.T) {
	dbError := error(nil)
	health := withProgramHealth(http.NotFoundHandler(), "v1.6.0", func(context.Context) error { return dbError }, func(context.Context) bool { return true })
	check := func(remote string, code int, body string) {
		t.Helper()
		r := httptest.NewRequest("GET", "/_niubwaf/health", nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		health.ServeHTTP(w, r)
		if w.Code != code || (body != "" && w.Body.String() != body) {
			t.Fatalf("health = %d %q, want %d %q", w.Code, w.Body.String(), code, body)
		}
		wantPID := ""
		wantLimit := ""
		if code == http.StatusOK {
			wantPID = strconv.Itoa(os.Getpid())
			wantLimit = "true"
		}
		if pid := w.Header().Get("X-NiuBWAF-Worker-PID"); pid != wantPID {
			t.Fatalf("worker PID = %q, want %q", pid, wantPID)
		}
		if limit := w.Header().Get("X-NiuBWAF-Retiring-Limit-Reached"); limit != wantLimit {
			t.Fatalf("retiring limit = %q, want %q", limit, wantLimit)
		}
	}
	check("192.0.2.10:1234", 404, "")
	check("127.0.0.1:1234", 200, "v1.6.0\n")
	dbError = errors.New("unavailable")
	check("[::1]:1234", 503, "")
}
