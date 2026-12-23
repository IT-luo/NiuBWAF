package proxy

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestTorRefreshErrorDoesNotRevealMirrorToken(t *testing.T) {
	err := &url.Error{Op: "Get", URL: "https://mirror.test/tor?token=fixture", Err: errors.New("connection failed")}
	if text := torRefreshFailure(err); strings.Contains(text, "fixture") || strings.Contains(text, "mirror.test") {
		t.Fatalf("Tor log includes mirror URL: %s", text)
	}
}

func TestTorMirrorFallbackAndRecovery(t *testing.T) {
	list := &TorList{dataDir: t.TempDir()}
	var calls []string
	list.refreshFrom(torMirrorURL, torGitee, func(_ context.Context, address string) (string, error) {
		calls = append(calls, address)
		if address == torOfficialURL {
			return "", context.DeadlineExceeded
		}
		return "# snapshot-at: 2025-01-01T01:00:00+01:00\n192.0.2.1\n", nil
	})
	if status := list.Status(); !slices.Equal(calls, []string{torOfficialURL, torMirrorURL}) ||
		status["source"] != torGitee || status["updated"] == "" ||
		status["snapshot_at"] != "2025-01-01T00:00:00Z" || !list.Has("192.0.2.1") {
		t.Fatalf("calls=%v status=%v", calls, status)
	}
	reopened := &TorList{dataDir: list.dataDir}
	reopened.loadCache()
	if status := reopened.Status(); status["source"] != "磁盘缓存 · "+torGitee ||
		status["updated"] != list.Status()["updated"] || status["snapshot_at"] != list.Status()["snapshot_at"] || !reopened.Has("192.0.2.1") {
		t.Fatal(status)
	}
	reopened.refreshFrom(torMirrorURL, torGitee, func(_ context.Context, address string) (string, error) {
		if address == torOfficialURL {
			return "", errors.New("unavailable")
		}
		return "192.0.2.2\n<html>incomplete export</html>\n", nil
	})
	if !reopened.Has("192.0.2.1") || reopened.Status()["source"] != "磁盘缓存 · "+torGitee {
		t.Fatal("unavailable sources replaced the loaded cache")
	}
	reopened.refreshFrom(torMirrorURL, torGitee, func(_ context.Context, address string) (string, error) {
		if address != torOfficialURL {
			t.Fatal("mirror requested while the official source works")
		}
		return "192.0.2.2\n", nil
	})
	if reopened.Status()["source"] != torOfficial || reopened.Status()["snapshot_at"] != "" || !reopened.Has("192.0.2.2") || reopened.Has("192.0.2.1") {
		t.Fatal(reopened.Status())
	}
}
