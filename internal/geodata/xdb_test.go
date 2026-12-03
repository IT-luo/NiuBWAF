package geodata

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type xdbTestTransport func(*http.Request) (*http.Response, error)

func (f xdbTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestXDBSelectionRejectsExpiredManifest(t *testing.T) {
	root := t.TempDir()
	if err := selectXDB(root, xdbRelease{digest: strings.Repeat("a", 64), sequence: 1, expiresAt: time.Now().Add(-time.Second)}); err == nil {
		t.Fatal("expired manifest was accepted for activation")
	}
	if version, err := readXDBSelection(root); err != nil || version != "" {
		t.Fatalf("selection changed to %q: %v", version, err)
	}
}

func TestOfficialXDBVerifiesGitBlobDigest(t *testing.T) {
	const content = "official IPv4 fixture"
	version := fmt.Sprintf("%x", sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s", len(content), content))))
	u, err := New(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	u.client.Transport = xdbTestTransport(func(r *http.Request) (*http.Response, error) {
		var data string
		switch r.URL.String() {
		case xdbMetadata:
			data = fmt.Sprintf(`[{"name":"%s","type":"file","sha":"%s","size":%d}]`, xdbName, version, len(content))
		case xdbOfficial:
			data = content
		default:
			return nil, fmt.Errorf("unexpected XDB URL: %s", r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(data)), ContentLength: int64(len(data))}, nil
	})
	release, err := u.discoverXDB(context.Background())
	if err != nil || release.digest != version {
		t.Fatalf("upstream release = %+v, %v", release, err)
	}
	path, _, err := u.stageXDB(context.Background(), release)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyXDBFile(path, version); err != nil {
		t.Fatal(err)
	}
}

func TestRefreshUpdatesXDBIndependentlyAndPersistsSelection(t *testing.T) {
	dataDir := t.TempDir()
	const first = "first data"
	const second = "second data"
	firstVersion := fmt.Sprintf("%x", sha256.Sum256([]byte(first)))
	secondVersion := fmt.Sprintf("%x", sha256.Sum256([]byte(second)))
	var mu sync.Mutex
	body, advertised := first, firstVersion
	sequence := 1
	expires := time.Now().Add(time.Hour).UTC()
	downloads := 0
	server, key := signedMirror(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/dbip.json":
			http.Error(w, "DB-IP unavailable", http.StatusBadGateway)
		case "/ip2region.json":
			json.NewEncoder(w).Encode(map[string]any{"sha256": advertised, "sequence": sequence, "expires_at": expires})
		case "/" + xdbName:
			downloads++
			fmt.Fprint(w, body)
		default:
			http.NotFound(w, r)
		}
	})
	u, err := NewWithPublicKey(dataDir, server.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	u.client.Transport = server.Client().Transport
	var loaded string
	runtime := Runtime{
		ActiveDBIP: func() string { return "2026-12" },
		ActiveXDB:  func() string { return XDBVersion(dataDir, loaded) },
		ApplyDBIP:  func(string) error { return errors.New("DB-IP should not be applied") },
		ApplyXDB: func(path string, selectVersion func() error) error {
			if err := selectVersion(); err != nil {
				return err
			}
			loaded = path
			return nil
		},
	}
	ctx := context.Background()
	if err := u.Refresh(ctx, runtime, nil, false); err != nil {
		t.Fatalf("XDB discovery should work independently: %v", err)
	}
	if status := u.Status(); status.XDB.Latest != firstVersion || status.Error == "" || loaded != "" {
		t.Fatalf("after discovery: status=%+v xdb=%+v loaded=%q", status, status.XDB, loaded)
	}
	if err := u.Refresh(ctx, runtime, &Selection{XDBVersion: firstVersion}, false); err != nil {
		t.Fatal(err)
	}
	saved, err := LiveXDB(dataDir, "")
	if err != nil || saved != loaded || runtime.ActiveXDB() != firstVersion {
		t.Fatalf("persisted selection = %q, %v; loaded = %q", saved, err, loaded)
	}
	if path, err := LiveXDB(dataDir, firstVersion); err != nil || path != "" {
		t.Fatalf("already active = %q, %v", path, err)
	}
	mu.Lock()
	body, advertised = "corrupted", secondVersion
	sequence = 2
	mu.Unlock()
	if err := u.Refresh(ctx, runtime, nil, true); err == nil || u.Status().XDB.Error == "" {
		t.Fatalf("expected automatic update to reject damaged content: %v", err)
	}
	if current, err := LiveXDB(dataDir, ""); err != nil || current != saved || loaded != saved {
		t.Fatalf("failed update replaced old selection: %q, %v", current, err)
	}
	mu.Lock()
	body = second
	mu.Unlock()
	// DB-IP still fails, but the valid XDB is independently applied.
	if err := u.Refresh(ctx, runtime, nil, true); err == nil || runtime.ActiveXDB() != secondVersion {
		t.Fatalf("automatic XDB update did not succeed independently: %v", err)
	}
	if status := u.Status(); status.XDB.Error != "" {
		t.Fatalf("previous XDB error was not cleared: %+v", status.XDB)
	}
	if _, err := os.Stat(saved); err != nil {
		t.Fatalf("previous XDB file was removed: %v", err)
	}
	mu.Lock()
	sequence = 4
	mu.Unlock()
	_ = u.Refresh(ctx, runtime, nil, true)
	restarted, err := NewWithPublicKey(dataDir, server.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	restarted.client.Transport = server.Client().Transport
	mu.Lock()
	body, advertised, sequence = first, firstVersion, 3
	mu.Unlock()
	if err := restarted.Refresh(ctx, runtime, &Selection{XDBVersion: firstVersion}, false); err == nil || runtime.ActiveXDB() != secondVersion {
		t.Fatalf("older signed XDB was accepted after restart: %v", err)
	}
	mu.Lock()
	sequence, expires = 5, time.Now().Add(-time.Hour).UTC()
	mu.Unlock()
	if err := restarted.Refresh(ctx, runtime, &Selection{XDBVersion: firstVersion}, false); err == nil || runtime.ActiveXDB() != secondVersion {
		t.Fatalf("expired signed XDB was accepted: %v", err)
	}
	mu.Lock()
	gotDownloads := downloads
	mu.Unlock()
	if gotDownloads != 3 {
		t.Fatalf("got %d downloads, want initial installation, failed update, and successful retry", gotDownloads)
	}
}

func TestDiscoverXDBKeepsExistingDBIPOnlyMirror(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	u, err := New(t.TempDir(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.client.Transport = server.Client().Transport
	if release, err := u.discoverXDB(context.Background()); err != nil || release.digest != "" {
		t.Fatalf("missing optional XDB manifest = %+v, %v", release, err)
	}
	if err := u.Refresh(context.Background(), Runtime{}, nil, false); err == nil {
		t.Fatal("combined check succeeded without finding any release")
	}
}
