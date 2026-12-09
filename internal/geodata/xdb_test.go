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
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"niubwaf/internal/background"
)

func TestDailyRefreshRecordsEachProviderFailure(t *testing.T) {
	for _, fail := range []string{"dbip", "ip2region", "previous install"} {
		t.Run(fail, func(t *testing.T) {
			expires := time.Now().Add(time.Hour).UTC()
			server, key := signedMirror(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/"+fail+".json" {
					http.Error(w, "unavailable", http.StatusBadGateway)
					return
				}
				const month = "2026-11"
				if r.URL.Path == "/dbip.json" {
					digests := map[string]string{}
					for _, db := range databases {
						digests[db.archive(month)] = strings.Repeat("a", 64)
					}
					json.NewEncoder(w).Encode(map[string]any{"month": month, "sha256": digests})
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"sha256": strings.Repeat("b", 64), "sequence": 1, "expires_at": expires})
			})
			u, err := NewWithPublicKey(t.TempDir(), server.URL, key)
			if err != nil {
				t.Fatal(err)
			}
			u.client.Transport = server.Client().Transport
			if fail == "previous install" {
				u.xdbInstallError = "previous install failed"
			}
			var registry background.Registry
			ctx, cancel := context.WithCancel(registry.Context(context.Background()))
			done := u.RunRefresh(ctx, Runtime{}, false)
			defer func() { cancel(); <-done }()
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				jobs := registry.Snapshot()
				if len(jobs) == 1 && !jobs[0].LastRun.IsZero() && !jobs[0].Running {
					s := u.Status()
					if (s.Error != "") != (fail == "dbip") || s.XDB == nil || (s.XDB.Error != "") != (fail != "dbip") {
						t.Fatalf("provider status %+v xdb %+v", s, s.XDB)
					}
					if jobs[0].Name != "geo.update" || jobs[0].LastError.IsZero() || !jobs[0].LastSuccess.IsZero() {
						t.Fatalf("task status %+v", jobs[0])
					}
					return
				}
				time.Sleep(time.Millisecond)
			}
			t.Fatal("daily task did not finish")
		})
	}
}

type xdbTestTransport func(*http.Request) (*http.Response, error)

// Set NIUBWAF_TEST_LIVE_XDB=1 to also exercise the pinned public archive over TLS.
func TestGoProxyXDBEntryPoint(t *testing.T) {
	for _, live := range []bool{false, true} {
		t.Run(fmt.Sprintf("live=%t", live), func(t *testing.T) {
			if live && os.Getenv("NIUBWAF_TEST_LIVE_XDB") != "1" {
				t.Skip("requires public network")
			}
			t.Setenv("NIUBWAF_XDB_SOURCE", "")
			dir := t.TempDir()
			u, err := NewWithPublicKey(dir, "", "")
			if err != nil {
				t.Fatal(err)
			}
			transport := http.DefaultTransport
			zipRequests := 0
			u.client.Transport = xdbTestTransport(func(r *http.Request) (*http.Response, error) {
				var body string
				switch r.URL.String() {
				case xdbModuleURL + ".info":
					body = `{"Version":"v3.18.0+incompatible"}`
				case xdbModuleURL + ".zip":
					zipRequests++
					body = "version https://git-lfs.github.com/spec/v1"
				default:
					return nil, errors.New("provider unavailable")
				}
				if live {
					return transport.RoundTrip(r)
				}
				return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			var active string
			runtime := Runtime{ActiveXDB: func() string { return active }, ApplyXDB: func(path string, selectVersion func() error) error {
				if err := selectVersion(); err != nil {
					return err
				}
				active = XDBVersion(dir, path)
				return nil
			}}
			ctx := context.Background()
			if err := u.Refresh(ctx, runtime, nil, false); err != nil {
				t.Fatal(err)
			}
			const want = "c3d5915c69816dd3474943f0c826dcc2fd9aa562"
			if s := u.Status().XDB; s == nil || s.Latest != want || zipRequests != 0 {
				t.Fatalf("discovery: %+v, zip requests %d", s, zipRequests)
			}
			got, err := u.InstallSelection(ctx, runtime, Selection{XDBVersion: want})
			if zipRequests != 1 || (err == nil) != live {
				t.Fatalf("installation: %+v, %v, requests %d", got, err, zipRequests)
			}
			path, err := LiveXDB(dir, "")
			if err != nil || (path != "") != live || (got.XDBVersion == want) != live {
				t.Fatalf("selection: %q, %+v, %v", path, got, err)
			}
		})
	}
}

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
	t.Setenv("NIUBWAF_XDB_SOURCE", "github")
	content := strings.Repeat("x", 256+256*256*8+14-1) + "y"
	var downloads, fallbackDownloads int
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
			downloads++
			data = strings.Repeat("x", len(content))
		case "https://api.github.com/repos/lionsoul2014/ip2region/git/blobs/" + version:
			fallbackDownloads++
			if r.Header.Get("Accept") != "application/vnd.github.raw+json" {
				t.Fatal("fallback did not request raw bytes")
			}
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
	legacyPath := filepath.Join(t.TempDir(), xdbName)
	if err := os.WriteFile(legacyPath, []byte("different on disk"), 0600); err != nil {
		t.Fatal(err)
	}
	legacy := Runtime{
		ActiveXDB:          func() string { return "" },
		ActiveXDBGitDigest: func() string { return version },
		ApplyXDB:           func(string, func() error) error { return errors.New("unexpected activation") },
	}
	if _, err := u.updateXDB(context.Background(), legacy, true, ""); err != nil {
		t.Fatal(err)
	}
	status := u.Status().XDB
	status.SetActive(version, "")
	if status.Active != version || downloads != 0 {
		t.Fatalf("legacy status = %+v, downloads = %d", status, downloads)
	}
	status.SetActive(strings.Repeat("0", 40), "")
	if status.Active != "" {
		t.Fatalf("stale match retained: %+v", status)
	}
	path, _, err := u.stageXDB(context.Background(), release)
	if err != nil {
		t.Fatal(err)
	}
	if downloads != 1 || fallbackDownloads != 1 {
		t.Fatalf("download attempts: raw = %d, fallback = %d", downloads, fallbackDownloads)
	}
	if err := verifyXDBFile(path, version); err != nil {
		t.Fatal(err)
	}
	var active string
	runtime := Runtime{
		ActiveXDB: func() string { return active },
		ApplyXDB: func(path string, selectVersion func() error) error {
			if err := verifyXDBFile(path, version); err != nil {
				return err
			}
			if err := selectVersion(); err != nil {
				return err
			}
			active = version
			return nil
		},
	}
	installed, err := u.InstallSelection(context.Background(), runtime, Selection{XDBVersion: version})
	if err != nil || installed.XDBVersion != version {
		t.Fatalf("official install = %+v, %v", installed, err)
	}
	if selected, err := readXDBSelection(filepath.Join(u.root, xdbDir)); selected != version || err != nil {
		t.Fatalf("persisted selection = %q, %v", selected, err)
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
func TestSignedFloorAfterOfficialUpdate(t *testing.T) {
	root := t.TempDir()
	high := xdbRelease{sequence: 20, digest: strings.Repeat("a", 64)}
	if err := selectXDB(root, high); err != nil {
		t.Fatal(err)
	}
	if err := selectXDB(root, xdbRelease{digest: strings.Repeat("b", 40)}); err != nil {
		t.Fatal(err)
	}
	low := xdbRelease{sequence: 19, digest: strings.Repeat("c", 64)}
	if _, err := checkXDBSequence(root, low); err == nil {
		t.Fatal("switching to official updates dropped the signed sequence floor")
	}
}

func TestOversizeDownloadReportsSizeLimit(t *testing.T) {
	u, err := New(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	u.client.Transport = xdbTestTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, ContentLength: 12, Body: io.NopCloser(strings.NewReader("oversize"))}, nil
	})
	if _, err := u.get(context.Background(), xdbOfficial, 10); err == nil || strings.Contains(err.Error(), "HTTP 200") {
		t.Fatalf("expected a size limit error, got %v", err)
	}
}

func TestGoProxyDiscoveryFallsBackToPinnedOfficialFile(t *testing.T) {
	t.Setenv("NIUBWAF_XDB_SOURCE", "")
	updater, err := New(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	updater.client.Transport = xdbTestTransport(func(req *http.Request) (*http.Response, error) {
		calls = append(calls, req.Method+" "+req.URL.String())
		if strings.HasPrefix(req.URL.String(), xdbModuleURL) {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		if req.Method != http.MethodHead || !strings.HasPrefix(req.URL.String(), "https://raw.githubusercontent.com/lionsoul2014/ip2region/c1a1fc7d5941760db3f8431dc05c48cf7f0e30a1/") {
			t.Fatalf("unexpected fallback: %s %s", req.Method, req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, ContentLength: 11122036, Body: http.NoBody}, nil
	})
	release, err := updater.discoverXDB(t.Context())
	if err != nil || release.digest != "c3d5915c69816dd3474943f0c826dcc2fd9aa562" || len(calls) != 2 {
		t.Fatalf("release %v, err %v, requests %v", release, err, calls)
	}
}
