package programupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func freshManifest(version, digest string, from ...string) releaseManifest {
	now := time.Now().UTC().Truncate(time.Second)
	return releaseManifest{Version: version, SHA256: digest, Sequence: 1,
		IssuedAt: now, ExpiresAt: now.Add(time.Hour), HotUpgradeFrom: from}
}

func TestSignedStableUpdate(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest := freshManifest("v1.6.0", fmt.Sprintf("%064d", 10), "v1.5.0")
	signed := func(m releaseManifest) ([]byte, string) {
		body, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return body, base64.StdEncoding.EncodeToString(ed25519.Sign(private, body))
	}
	body, sig := signed(manifest)
	got, err := verifyManifest(body, sig, public)
	if err != nil || !got.canApply("v1.5.0") {
		t.Fatalf("update = %+v, %v", got, err)
	}
	if got.canApply("v1.5.1") || got.canApply("v1.6.1") || got.canApply("dev") {
		t.Fatal("incompatible build allowed")
	}
	if _, err := verifyManifest(append(body, ' '), sig, public); err == nil {
		t.Fatal("tampered manifest accepted")
	}
	manifest.Version = "v1.6.0-rc.1"
	body, sig = signed(manifest)
	if _, err := verifyManifest(body, sig, public); err == nil {
		t.Fatal("prerelease accepted")
	}
}

func TestExtractVerifiedLinuxExecutable(t *testing.T) {
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	writer := tar.NewWriter(gz)
	for _, entry := range []struct{ name, value string }{{"licenses/example", "license"}, {"niubwaf", "candidate"}} {
		if err := writer.WriteHeader(&tar.Header{Name: entry.name, Mode: 0755, Size: int64(len(entry.value))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(entry.value)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(archive.Bytes()))
	out := new(bytes.Buffer)
	if err := extractCandidate(archive.Bytes(), digest, out); err != nil || out.String() != "candidate" {
		t.Fatalf("%q, %v", out, err)
	}
	out.Reset()
	if err := extractCandidate(archive.Bytes(), fmt.Sprintf("%064d", 0), out); err == nil || out.Len() != 0 {
		t.Fatalf("unverified bytes written: %q, %v", out, err)
	}
}

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMirrorDownloadFallback(t *testing.T) {
	const payload = "verified archive"
	var attempts []string
	source := func(host, body string, code int) releaseSource {
		base, err := url.Parse("https://" + host)
		if err != nil {
			t.Fatal(err)
		}
		return releaseSource{base: base, client: &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
			attempts = append(attempts, r.URL.Host)
			if code == 0 {
				return nil, context.DeadlineExceeded
			}
			if r.URL.Path != "/download/v1.6.0/niubwaf-v1.6.0-linux-amd64.tar.gz" {
				t.Errorf("unexpected download path: %s", r.URL.Path)
			}
			return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}}
	}
	manifest := releaseManifest{Version: "v1.6.0", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))}
	official := source("official.example", payload, 200)
	for _, scenario := range []struct {
		name, mirrorPayload string
		status, attempts    int
	}{
		{"valid mirror", payload, 200, 1},
		{"missing mirror file", "", 404, 2},
		{"mirror timeout", "", 0, 2},
		{"corrupt mirror file", "corrupt", 200, 2},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			attempts = nil
			data, err := downloadRelease([]releaseSource{source("mirror.example", scenario.mirrorPayload, scenario.status), official}, manifest)
			if err != nil || string(data) != payload || len(attempts) != scenario.attempts || attempts[0] != "mirror.example" {
				t.Fatalf("download = %q, attempts = %v, error = %v", data, attempts, err)
			}
		})
	}
}

func TestNewestSignedManifestAcrossSources(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	source := func(host, version string, valid bool) releaseSource {
		base, err := url.Parse("https://" + host)
		if err != nil {
			t.Fatal(err)
		}
		manifest, err := json.Marshal(freshManifest(version, fmt.Sprintf("%064d", 1)))
		if err != nil {
			t.Fatal(err)
		}
		signature := base64.StdEncoding.EncodeToString(ed25519.Sign(private, manifest))
		if !valid {
			signature = "invalid"
		}
		return releaseSource{base: base, client: &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
			body := string(manifest)
			if strings.HasSuffix(r.URL.Path, ".sig") {
				body = signature
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}}
	}
	official := source("official.example", "v1.6.0", true)
	for _, mirror := range []releaseSource{source("mirror.example", "v1.5.1", true), source("mirror.example", "v1.7.0", false)} {
		selected, err := latestRelease([]releaseSource{mirror, official}, pub)
		if err != nil || selected.Version != "v1.6.0" {
			t.Fatalf("release = %+v, error = %v", selected, err)
		}
	}
}
func TestExplicitUpdateSourcesStayOnSelectedPlatform(t *testing.T) {
	for _, tc := range []struct {
		platform, host, assetHost, otherHost, checkPath string
	}{
		{"github", "github.com", "release-assets.githubusercontent.com", "gitee.com", "/IT-luo/NiuBWAF/releases/latest/download/"},
		{"gitee", "gitee.com", "foruda.gitee.com", "github.com", "/dklwj/NiuBWAF/releases/download/v1.6.0/"},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			sources, err := platformSources(tc.platform, "https://ignored.example/official", "https://ignored.example/mirror")
			if err != nil || len(sources) != 1 || sources[0].base.Host != tc.host {
				t.Fatalf("sources = %v, error = %v", sources, err)
			}
			source := sources[0]
			for _, redirect := range []struct {
				host string
				ok   bool
			}{{tc.assetHost, true}, {tc.otherHost, false}, {"other.example", false}} {
				req, err := http.NewRequest(http.MethodGet, "https://"+redirect.host+"/asset", nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := source.client.CheckRedirect(req, nil); (err == nil) != redirect.ok {
					t.Fatalf("redirect to %s: %v", redirect.host, err)
				}
			}
			public, private, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			const payload = "signed program archive"
			signed := func(version string) ([]byte, string) {
				body, err := json.Marshal(freshManifest(version, fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))))
				if err != nil {
					t.Fatal(err)
				}
				return body, base64.StdEncoding.EncodeToString(ed25519.Sign(private, body))
			}
			body, signature := signed("v1.6.0")
			sigStatus := http.StatusOK
			failArchive := false
			source.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != tc.host {
					return nil, fmt.Errorf("unexpected host %s", r.URL.Host)
				}
				var data string
				code := http.StatusOK
				switch r.URL.Path {
				case "/api/v5/repos/dklwj/NiuBWAF/releases/latest":
					if tc.platform != "gitee" {
						return nil, fmt.Errorf("GitHub used Gitee metadata")
					}
					data = `{"tag_name":"v1.6.0"}`
				case tc.checkPath + manifestName:
					data = string(body)
				case tc.checkPath + manifestName + ".sig":
					if sigStatus == 0 {
						return nil, context.DeadlineExceeded
					}
					code = sigStatus
					data = signature
				case source.base.Path + "/download/v1.6.0/" + archiveName("v1.6.0"):
					data = payload
					if failArchive {
						code = http.StatusNotFound
					}
				default:
					return nil, fmt.Errorf("unexpected path %s", r.URL.Path)
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(data))}, nil
			})
			manifest, err := latestRelease(sources, public)
			if err != nil || manifest.Version != "v1.6.0" {
				t.Fatalf("manifest = %+v, error = %v", manifest, err)
			}
			data, err := downloadRelease(sources, manifest)
			if err != nil || string(data) != payload {
				t.Fatalf("archive = %q, error = %v", data, err)
			}
			failArchive = true
			if _, err := downloadRelease(sources, manifest); err == nil || !strings.Contains(err.Error(), tc.host) {
				t.Fatalf("download error = %v", err)
			}
			if tc.platform == "gitee" {
				for _, failure := range []struct {
					status int
					want   error
				}{{404, ErrReleaseUnavailable}, {503, ErrReleaseAccess}, {0, ErrReleaseAccess}, {200, ErrReleaseUnverified}} {
					sigStatus, signature = failure.status, "unsigned"
					if m, err := latestRelease(sources, public); !errors.Is(err, failure.want) || m.Version != "" {
						t.Fatalf("signature response %d: manifest=%v err=%v", sigStatus, m, err)
					}
				}
				body, signature = signed("v1.6.1")
				if _, err := latestRelease(sources, public); err == nil || !strings.Contains(err.Error(), "does not match") {
					t.Fatalf("mismatched release error = %v", err)
				}
			}
		})
	}
}

func TestConsoleKeyRequiresEmbeddedAndMatchingInstalledKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "installed.pub")
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	embedded := base64.StdEncoding.EncodeToString(public)
	if _, err := ConsoleKey(path, embedded); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing installed key: %v", err)
	}
	if err := os.WriteFile(path, []byte(embedded), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ConsoleKey(path, ""); !errors.Is(err, ErrBuildKey) {
		t.Fatalf("unsigned build with stale installed key: %v", err)
	}
	if _, err := ConsoleKey(path, base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))); err == nil {
		t.Fatal("accepted mismatched installed key")
	}
	if _, err := ConsoleKey(path, embedded); err != nil {
		t.Fatal(err)
	}
}

func TestSignedReleaseFreshnessAndFloor(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	fresh := freshManifest("v1.6.0", strings.Repeat("a", 64))
	expired := fresh
	expired.IssuedAt = time.Now().Add(-2 * time.Hour)
	expired.ExpiresAt = time.Now().Add(-time.Hour)
	body, err := json.Marshal(expired)
	if err != nil {
		t.Fatal(err)
	}
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(private, body))
	if _, err := verifyManifest(body, signature, pub); err == nil {
		t.Fatal("accepted an expired signed release")
	}
	floor := filepath.Join(t.TempDir(), "release-floor")
	if err := advanceReleaseFloor(floor, fresh); err != nil {
		t.Fatal(err)
	}
	next := fresh
	next.Version, next.Sequence = "v1.6.1", 2
	if err := advanceReleaseFloor(floor, next); err != nil {
		t.Fatal(err)
	}
	if err := advanceReleaseFloor(floor, fresh); err == nil {
		t.Fatal("accepted a release below the persisted floor")
	}
	fork := next
	fork.SHA256 = strings.Repeat("b", 64)
	if err := advanceReleaseFloor(floor, fork); err == nil {
		t.Fatal("accepted a substituted archive for the same release")
	}
}

func TestConsoleTestReleaseFeedIsLoopbackHTTPS(t *testing.T) {
	for _, address := range []string{"https://203.0.113.1/releases", "http://127.0.0.1:29743", "https://example.com/releases"} {
		t.Setenv("NIUBWAF_TEST_RELEASE_FEED", address)
		if _, err := platformSources("github", officialFeed, ""); err == nil {
			t.Fatalf("allowed invalid test release feed %s", address)
		}
	}
	const local = "https://127.0.0.1:29743"
	t.Setenv("NIUBWAF_TEST_RELEASE_FEED", local)
	sources, err := platformSources("github", officialFeed, "")
	if err != nil || len(sources) != 1 || sources[0].base.String() != local {
		t.Fatalf("loopback test release feed setup failed: %v", err)
	}
}
