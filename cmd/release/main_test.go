package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/programupdate"
)

func TestReleaseRejectsMissingFeature(t *testing.T) {
	const shared = `id="f-cc-ban-mode" /api/logs/cc-ban CREATE TABLE IF NOT EXISTS site_cc_bans ( /api/program-update /api/backups /api/runtime-versions /api/upstreams /api/ip-policy /api/events /api/geo-data/check id="f-domain-aliases" static://`
	const linux = ` program-update-dispatch niubwaf-program-update-dispatch.timer niubwaf-program-update-recover.service`
	const windows = ` -service-run -service-update windows-amd64-update.json NiuBWAF-Program-Update -verify-update`
	for _, tc := range []struct{ platform, binary, missing string }{
		{"linux", shared + linux, ""},
		{"windows", shared + windows, ""},
		{"linux", strings.Replace(shared, `id="f-cc-ban-mode"`, "", 1) + linux, "站点 CC 自动封禁"},
		{"linux", shared, "Linux 网页升级任务分发"},
		{"windows", strings.Replace(shared, "/api/logs/cc-ban", "", 1) + windows, "站点 CC 自动封禁"},
		{"windows", strings.Replace(shared, "/api/runtime-versions", "", 1) + windows, "数据备份和配置历史"},
		{"linux", shared + strings.Replace(linux, "niubwaf-program-update-recover.service", "", 1), "Linux 网页升级任务分发"},
		{"windows", shared, "Windows 原生服务和网页升级"},
	} {
		err := verifyReleaseFeatures("test-binary", tc.platform, []byte(tc.binary))
		if tc.missing == "" && err != nil || tc.missing != "" && (err == nil || !strings.Contains(err.Error(), tc.missing)) {
			t.Errorf("platform %s, missing %q: got %v", tc.platform, tc.missing, err)
		}
	}
}

func TestStableReleaseRequiresBothUpdateSignatures(t *testing.T) {
	if err := packageRelease("v1.5.5", filepath.Join(t.TempDir(), "release"), "", 0, "", ""); err == nil || !strings.Contains(err.Error(), "更新签名") {
		t.Fatalf("unsigned official package was accepted: %v", err)
	}
}

func TestOfficialReleaseRejectsMissingEndpoint(t *testing.T) {
	if err := verifyReportURL("niubwaf", []byte("ordinary local build")); err == nil {
		t.Fatal("a build without the official endpoint passed release verification")
	}
	if err := verifyReportURL("niubwaf", []byte(officialReportURL)); err == nil {
		t.Fatal("the source build's fallback URL passed official release verification")
	}
	if err := verifyReportURL("niubwaf.exe", []byte(officialReportLinkValue+"-wrong\x00")); err == nil {
		t.Fatal("a prefix of the configured URL passed official release verification")
	}
	if err := verifyReportURL("niubwaf.exe", []byte(officialReportLinkValue+"\x00")); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseArchivesIncludeCorazaNotices(t *testing.T) {
	t.Chdir("../..")
	packedAt := time.Date(2026, time.December, 5, 8, 12, 1, 0, time.UTC)
	for _, tc := range []struct {
		name, executable string
		windows          bool
	}{
		{"release.tar.gz", "niubwaf", false},
		{"release.zip", "niubwaf.exe", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.name)
			binary := []byte("release binary fixture")
			if err := writeArchive(path, tc.executable, binary, tc.windows, packedAt); err != nil {
				t.Fatal(err)
			}

			entries := readReleaseEntries(t, path, tc.windows, packedAt)
			if !bytes.Equal(entries[tc.executable], binary) {
				t.Errorf("missing or incorrect %s", tc.executable)
			}
			for _, name := range []string{"LICENSE", "LOCAL-CHANGES.md"} {
				want, err := os.ReadFile(filepath.Join("third_party", "coraza-v3.9.0", name))
				if err != nil {
					t.Fatal(err)
				}
				entry := "licenses/coraza/" + name
				if !bytes.Equal(entries[entry], want) {
					t.Errorf("missing or incorrect %s", entry)
				}
			}
		})
	}
}

func TestSignedReleaseUsesSeparateUpgradePolicies(t *testing.T) {
	dir := t.TempDir()
	keyPrefix := filepath.Join(dir, "test-publisher")
	if err := programupdate.RunPublisher([]string{"-generate-key", keyPrefix}, io.Discard); err != nil {
		t.Fatal(err)
	}
	const version = "v1.8.0"
	for _, name := range []string{"niubwaf-v1.8.0-linux-amd64.tar.gz", "niubwaf-v1.8.0-windows-amd64.zip"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var sums bytes.Buffer
	if err := writeSignedUpdates(dir, version, keyPrefix+".key", 2, "v1.6.0", "v1.7.0", &sums); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ platform, manifestPlatform, from, extension string }{
		{"linux-amd64", "", "v1.6.0", ".tar.gz"},
		{"windows-amd64", "windows-amd64", "v1.7.0", ".zip"},
	} {
		name := tc.platform + "-update.json"
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		var manifest struct {
			Platform string   `json:"platform"`
			Digest   string   `json:"sha256"`
			From     []string `json:"hot_upgrade_from"`
		}
		if err := json.Unmarshal(body, &manifest); err != nil {
			t.Fatal(err)
		}
		archive := "niubwaf-" + version + "-" + tc.platform + tc.extension
		if manifest.Platform != tc.manifestPlatform || manifest.Digest != fmt.Sprintf("%x", sha256.Sum256([]byte(archive))) ||
			len(manifest.From) != 1 || manifest.From[0] != tc.from {
			t.Fatalf("%s manifest = %+v", tc.platform, manifest)
		}
		for _, filename := range []string{name, name + ".sig"} {
			data, err := os.ReadFile(filepath.Join(dir, filename))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(sums.Bytes(), fmt.Appendf(nil, "%x  %s\n", sha256.Sum256(data), filename)) {
				t.Fatalf("SHA256SUMS does not contain %s", filename)
			}
		}
	}
}

func readReleaseEntries(t *testing.T, path string, windows bool, packedAt time.Time) map[string][]byte {
	t.Helper()
	entries := make(map[string][]byte)
	read := func(name string, modified time.Time, r io.Reader) {
		t.Helper()
		if !modified.Equal(packedAt) {
			t.Errorf("%s modification time = %v, want %v", name, modified, packedAt)
		}
		data, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		entries[name] = data
	}
	if windows {
		archive, err := zip.OpenReader(path)
		if err != nil {
			t.Fatal(err)
		}
		defer archive.Close()
		for _, entry := range archive.File {
			r, err := entry.Open()
			if err != nil {
				t.Fatal(err)
			}
			read(entry.Name, entry.Modified, r)
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
		}
		return entries
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer compressed.Close()
	archive := tar.NewReader(compressed)
	for {
		head, err := archive.Next()
		if err == io.EOF {
			return entries
		}
		if err != nil {
			t.Fatal(err)
		}
		read(head.Name, head.ModTime, archive)
	}
}
