package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
				want, err := os.ReadFile(filepath.Join("third_party", "coraza", name))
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
