package programupdate

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsUpdateArchive(t *testing.T) {
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	member, err := zw.Create("niubwaf.exe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(member, "candidate"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(archive.Bytes()))
	dir := t.TempDir()
	key := filepath.Join(dir, "publisher")
	if err := generateKeyFiles(key); err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(dir, windowsArchiveName("v1.2.0"))
	if err := os.WriteFile(pkg, archive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := signRelease("v1.2.0", pkg, key+".key", "v1.1.0", 10, time.Hour); err != nil {
		t.Fatal(err)
	}
	public, err := SigningPublicKey(key + ".key")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ConsoleKey("", public)
	if err != nil {
		t.Fatal(err)
	}
	metadata := filepath.Join(dir, windowsManifestName)
	manifest, err := os.ReadFile(metadata)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := os.ReadFile(metadata + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	release, err := verifyManifest(manifest, string(signature), pub)
	if err != nil || release.Platform != "windows-amd64" || !release.canApply("v1.1.0") || release.SHA256 != digest {
		t.Fatalf("unexpected signed release: %+v, %v", release, err)
	}
	var result bytes.Buffer
	if err := extractWindowsCandidate(archive.Bytes(), digest, &result); err != nil || result.String() != "candidate" {
		t.Fatalf("extract = %q, %v", result.String(), err)
	}
	archive.Bytes()[0] ^= 1
	if err := extractWindowsCandidate(archive.Bytes(), digest, io.Discard); err == nil {
		t.Fatal("accepted modified archive")
	}
}
