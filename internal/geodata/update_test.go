package geodata

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"niubwaf/internal/proxy"
)

func TestOfficialArtifactMatchesMMDBDigest(t *testing.T) {
	db := databases[0]
	const checksum = "4b021e5c70e810a04ef3eee0eafe85b4b232dd9c"
	page := `<dt>SHA1SUM</dt><dd>54e57bdfda449e0be2dc91c3331e1a6aa6f5d7ac</dd>
	<a href='https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz'>CSV</a>
	<dt>SHA1SUM</dt><dd class="small">` + checksum + `</dd>
	<a href='https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz'>MMDB</a>`
	month, source, err := officialArtifact(page, db)
	if err != nil || month != "2026-12" || source.digest != checksum {
		t.Fatalf("release = %q, %+v, %v", month, source, err)
	}
}

func fixtureMMDB(db database, month string) []byte {
	build, _ := time.Parse("2006-01", month)
	data := []byte{0, 0, 17, 0, 0, 17}
	data = append(data, make([]byte, 16)...)
	withString := func(value string) {
		if len(value) < 29 {
			data = append(data, byte(2<<5|len(value)))
		} else {
			data = append(data, 2<<5|29, byte(len(value)-29))
		}
		data = append(data, value...)
	}
	data = append(data, 7<<5|1)
	withString("country")
	data = append(data, 7<<5|1)
	withString("iso_code")
	if month == "2026-11" {
		withString("US")
	} else {
		withString("CA")
	}
	data = append(data, []byte("\xab\xcd\xefMaxMind.com")...)
	data = append(data, 7<<5|7)
	for _, field := range []struct {
		key   string
		value uint32
	}{
		{"binary_format_major_version", 2}, {"binary_format_minor_version", 0}, {"build_epoch", uint32(build.Unix())},
		{"ip_version", 4}, {"node_count", 1}, {"record_size", 24},
	} {
		withString(field.key)
		data = append(data, 6<<5|4)
		data = binary.BigEndian.AppendUint32(data, field.value)
	}
	withString("database_type")
	withString(db.typ)
	return data
}

func TestMirrorStagesWholeVersionAndPreservesActiveOnFailure(t *testing.T) {
	const first = "2026-11"
	const second = "2026-12"
	dataDir := t.TempDir()
	var mu sync.Mutex
	requests := 0
	month := first
	broken := false
	server, key := signedMirror(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/mirror/dbip.json" {
			digests := map[string]string{}
			for _, db := range databases {
				sum := sha256.Sum256(fixtureMMDB(db, month))
				digests[db.archive(month)] = hex.EncodeToString(sum[:])
			}
			json.NewEncoder(w).Encode(map[string]any{"month": month, "sha256": digests})
			return
		}
		for _, db := range databases {
			if r.URL.Path != "/mirror/"+db.archive(month) {
				continue
			}
			requests++
			data := fixtureMMDB(db, month)
			if broken && db.kind == "asn" {
				data = []byte("damaged MMDB")
			}
			var encoded bytes.Buffer
			zipper := gzip.NewWriter(&encoded)
			zipper.Write(data)
			zipper.Close()
			w.Write(encoded.Bytes())
			return
		}
		http.NotFound(w, r)
	})
	u, err := NewWithPublicKey(dataDir, server.URL+"/mirror", key)
	if err != nil {
		t.Fatal(err)
	}
	u.client.Transport = server.Client().Transport
	ctx := context.Background()
	check := func(want string) {
		t.Helper()
		if got, err := u.Check(ctx); got != want || err != nil {
			t.Fatalf("Check() = %q, %v; want %q", got, err, want)
		}
	}
	active := func(want string) {
		t.Helper()
		if got, err := ActiveBundle(dataDir); got != want || err != nil {
			t.Fatalf("ActiveBundle() = %q, %v; want %q", got, err, want)
		}
	}
	bundle := func(version string) string { return filepath.Join(dataDir, rootName, version) }
	activate := func(version string) {
		t.Helper()
		if err := Activate(dataDir, version); err != nil {
			t.Fatal(err)
		}
	}
	check(first)
	check(first)
	mu.Lock()
	if requests != len(databases) {
		mu.Unlock()
		t.Fatalf("archive downloads = %d, want %d", requests, len(databases))
	}
	mu.Unlock()
	active("")
	activate(first)
	artifacts := make([]artifact, len(databases))
	for i, db := range databases {
		sum := sha256.Sum256(append(fixtureMMDB(db, first), 'x'))
		artifacts[i].digest = hex.EncodeToString(sum[:])
	}
	if _, err := u.stage(ctx, first, artifacts); err == nil {
		t.Fatal("staging replaced the selected month with different content")
	}
	active(bundle(first))
	geo := proxy.NewGeoIPWithMMDBDir(dataDir, bundle(first))
	t.Cleanup(geo.CloseMMDB)
	if got := geo.Country("8.8.8.8"); got != "US" {
		t.Fatalf("old lookup = %q", got)
	}
	if age := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).Sub(geo.DataStatus()[0].BuildTime); age <= 35*24*time.Hour {
		t.Fatalf("old fixture should be expired, age = %v", age)
	}
	apply := func(version string) error {
		return geo.ReloadMMDB(bundle(version), func() error { return ActivateLive(dataDir, version) })
	}
	mu.Lock()
	month, broken = second, true
	mu.Unlock()
	if err := u.Discover(ctx); err != nil {
		t.Fatal(err)
	}
	if status := u.Status(); status.Latest != second || status.Staged != first {
		t.Fatalf("status after discovery = %+v", status)
	}
	mu.Lock()
	downloads := requests
	mu.Unlock()
	if downloads != len(databases) || geo.Country("8.8.8.8") != "US" {
		t.Fatal("discovery downloaded or applied a release")
	}
	if err := u.Install(ctx, first, apply); err != ErrReleaseChanged {
		t.Fatalf("stale selection returned %v", err)
	}
	if err := u.Install(ctx, second, apply); err == nil {
		t.Fatal("corrupt download passed validation")
	}
	if _, err := os.Stat(bundle(second)); !os.IsNotExist(err) {
		t.Fatalf("failed package was published: %v", err)
	}
	if status := u.Status(); status.Error == "" || status.Staged != first {
		t.Fatalf("status after failure = %+v", status)
	}
	installError := u.Status().Error
	if err := u.Discover(ctx); err != nil {
		t.Fatal(err)
	}
	if status := u.Status(); status.Error != installError || status.Latest != second {
		t.Fatalf("discovery erased the failed install: %+v", status)
	}
	active(bundle(first))
	if got := geo.Country("8.8.8.8"); got != "US" {
		t.Fatalf("lookup after failed download = %q", got)
	}
	mu.Lock()
	broken = false
	mu.Unlock()
	if err := u.Install(ctx, second, apply); err != nil {
		t.Fatal(err)
	}
	active(bundle(second))
	if got, err := LiveBundle(dataDir, first); got != bundle(second) || err != nil {
		t.Fatalf("live selection for replacement worker = %q, %v", got, err)
	}
	selection, err := os.ReadFile(filepath.Join(dataDir, rootName, "active"))
	if err != nil || string(selection) != second+"\n" {
		t.Fatalf("selection as read by older workers = %q, %v", selection, err)
	}
	if got, err := LiveBundle(dataDir, second); got != "" || err != nil {
		t.Fatalf("unchanged live selection = %q, %v", got, err)
	}
	if got := geo.Country("8.8.8.8"); got != "CA" {
		t.Fatalf("lookup after hot switch = %q", got)
	}
	activate(first)
	if got, err := LiveBundle(dataDir, second); got != "" || err != nil {
		t.Fatalf("next-start selection affected live worker: %q, %v", got, err)
	}
	active(bundle(first))
	// The previous binary writes a plain month for runtime updates.
	if err := os.WriteFile(filepath.Join(dataDir, rootName, "active"), []byte(second+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := LiveBundle(dataDir, first); got != bundle(second) || err != nil {
		t.Fatalf("replacement worker missed previous binary's selection: %q, %v", got, err)
	}
	activate(first)
	previous := bundle(".previous-" + first)
	if err := os.Rename(bundle(first), previous); err != nil {
		t.Fatal(err)
	}
	active(previous)
	if err := os.Rename(previous, bundle(first)); err != nil {
		t.Fatal(err)
	}
	// Alter a byte in the record while leaving the database metadata readable.
	damaged := fixtureMMDB(databases[0], first)
	damaged[bytes.Index(damaged, []byte("US"))] = 'X'
	if err := os.WriteFile(filepath.Join(bundle(first), databases[0].name()), damaged, 0600); err != nil {
		t.Fatal(err)
	}
	if err := Activate(dataDir, first); err == nil {
		t.Fatal("activation accepted a database with the wrong digest")
	}
	mu.Lock()
	month = first
	mu.Unlock()
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	<-u.Run(runCtx, func(version string) error {
		defer cancel()
		return apply(version)
	})
	if status := u.Status(); status.Staged != first || status.Error != "" {
		t.Fatalf("status after switching while canceled = %+v", status)
	}
	active(bundle(first))
	activate("legacy")
	active("")
}

func TestIncompleteLegacyDatabasesDoNotClaimARelease(t *testing.T) {
	dataDir := t.TempDir()
	for _, db := range databases {
		if db.kind != "city" {
			if err := os.WriteFile(filepath.Join(dataDir, db.name()), fixtureMMDB(db, "2026-12"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	geo := proxy.NewGeoIP(dataDir)
	t.Cleanup(geo.CloseMMDB)
	if month := geo.CompleteMMDBBuildMonth(); month != "" {
		t.Fatalf("incomplete data claimed release %s", month)
	}
	city := databases[1]
	if err := os.WriteFile(filepath.Join(dataDir, city.name()), fixtureMMDB(city, "2026-11"), 0600); err != nil {
		t.Fatal(err)
	}
	complete := proxy.NewGeoIP(dataDir)
	t.Cleanup(complete.CloseMMDB)
	if month := complete.CompleteMMDBBuildMonth(); month != "2026-11" {
		t.Fatalf("complete data claimed %s, want 2026-11", month)
	}
}

func TestPublishSelectionCommitsBeforeCheckingDirectoryDurability(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "active")
	staged := filepath.Join(root, ".active-new")
	for path, version := range map[string]string{path: "2026-11", staged: "2026-12"} {
		if err := os.WriteFile(path, []byte(version), 0600); err != nil {
			t.Fatal(err)
		}
	}
	syncErr := errors.New("directory sync failed")
	if err := publishSelection(staged, path, func(string) error { return syncErr }); !errors.Is(err, syncErr) {
		t.Fatalf("preflight sync error = %v", err)
	}
	if data, err := os.ReadFile(path); string(data) != "2026-11" || err != nil {
		t.Fatalf("preflight failure changed the selection to %q, %v", data, err)
	}
	syncs := 0
	if err := publishSelection(staged, path, func(string) error {
		syncs++
		if syncs == 2 {
			return syncErr
		}
		return nil
	}); err != nil {
		t.Fatalf("committed selection reported failure: %v", err)
	}
	if data, err := os.ReadFile(path); string(data) != "2026-12" || err != nil {
		t.Fatalf("committed selection = %q, %v", data, err)
	}
}
