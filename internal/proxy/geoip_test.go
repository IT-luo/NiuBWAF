package proxy

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLocalizedCity(t *testing.T) {
	for _, tc := range []struct {
		geo  GeoCity
		want string
	}{
		{GeoCity{Country: "HK", Region: "Central and Western", City: "Sheung Wan"}, "香港上环"},
		{GeoCity{Country: "CN", City: "Shenzhen"}, "深圳市"},
		{GeoCity{Country: "CN", City: "Nanshan", Region: "Guangdong"}, "广东省"},
		{GeoCity{Country: "CN", City: "桂林市", Region: "Guangxi"}, "桂林市"},
		{GeoCity{Country: "MO", City: "Unknown locality"}, "中国澳门"},
		{GeoCity{Country: "TW", City: "Taipei"}, "台北市"},
		{GeoCity{Country: "US", City: "Sheung Wan"}, "美国"},
		{GeoCity{Country: "US", City: "Los Angeles (Downtown Los Angeles)"}, "洛杉矶（市中心）"},
		{GeoCity{Country: "US", City: "Berkeley (North Berkeley)"}, "伯克利（北伯克利）"},
		{GeoCity{Country: "US", City: "San Jose (Tasman and Zanker)"}, "圣何塞"},
		{GeoCity{Country: "US", City: "Mountain View"}, "山景城"},
		{GeoCity{Country: "FR", City: "Roubaix"}, "鲁贝"},
		{GeoCity{Country: "TH", City: "Khwaeng Thung Song Hong"}, "曼谷"},
		{GeoCity{Country: "US", Region: "California", City: "Unknown locality"}, "加利福尼亚州"},
		{GeoCity{Country: "se", City: " STOCKHOLM "}, "斯德哥尔摩"},
		{GeoCity{Country: "NZ", City: "Auckland"}, "奥克兰"},
		{GeoCity{Country: "DE", City: "柏林"}, "柏林"},
		{GeoCity{Country: "GB", City: "London"}, "伦敦"},
		{GeoCity{Country: "CA", City: "Unknown locality"}, "加拿大"},
		{GeoCity{City: "Unknown locality"}, "Unknown locality"},
		{GeoCity{}, ""},
	} {
		if got := tc.geo.LocalizedCity(); got != tc.want {
			t.Errorf("LocalizedCity(%+v) = %q, want %q", tc.geo, got, tc.want)
		}
	}
}

func TestLocalizedRegionUsesCountryContext(t *testing.T) {
	for _, tc := range []struct {
		geo  GeoCity
		want string
	}{
		{GeoCity{Country: "US", Region: "California"}, "加利福尼亚州"},
		{GeoCity{Country: "SE", Region: "Stockholm County"}, "斯德哥尔摩省"},
		{GeoCity{Country: "NZ", Region: "Auckland"}, "奥克兰大区"},
		{GeoCity{Country: "CN", Region: "Guangdong Province"}, "广东省"},
		{GeoCity{Country: "GB", Region: "California"}, "California"},
	} {
		if got := tc.geo.LocalizedRegion(); got != tc.want {
			t.Errorf("LocalizedRegion(%+v) = %q, want %q", tc.geo, got, tc.want)
		}
	}
}

func appendTestMMDBString(buffer []byte, value string) []byte {
	if len(value) >= 29 {
		panic("test MMDB string is too long")
	}
	buffer = append(buffer, byte(2<<5|len(value)))
	return append(buffer, value...)
}

func appendTestMMDBUint32(buffer []byte, value uint32) []byte {
	buffer = append(buffer, byte(6<<5|4))
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)
	return append(buffer, encoded[:]...)
}

// buildTestMMDB constructs a valid, metadata-only MMDB. A zero-node tree is
// sufficient for testing successful loading and metadata without shipping data.
func buildTestMMDB(buildEpoch uint32) []byte {
	metadata := []byte{byte(7<<5 | 7)}
	for _, item := range []struct {
		key   string
		value uint32
	}{
		{"binary_format_major_version", 2},
		{"binary_format_minor_version", 0},
		{"build_epoch", buildEpoch},
		{"ip_version", 4},
		{"node_count", 0},
		{"record_size", 24},
	} {
		metadata = appendTestMMDBString(metadata, item.key)
		metadata = appendTestMMDBUint32(metadata, item.value)
	}
	metadata = appendTestMMDBString(metadata, "database_type")
	metadata = appendTestMMDBString(metadata, "Test")

	data := make([]byte, 16) // empty search tree plus data-section separator
	data = append(data, []byte("\xab\xcd\xefMaxMind.com")...)
	return append(data, metadata...)
}

func writeGeoStatusTestFile(t *testing.T, path string, data []byte, modTime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chtimes(path, modTime, modTime); err != nil {
		t.Fatalf("set %s modtime: %v", path, err)
	}
}

func TestGeoIPDataStatusLoadedSourcesAndTimes(t *testing.T) {
	dir := t.TempDir()
	countryPath := filepath.Join(dir, "dbip-country-lite.mmdb")
	cityPath := filepath.Join(dir, "geoip_city.mmdb")
	asnPath := filepath.Join(dir, "geoip_asn.mmdb")
	asnAlias := filepath.Join(dir, "GeoLite2-ASN.mmdb")
	oldXDBPath := filepath.Join(dir, "ip2region.xdb")
	xdbPath := filepath.Join(dir, "ip2region_v4.xdb")

	const buildEpoch = uint32(1700000000)
	countryModTime := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	cityModTime := time.Date(2024, 2, 3, 4, 5, 6, 0, time.UTC)
	xdbModTime := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)
	writeGeoStatusTestFile(t, countryPath, buildTestMMDB(buildEpoch), countryModTime)
	writeGeoStatusTestFile(t, filepath.Join(dir, "geoip.mmdb"), buildTestMMDB(0), countryModTime)
	// A zero build epoch must still expose the loaded file's modtime fallback.
	writeGeoStatusTestFile(t, cityPath, buildTestMMDB(0), cityModTime)
	writeGeoStatusTestFile(t, asnPath, []byte("not an mmdb"), cityModTime)
	writeGeoStatusTestFile(t, asnAlias, buildTestMMDB(buildEpoch), cityModTime)
	// An invalid preferred file must not hide the valid fallback or appear in status.
	writeGeoStatusTestFile(t, oldXDBPath, []byte("not an xdb"), xdbModTime.Add(time.Hour))
	writeGeoStatusTestFile(t, xdbPath, buildTestXDB(t, true), xdbModTime)

	g := NewGeoIP(dir)
	t.Cleanup(func() {
		if g.country != nil {
			_ = g.country.Close()
		}
		if g.city != nil {
			_ = g.city.Close()
		}
		if g.asn != nil {
			_ = g.asn.Close()
		}
	})
	statuses := g.DataStatus()
	if len(statuses) != 4 {
		t.Fatalf("DataStatus returned %d sources, want country/city/ASN/xdb: %+v", len(statuses), statuses)
	}
	byPath := make(map[string]GeoDataStatus, len(statuses))
	for _, status := range statuses {
		byPath[status.Path] = status
	}
	if _, ok := byPath[asnPath]; ok {
		t.Fatalf("invalid ASN database appeared in DataStatus: %+v", byPath[asnPath])
	}
	if !g.ASNAvailable() || byPath[asnAlias].Kind != "mmdb" {
		t.Fatalf("fallback ASN database not loaded: %+v", statuses)
	}
	if _, ok := byPath[oldXDBPath]; ok {
		t.Fatalf("unloaded preferred XDB appeared in DataStatus: %+v", byPath[oldXDBPath])
	}

	country := byPath[countryPath]
	if country.Kind != "mmdb" || !country.BuildTime.Equal(time.Unix(int64(buildEpoch), 0)) ||
		!country.ModTime.Equal(countryModTime) {
		t.Fatalf("country status = %+v", country)
	}
	city := byPath[cityPath]
	if city.Kind != "mmdb" || !city.BuildTime.IsZero() || !city.ModTime.Equal(cityModTime) {
		t.Fatalf("city status = %+v", city)
	}
	xdb := byPath[xdbPath]
	if xdb.Kind != "xdb" || !xdb.BuildTime.IsZero() || !xdb.ModTime.Equal(xdbModTime) {
		t.Fatalf("effective XDB status = %+v", xdb)
	}

	statuses[0].Path = "caller mutation"
	if g.DataStatus()[0].Path == "caller mutation" {
		t.Fatal("DataStatus returned its internal slice")
	}
	if got := NewGeoIP(t.TempDir()).DataStatus(); len(got) != 0 {
		t.Fatalf("empty GeoIP DataStatus = %+v", got)
	}
}

func TestGeoAllowListRejectsUnknownCountryWhenDatabaseIsLoaded(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dbip-country-lite.mmdb"), buildTestMMDB(0), 0o600); err != nil {
		t.Fatal(err)
	}
	g := NewGeoIP(dir)
	t.Cleanup(g.CloseMMDB)
	if !g.Available() {
		t.Fatal("test country database was not loaded")
	}

	const ip = "192.0.2.10" // The metadata-only test database has no country records.
	if g.Check(ip, "allow", "CN") {
		t.Fatal("allow mode must reject an IP whose country is unknown")
	}
	if !g.Check(ip, "block", "CN") {
		t.Fatal("block mode should continue to allow an IP whose country is unknown")
	}
}
