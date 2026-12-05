package api

import (
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/proxy"
)

func TestScreenLocationRejectsNonPublicAddressesAndInvalidPoints(t *testing.T) {
	for _, address := range []string{
		"0.1.2.3", "127.0.0.1", "172.20.21.61", "100.64.0.1", "169.254.1.1", "192.0.2.1",
		"198.18.0.1", "240.0.0.1", "::ffff:10.0.0.1", "fc00::1", "2001:db8::1", "3fff::1", "2001:4860::1%eth0",
	} {
		if result := screenEgressPoint(address, func(string) proxy.GeoCity {
			t.Errorf("lookup called for non-public address %s", address)
			return proxy.GeoCity{}
		}); result.point != nil {
			t.Errorf("non-public address %s returned a point", address)
		}
	}
	for _, coordinates := range [][2]float64{{0, 0}, {91, 20}, {40, -181}, {math.NaN(), 20}} {
		if point := screenCityPoint(proxy.GeoCity{City: "Fixture", Latitude: coordinates[0], Longitude: coordinates[1]}); point != nil {
			t.Errorf("invalid coordinates accepted: %v", coordinates)
		}
	}
	if _, err := dialScreenEgress(context.Background(), "tcp", "127.0.0.1:443"); err == nil {
		t.Fatal("unexpected endpoint was admitted")
	}
}

func TestScreenLocationHTTPResponseLimits(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/location", http.StatusFound)
		case "/large":
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, strings.Repeat("x", 65))
		case "/large-header":
			w.Header().Set("X-Fixture", strings.Repeat("x", 32<<10))
			_, _ = io.WriteString(w, "8.8.8.8")
		case "/location":
			_, _ = io.WriteString(w, "8.8.8.8\n")
		}
	}))
	defer server.Close()
	client := newScreenLocationClient(time.Second, nil)
	for _, path := range []string{"/redirect", "/large", "/large-header"} {
		if got := readScreenLocation(t.Context(), client, http.MethodGet, server.URL+path, "", "", 64); got != "" {
			t.Errorf("%s produced a location", path)
		}
	}
	if got := readScreenLocation(t.Context(), client, http.MethodGet, server.URL+"/location", "", "", 64); got != "8.8.8.8" {
		t.Fatalf("valid response = %q", got)
	}
}

func TestScreenLocationRefreshAndExpiry(t *testing.T) {
	point := &[2]float64{114.06, 22.54}
	now := time.Now()
	location := screenLocation{result: screenLocationResult{point: point}, resolvedAt: now.Add(-5 * time.Minute)}
	started := make(chan struct{}, 16)
	finished := make(chan struct{})
	resolve := func(ctx context.Context) screenLocationResult {
		started <- struct{}{}
		<-finished
		return screenLocationResult{}
	}
	defer close(finished)
	for range 5 {
		if got := location.target(resolve); got.point != point {
			t.Fatal("refresh should retain a recent result")
		}
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("refresh did not start")
	}
	location.mu.Lock()
	location.resolvedAt = now.Add(-screenLocationMaxAge - time.Minute)
	location.mu.Unlock()
	if got := location.target(resolve); got.point != nil {
		t.Fatal("an expired result must not be returned")
	}
	if len(started) != 0 {
		t.Fatal("concurrent readers must share one refresh")
	}
}

func TestCloudScreenLocation(t *testing.T) {
	if got := cloudRegionPoint("cn-shenzhen"); got == nil || *got != [2]float64{114.06, 22.54} {
		t.Fatalf("Shenzhen target = %v", got)
	}
	if got := huaweiZonePoint("cn-south-1a"); got == nil || *got != [2]float64{113.26, 23.13} {
		t.Fatalf("Guangzhou target = %v", got)
	}
	if got := huaweiZonePoint("cn-south-10a"); got != nil {
		t.Fatalf("unrecognized zone matched: %v", got)
	}
	if got := cloudPublicIPPoint("8.8.8.8", func(string) proxy.GeoCity {
		return proxy.GeoCity{City: "深圳", Latitude: 22.54, Longitude: 114.06}
	}); got == nil || *got != [2]float64{114.06, 22.54} {
		t.Fatalf("public IP target = %v", got)
	}
}

func TestScreenEgressPointLocalizesDatabaseCity(t *testing.T) {
	got := screenEgressPoint("1.1.1.1", func(string) proxy.GeoCity {
		return proxy.GeoCity{Country: "US", City: "Los Angeles (Downtown Los Angeles)", Latitude: 34.05, Longitude: -118.24}
	})
	if got.egressCity != "洛杉矶（市中心）" || got.point == nil || *got.point != [2]float64{-118.24, 34.05} {
		t.Fatalf("public egress label or point is wrong: %+v", got)
	}
}

func TestScreenTargetFromAddresses(t *testing.T) {
	addresses := []net.Addr{
		&net.IPNet{IP: net.ParseIP("192.168.1.10").To4(), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("100.65.1.10").To4(), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("1.2.3.4").To4(), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2001:4860::1"), Mask: net.CIDRMask(64, 128)},
	}
	lookup := func(ip string) proxy.GeoCity {
		switch ip {
		case "1.2.3.4":
			return proxy.GeoCity{Country: "CN", Region: "广东省", City: "深圳市", Latitude: 22.54, Longitude: 114.06}
		case "2001:4860::1":
			return proxy.GeoCity{Country: "CN", Region: "北京市", City: "北京市", Latitude: 39.90, Longitude: 116.40}
		default:
			t.Fatalf("unexpected address lookup: %s", ip)
			return proxy.GeoCity{}
		}
	}
	if got := screenTargetFromAddresses(addresses[:2], lookup); got != nil {
		t.Fatalf("private network returned target %v", got)
	}
	if got := screenTargetFromAddresses(addresses[:3], lookup); got == nil || *got != [2]float64{114.06, 22.54} {
		t.Fatalf("Shenzhen target = %v", got)
	}
	if got := screenTargetFromAddresses(addresses, lookup); got != nil {
		t.Fatalf("conflicting cities returned target %v", got)
	}
}
