package api

import (
	"net"
	"testing"

	"niubwaf/internal/proxy"
)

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
