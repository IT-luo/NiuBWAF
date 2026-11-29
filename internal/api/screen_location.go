package api

import (
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"niubwaf/internal/proxy"
)

var screenSharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

type screenLocation struct {
	mu          sync.Mutex
	nextAttempt time.Time
	result      atomic.Pointer[screenLocationResult]
}

type screenLocationResult struct {
	point      *[2]float64
	egressCity string
}

func (s *screenLocation) target(geo *proxy.GeoIP) screenLocationResult {
	s.mu.Lock()
	if time.Now().After(s.nextAttempt) {
		s.nextAttempt = time.Now().Add(10 * time.Minute)
		go func() {
			point := screenDeploymentTarget(geo)
			if point == nil {
				point = cloudScreenTarget(geo.CityDatabaseInfo)
			}
			if point != nil {
				s.result.Store(&screenLocationResult{point: point})
			} else if result := screenEgressTarget(geo.CityDatabaseInfo); result.point != nil {
				s.result.Store(&result)
			}
		}()
	}
	s.mu.Unlock()
	if result := s.result.Load(); result != nil {
		return *result
	}
	return screenLocationResult{}
}

func screenEgressTarget(lookup func(string) proxy.GeoCity) screenLocationResult {
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Get("https://api64.ipify.org/")
	if err != nil {
		return screenLocationResult{}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return screenLocationResult{}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 65))
	if err != nil || len(body) > 64 {
		return screenLocationResult{}
	}
	return screenEgressPoint(string(body), lookup)
}

func screenEgressPoint(value string, lookup func(string) proxy.GeoCity) screenLocationResult {
	var city string
	point := cloudPublicIPPoint(strings.TrimSpace(value), func(ip string) proxy.GeoCity {
		geo := lookup(ip)
		city = geo.City
		return geo
	})
	if point == nil {
		return screenLocationResult{}
	}
	return screenLocationResult{point: point, egressCity: city}
}

// Probe only the documented metadata fields needed for location. Never use
// environment proxies or follow redirects from a metadata endpoint.
func cloudScreenTarget(lookup func(string) proxy.GeoCity) *[2]float64 {
	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: 350 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(method, url, header, value string) string {
		req, err := http.NewRequest(method, url, nil)
		if err != nil {
			return ""
		}
		if header != "" {
			req.Header.Set(header, value)
		}
		resp, err := client.Do(req)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return ""
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 2049))
		if err != nil || len(body) > 2048 {
			return ""
		}
		return strings.TrimSpace(string(body))
	}
	const aliyun = "http://100.100.100.200/latest/"
	const tencent = "http://169.254.0.23/latest/meta-data/"
	token := read(http.MethodPut, aliyun+"api/token", "X-aliyun-ecs-metadata-token-ttl-seconds", "60")
	if token != "" && !strings.ContainsAny(token, "\r\n") {
		const header = "X-aliyun-ecs-metadata-token"
		if point := cloudRegionPoint(read(http.MethodGet, aliyun+"meta-data/region-id", header, token)); point != nil {
			return point
		}
		if point := cloudPublicIPPoint(read(http.MethodGet, aliyun+"meta-data/eipv4", header, token), lookup); point != nil {
			return point
		}
	}
	if point := cloudRegionPoint(read(http.MethodGet, tencent+"placement/region", "", "")); point != nil {
		return point
	}
	if point := cloudPublicIPPoint(read(http.MethodGet, tencent+"public-ipv4", "", ""), lookup); point != nil {
		return point
	}
	const huawei = "http://169.254.169.254/latest/meta-data/"
	if point := huaweiZonePoint(read(http.MethodGet, huawei+"placement/availability-zone", "", "")); point != nil {
		return point
	}
	return cloudPublicIPPoint(read(http.MethodGet, huawei+"public-ipv4", "", ""), lookup)
}

func huaweiZonePoint(zone string) *[2]float64 {
	for region, city := range map[string]string{
		"cn-south-1": "cn-guangzhou", "cn-north-4": "cn-beijing",
		"cn-north-1": "cn-beijing", "cn-east-2": "cn-shanghai", "cn-east-3": "cn-shanghai",
	} {
		suffix, ok := strings.CutPrefix(zone, region)
		if ok && (suffix == "" || (len(suffix) == 1 && suffix[0] >= 'a' && suffix[0] <= 'z')) {
			return cloudRegionPoint(city)
		}
	}
	return nil
}

func cloudRegionPoint(region string) *[2]float64 {
	points := map[string][2]float64{
		"cn-shenzhen": {114.06, 22.54}, "cn-hangzhou": {120.16, 30.25},
		"cn-beijing": {116.41, 39.90}, "ap-beijing": {116.41, 39.90},
		"cn-shanghai": {121.47, 31.23}, "ap-shanghai": {121.47, 31.23},
		"cn-guangzhou": {113.26, 23.13}, "ap-guangzhou": {113.26, 23.13},
		"cn-chengdu": {104.07, 30.57}, "ap-chengdu": {104.07, 30.57},
		"cn-hongkong": {114.17, 22.32}, "ap-hongkong": {114.17, 22.32},
	}
	if point, ok := points[region]; ok {
		return &point
	}
	return nil
}

func cloudPublicIPPoint(value string, lookup func(string) proxy.GeoCity) *[2]float64 {
	ip := net.ParseIP(value)
	if ip == nil {
		return nil
	}
	return screenTargetFromAddresses([]net.Addr{&net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}}, lookup)
}

func screenDeploymentTarget(geo *proxy.GeoIP) *[2]float64 {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	return screenTargetFromAddresses(addresses, geo.CityDatabaseInfo)
}

func screenTargetFromAddresses(addresses []net.Addr, lookup func(string) proxy.GeoCity) *[2]float64 {
	var resolved proxy.GeoCity
	var target *[2]float64
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr().Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || screenSharedAddressSpace.Contains(ip) {
			continue
		}
		location := lookup(ip.String())
		lat, lon := location.Latitude, location.Longitude
		if location.City == "" || !(lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180) || (lat == 0 && lon == 0) {
			continue
		}
		if target == nil {
			resolved = location
			target = &[2]float64{lon, lat}
		} else if resolved.Country != location.Country || resolved.Region != location.Region || resolved.City != location.City {
			return nil
		}
	}
	return target
}
