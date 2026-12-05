package api

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"niubwaf/internal/proxy"
)

const (
	screenLocationRefresh = 10 * time.Minute
	screenLocationMaxAge  = 30 * time.Minute
	screenLocationBudget  = 6 * time.Second
	screenEgressHost      = "api64.ipify.org"
)

var screenNonPublicRanges = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var screenGlobalIPv6 = netip.MustParsePrefix("2000::/3")

type screenLocation struct {
	mu          sync.Mutex
	nextAttempt time.Time
	resolvedAt  time.Time
	result      screenLocationResult
}

type screenLocationResult struct {
	point      *[2]float64
	egressCity string
}

func (s *screenLocation) target(resolve func(context.Context) screenLocationResult) screenLocationResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !now.Before(s.nextAttempt) {
		s.nextAttempt = now.Add(screenLocationRefresh)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), screenLocationBudget)
			defer cancel()
			if result := resolve(ctx); result.point != nil && ctx.Err() == nil {
				s.mu.Lock()
				s.result, s.resolvedAt = result, time.Now()
				s.mu.Unlock()
			}
		}()
	}
	if now.Sub(s.resolvedAt) < screenLocationMaxAge {
		return s.result
	}
	return screenLocationResult{}
}

func resolveScreenLocation(ctx context.Context, geo *proxy.GeoIP, egress bool) screenLocationResult {
	point := screenDeploymentTarget(geo)
	if point == nil {
		point = cloudScreenTarget(ctx, geo.CityDatabaseInfo)
	}
	if point != nil {
		return screenLocationResult{point: point}
	}
	if egress && geo.CityDatabaseAvailable() && ctx.Err() == nil {
		client := newScreenLocationClient(3*time.Second, dialScreenEgress)
		value := readScreenLocation(ctx, client, http.MethodGet, "https://"+screenEgressHost+"/", "", "", 64)
		return screenEgressPoint(value, geo.CityDatabaseInfo)
	}
	return screenLocationResult{}
}

func newScreenLocationClient(timeout time.Duration, dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: dial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
		},
		Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Resolve once and dial only the validated numeric address. TLS still verifies the endpoint hostname.
func dialScreenEgress(ctx context.Context, network, address string) (net.Conn, error) {
	if address != net.JoinHostPort(screenEgressHost, "443") {
		return nil, errors.New("unexpected screen location endpoint")
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", screenEgressHost)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{FallbackDelay: -1}
	for _, ip := range addresses {
		ip = ip.Unmap()
		if !screenPublicAddress(ip) {
			continue
		}
		attempt, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
		conn, err := dialer.DialContext(attempt, network, net.JoinHostPort(ip.String(), "443"))
		cancel()
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("screen location endpoint unavailable on public addresses")
}

func readScreenLocation(ctx context.Context, client *http.Client, method, endpoint, header, value string, limit int64) string {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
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
	if resp.StatusCode != http.StatusOK || resp.ContentLength > limit {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		return ""
	}
	return strings.TrimSpace(string(body))
}

func screenEgressPoint(value string, lookup func(string) proxy.GeoCity) screenLocationResult {
	var city string
	point := cloudPublicIPPoint(strings.TrimSpace(value), func(ip string) proxy.GeoCity {
		geo := lookup(ip)
		city = geo.LocalizedCity()
		return geo
	})
	if point == nil {
		return screenLocationResult{}
	}
	return screenLocationResult{point: point, egressCity: city}
}

// Probe only the documented metadata fields needed for location. Never use
// environment proxies or follow redirects from a metadata endpoint.
func cloudScreenTarget(ctx context.Context, lookup func(string) proxy.GeoCity) *[2]float64 {
	client := newScreenLocationClient(350*time.Millisecond, nil)
	read := func(method, url, header, value string) string {
		return readScreenLocation(ctx, client, method, url, header, value, 2048)
	}
	const aliyun = "http://100.100.100.200/latest/"
	const tencent = "http://169.254.0.23/latest/meta-data/"
	token := read(http.MethodPut, aliyun+"api/token", "X-aliyun-ecs-metadata-token-ttl-seconds", "60")
	if token != "" && !strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r >= 127 }) {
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
	ip, err := netip.ParseAddr(value)
	if err != nil || !screenPublicAddress(ip.Unmap()) {
		return nil
	}
	return screenCityPoint(lookup(ip.Unmap().String()))
}

func screenPublicAddress(ip netip.Addr) bool {
	if ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !screenGlobalIPv6.Contains(ip)) {
		return false
	}
	for _, reserved := range screenNonPublicRanges {
		if reserved.Contains(ip) {
			return false
		}
	}
	return true
}

func screenCityPoint(location proxy.GeoCity) *[2]float64 {
	lat, lon := location.Latitude, location.Longitude
	if strings.TrimSpace(location.City) == "" || !(lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180) || (lat == 0 && lon == 0) {
		return nil
	}
	return &[2]float64{lon, lat}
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
		if !screenPublicAddress(ip) {
			continue
		}
		location := lookup(ip.String())
		point := screenCityPoint(location)
		if point == nil {
			continue
		}
		if target == nil {
			resolved = location
			target = point
		} else if resolved.Country != location.Country || resolved.Region != location.Region || resolved.City != location.City {
			return nil
		}
	}
	return target
}
