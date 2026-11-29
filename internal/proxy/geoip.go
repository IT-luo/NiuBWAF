package proxy

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/oschwald/maxminddb-golang"
)

type GeoCity struct {
	Country   string  `json:"country"`
	Region    string  `json:"region"`
	City      string  `json:"city"`
	ISP       string  `json:"isp"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
}

var chinesePlaceNames = map[string]map[string]string{
	"CN": {
		"beijing": "北京市", "tianjin": "天津市", "shanghai": "上海市", "chongqing": "重庆市",
		"shenzhen": "深圳市", "guangzhou": "广州市", "hangzhou": "杭州市", "nanjing": "南京市",
		"chengdu": "成都市", "wuhan": "武汉市", "xi'an": "西安市", "xian": "西安市",
		"guangdong": "广东省", "zhejiang": "浙江省", "jiangsu": "江苏省", "shandong": "山东省",
		"henan": "河南省", "hebei": "河北省", "hubei": "湖北省", "hunan": "湖南省",
		"sichuan": "四川省", "fujian": "福建省", "jiangxi": "江西省", "anhui": "安徽省",
		"liaoning": "辽宁省", "jilin": "吉林省", "heilongjiang": "黑龙江省", "shanxi": "山西省",
		"shaanxi": "陕西省", "gansu": "甘肃省", "qinghai": "青海省", "hainan": "海南省",
		"guizhou": "贵州省", "yunnan": "云南省", "guangxi": "广西", "ningxia": "宁夏",
		"inner mongolia": "内蒙古", "xinjiang": "新疆", "tibet": "西藏",
	},
	"HK": {
		"sheung wan": "香港上环", "central": "香港中环", "central and western": "香港中西区",
		"wan chai": "香港湾仔", "kowloon": "香港九龙", "tsim sha tsui": "香港尖沙咀",
		"hong kong": "中国香港",
	},
	"MO": {"macau": "中国澳门", "macao": "中国澳门", "taipa": "澳门氹仔"},
	"TW": {"taipei": "台北市", "new taipei": "新北市", "taichung": "台中市", "kaohsiung": "高雄市", "tainan": "台南市"},
}

// LocalizedCity uses a known Chinese city or region name for display without changing the location's ISO code.
func (g GeoCity) LocalizedCity() string {
	code := strings.ToUpper(g.Country)
	names, ok := chinesePlaceNames[code]
	if !ok {
		return g.City
	}
	for _, place := range []string{g.City, g.Region} {
		place = strings.TrimSpace(place)
		if strings.ContainsFunc(place, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
			return place
		}
		key := strings.ToLower(place)
		key = strings.TrimSuffix(strings.TrimSuffix(key, " city"), " province")
		if name := names[key]; name != "" {
			return name
		}
	}
	return countryName(code)
}

func geoPlaceName(names map[string]string) string {
	for _, language := range []string{"zh-CN", "zh-Hans", "zh", "zh-HK", "zh-TW", "zh-Hant", "en"} {
		if name := names[language]; name != "" {
			return name
		}
	}
	return ""
}

type GeoASN struct {
	Number uint   `json:"number"`
	Org    string `json:"org"`
}

// GeoDataStatus 是一个已成功加载数据源的只读元信息快照。
type GeoDataStatus struct {
	Kind      string    `json:"kind"`
	Path      string    `json:"path"`
	BuildTime time.Time `json:"build_time,omitempty"`
	ModTime   time.Time `json:"mod_time,omitempty"`
}

// GeoIP 加载 ip2region.xdb（中国省市+运营商，优先）与国家/城市/ASN 三个 mmdb 库，缺失时优雅降级
type GeoIP struct {
	mu         sync.RWMutex
	xdb        *xdbSearcher
	country    *maxminddb.Reader
	city       *maxminddb.Reader
	asn        *maxminddb.Reader
	dataStatus []GeoDataStatus
}

func NewGeoIP(dataDir string) *GeoIP {
	g := &GeoIP{}
	// 官方 v3 起文件更名为 ip2region_v4.xdb，旧名 ip2region.xdb（v2）同样接受
	if x, err := loadXDB(filepath.Join(dataDir, "ip2region.xdb")); err == nil {
		g.xdb = x
	} else if x, err := loadXDB(filepath.Join(dataDir, "ip2region_v4.xdb")); err == nil {
		g.xdb = x
	}
	var countryPath, cityPath, asnPath string
	g.country, countryPath = openGeoDatabase(dataDir, "dbip-country-lite.mmdb", "geoip.mmdb", "GeoLite2-Country.mmdb")
	g.city, cityPath = openGeoDatabase(dataDir, "dbip-city-lite.mmdb", "geoip_city.mmdb", "GeoLite2-City.mmdb")
	g.asn, asnPath = openGeoDatabase(dataDir, "dbip-asn-lite.mmdb", "geoip_asn.mmdb", "GeoLite2-ASN.mmdb")

	// 元信息只在成功加载时读取并缓存；DataStatus 不再访问文件系统。
	g.dataStatus = make([]GeoDataStatus, 0, 4)
	for _, source := range []struct {
		path   string
		reader *maxminddb.Reader
	}{{countryPath, g.country}, {cityPath, g.city}, {asnPath, g.asn}} {
		if source.reader == nil {
			continue
		}
		status := GeoDataStatus{Kind: "mmdb", Path: source.path}
		if epoch := source.reader.Metadata.BuildEpoch; epoch != 0 {
			status.BuildTime = time.Unix(int64(epoch), 0)
		}
		if info, err := os.Stat(source.path); err == nil {
			status.ModTime = info.ModTime()
		}
		g.dataStatus = append(g.dataStatus, status)
	}
	if g.xdb != nil {
		g.dataStatus = append(g.dataStatus, GeoDataStatus{
			Kind: "xdb", Path: g.xdb.path, ModTime: g.xdb.modTime,
		})
	}
	return g
}

// DataStatus 返回当前实际加载的数据源；返回切片与内部快照相互独立。
func (g *GeoIP) DataStatus() []GeoDataStatus {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]GeoDataStatus, len(g.dataStatus))
	copy(out, g.dataStatus)
	return out
}

func openGeoDatabase(dataDir string, names ...string) (*maxminddb.Reader, string) {
	for _, name := range names {
		path := filepath.Join(dataDir, name)
		if reader, err := maxminddb.Open(path); err == nil {
			return reader, path
		}
	}
	return nil, ""
}

func (g *GeoIP) Available() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.country != nil || g.city != nil
}

func (g *GeoIP) CityAvailable() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.city != nil || g.xdb != nil
}

func (g *GeoIP) CityDatabaseAvailable() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.city != nil
}

func (g *GeoIP) XDBAvailable() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.xdb != nil
}

func (g *GeoIP) ASNAvailable() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.asn != nil
}

// countryOf 调用方需持有读锁
func (g *GeoIP) countryOf(ip string) string {
	parsed := net.ParseIP(ip)
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if g.city != nil {
		if err := g.city.Lookup(parsed, &rec); err == nil && rec.Country.ISOCode != "" {
			return rec.Country.ISOCode
		}
	}
	if g.country != nil {
		if err := g.country.Lookup(parsed, &rec); err == nil {
			return rec.Country.ISOCode
		}
	}
	return ""
}

func (g *GeoIP) Country(ip string) string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.countryOf(ip)
}

func (g *GeoIP) CityInfo(ip string) GeoCity {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out GeoCity
	if g.xdb != nil {
		// 中国 IP 优先 ip2region（国内城市精度高于 mmdb 城市库），海外仍走 mmdb 城市库
		if reg, ok := g.xdb.lookup(ip); ok && (reg.Country == "中国" || reg.ISO == "CN") {
			out.Country = reg.ISO
			if out.Country == "" {
				out.Country = "CN"
			}
			out.Region = reg.Province
			out.City = reg.City
			out.City = out.LocalizedCity()
			out.ISP = reg.ISP
			return out
		}
	}
	out = g.cityDatabaseInfo(ip)
	out.City = out.LocalizedCity()
	return out
}

// CityDatabaseInfo returns the city database's coordinates without substituting regional centroids.
func (g *GeoIP) CityDatabaseInfo(ip string) GeoCity {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cityDatabaseInfo(ip)
}

func (g *GeoIP) cityDatabaseInfo(ip string) GeoCity {
	var out GeoCity
	if g.city == nil {
		out.Country = g.countryOf(ip)
		return out
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
		Subdivisions []struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"subdivisions"`
		City struct {
			Names map[string]string `maxminddb:"names"`
		} `maxminddb:"city"`
		Location struct {
			Latitude  float64 `maxminddb:"latitude"`
			Longitude float64 `maxminddb:"longitude"`
		} `maxminddb:"location"`
	}
	if err := g.city.Lookup(net.ParseIP(ip), &rec); err != nil {
		out.Country = g.countryOf(ip)
		return out
	}
	out.Country = rec.Country.ISOCode
	out.City = geoPlaceName(rec.City.Names)
	if len(rec.Subdivisions) > 0 {
		out.Region = geoPlaceName(rec.Subdivisions[0].Names)
	}
	out.Latitude = rec.Location.Latitude
	out.Longitude = rec.Location.Longitude
	return out
}

func (g *GeoIP) ASNInfo(ip string) GeoASN {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out GeoASN
	if g.asn == nil {
		return out
	}
	var rec struct {
		Number uint   `maxminddb:"autonomous_system_number"`
		Org    string `maxminddb:"autonomous_system_organization"`
	}
	if err := g.asn.Lookup(net.ParseIP(ip), &rec); err != nil {
		return out
	}
	out.Number = rec.Number
	out.Org = rec.Org
	return out
}

// Check 返回是否放行。mode: off / block(黑名单国家) / allow(仅允许名单国家)
func (g *GeoIP) Check(ip, mode, countries string) bool {
	if mode == "off" || mode == "" || !g.Available() {
		return true
	}
	c := g.Country(ip)
	if c == "" {
		return true
	}
	list := map[string]bool{}
	for _, x := range strings.Split(countries, ",") {
		x = strings.TrimSpace(strings.ToUpper(x))
		if x != "" {
			list[x] = true
		}
	}
	if mode == "block" {
		return !list[c]
	}
	if mode == "allow" {
		return list[c]
	}
	return true
}
