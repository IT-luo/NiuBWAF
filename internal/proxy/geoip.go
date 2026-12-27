package proxy

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/oschwald/maxminddb-golang"

	"niubwaf/internal/placenames"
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

// Common city names for databases that provide only English labels. Each
// translation applies only to the country for which it was verified.
var overseasChineseCities = map[string]map[string]string{
	"US": {
		"los angeles": "洛杉矶", "los angeles (downtown los angeles)": "洛杉矶（市中心）",
		"san francisco": "旧金山", "san jose": "圣何塞", "san diego": "圣迭戈", "seattle": "西雅图",
		"portland": "波特兰", "las vegas": "拉斯维加斯", "phoenix": "菲尼克斯", "denver": "丹佛",
		"new york": "纽约", "new york city": "纽约", "brooklyn": "布鲁克林", "manhattan": "曼哈顿",
		"boston": "波士顿", "chicago": "芝加哥", "miami": "迈阿密", "atlanta": "亚特兰大",
		"dallas": "达拉斯", "houston": "休斯敦", "austin": "奥斯汀", "washington": "华盛顿",
		"philadelphia": "费城", "buffalo": "布法罗", "ashburn": "阿什本", "fremont": "弗里蒙特",
		"berkeley": "伯克利", "berkeley (north berkeley)": "伯克利（北伯克利）", "mountain view": "山景城",
	},
	"CA": {"toronto": "多伦多", "vancouver": "温哥华", "montreal": "蒙特利尔", "montréal": "蒙特利尔", "ottawa": "渥太华", "calgary": "卡尔加里"},
	"GB": {"london": "伦敦", "city of london": "伦敦金融城", "manchester": "曼彻斯特", "birmingham": "伯明翰", "edinburgh": "爱丁堡"},
	"DE": {"berlin": "柏林", "frankfurt": "法兰克福", "frankfurt am main": "美因河畔法兰克福", "munich": "慕尼黑", "münchen": "慕尼黑", "hamburg": "汉堡", "düsseldorf": "杜塞尔多夫"},
	"FR": {"paris": "巴黎", "marseille": "马赛", "lyon": "里昂", "lille": "里尔", "roubaix": "鲁贝"},
	"NL": {"amsterdam": "阿姆斯特丹", "rotterdam": "鹿特丹", "the hague": "海牙"},
	"SE": {"stockholm": "斯德哥尔摩", "gothenburg": "哥德堡", "göteborg": "哥德堡", "malmö": "马尔默"},
	"FI": {"helsinki": "赫尔辛基"}, "NO": {"oslo": "奥斯陆"}, "DK": {"copenhagen": "哥本哈根"},
	"IE": {"dublin": "都柏林"}, "BE": {"brussels": "布鲁塞尔"}, "AT": {"vienna": "维也纳"},
	"ES": {"madrid": "马德里", "barcelona": "巴塞罗那"}, "IT": {"rome": "罗马", "milan": "米兰"},
	"CH": {"zurich": "苏黎世", "zürich": "苏黎世", "geneva": "日内瓦"}, "PL": {"warsaw": "华沙"},
	"RU": {"moscow": "莫斯科", "saint petersburg": "圣彼得堡"}, "TR": {"istanbul": "伊斯坦布尔", "ankara": "安卡拉"},
	"AU": {"sydney": "悉尼", "melbourne": "墨尔本", "brisbane": "布里斯班", "perth": "珀斯", "adelaide": "阿德莱德"},
	"NZ": {"auckland": "奥克兰", "wellington": "惠灵顿", "christchurch": "基督城"},
	"JP": {"tokyo": "东京", "osaka": "大阪", "yokohama": "横滨", "nagoya": "名古屋", "fukuoka": "福冈"},
	"KR": {"seoul": "首尔", "busan": "釜山", "incheon": "仁川"}, "SG": {"singapore": "新加坡"},
	"IN": {"mumbai": "孟买", "delhi": "德里", "new delhi": "新德里", "bengaluru": "班加罗尔", "bangalore": "班加罗尔", "chennai": "金奈", "hyderabad": "海得拉巴"},
	"MY": {"kuala lumpur": "吉隆坡"}, "TH": {"bangkok": "曼谷", "khwaeng thung song hong": "曼谷", "thung song hong": "曼谷"}, "ID": {"jakarta": "雅加达"},
	"VN": {"hanoi": "河内", "ho chi minh city": "胡志明市"}, "PH": {"manila": "马尼拉"},
	"AE": {"dubai": "迪拜", "abu dhabi": "阿布扎比"}, "IL": {"tel aviv": "特拉维夫"},
	"BR": {"sao paulo": "圣保罗", "são paulo": "圣保罗", "rio de janeiro": "里约热内卢"},
	"MX": {"mexico city": "墨西哥城"}, "AR": {"buenos aires": "布宜诺斯艾利斯"}, "CL": {"santiago": "圣地亚哥"},
	"ZA": {"johannesburg": "约翰内斯堡", "cape town": "开普敦"}, "EG": {"cairo": "开罗"},
}

// LocalizedCity uses a known Chinese city or region name for display without changing the location's ISO code.
func (g GeoCity) LocalizedCity() string {
	code := strings.ToUpper(g.Country)
	names, ok := chinesePlaceNames[code]
	if !ok {
		city := strings.TrimSpace(g.City)
		if strings.ContainsFunc(city, isHanRune) {
			return city
		}
		names := overseasChineseCities[code]
		key := strings.ToLower(city)
		if name := names[key]; name != "" {
			return name
		}
		// DB-IP may append a neighborhood in parentheses to a known city.
		if base, _, ok := strings.Cut(key, " ("); ok && strings.HasSuffix(key, ")") {
			if name := names[base]; name != "" {
				return name
			}
		}
		if region := g.LocalizedRegion(); strings.ContainsFunc(region, isHanRune) {
			return region
		}
		if city != "" {
			if country := CountryDisplayName(code); strings.ContainsFunc(country, isHanRune) {
				return country
			}
		}
		return g.City
	}
	for _, place := range []string{g.City, g.Region} {
		place = strings.TrimSpace(place)
		if strings.ContainsFunc(place, isHanRune) {
			return place
		}
		key := strings.ToLower(place)
		key = strings.TrimSuffix(strings.TrimSuffix(key, " city"), " province")
		if code == "CN" {
			if city := placenames.ChineseCity(key); city != "" {
				return city
			}
		}
		if name := names[key]; name != "" {
			return name
		}
	}
	return CountryDisplayName(code)
}

func isHanRune(r rune) bool { return unicode.Is(unicode.Han, r) }

var overseasChineseRegions = map[string]map[string]string{
	"US": {
		"california": "加利福尼亚州", "new york": "纽约州", "washington": "华盛顿州", "texas": "得克萨斯州",
		"florida": "佛罗里达州", "illinois": "伊利诺伊州", "virginia": "弗吉尼亚州", "oregon": "俄勒冈州",
		"massachusetts": "马萨诸塞州", "new jersey": "新泽西州", "pennsylvania": "宾夕法尼亚州",
		"arizona": "亚利桑那州", "nevada": "内华达州", "colorado": "科罗拉多州", "georgia": "佐治亚州",
	},
	"CA": {"ontario": "安大略省", "quebec": "魁北克省", "québec": "魁北克省", "british columbia": "不列颠哥伦比亚省", "alberta": "艾伯塔省"},
	"GB": {"england": "英格兰", "scotland": "苏格兰", "wales": "威尔士", "northern ireland": "北爱尔兰", "greater london": "大伦敦"},
	"AU": {"new south wales": "新南威尔士州", "victoria": "维多利亚州", "queensland": "昆士兰州", "western australia": "西澳大利亚州", "south australia": "南澳大利亚州"},
	"SE": {"stockholm": "斯德哥尔摩省", "stockholm county": "斯德哥尔摩省"},
	"NZ": {"auckland": "奥克兰大区", "auckland region": "奥克兰大区"},
	"DE": {"hesse": "黑森州", "hessen": "黑森州", "bavaria": "巴伐利亚州", "bayern": "巴伐利亚州", "berlin": "柏林"},
	"FR": {"île-de-france": "法兰西岛大区", "ile-de-france": "法兰西岛大区"},
	"NL": {"north holland": "北荷兰省", "south holland": "南荷兰省"},
	"JP": {"tokyo": "东京都", "tokyo prefecture": "东京都", "osaka": "大阪府", "osaka prefecture": "大阪府", "kanagawa": "神奈川县", "kyoto": "京都府"},
	"TH": {"bangkok": "曼谷", "krung thep maha nakhon": "曼谷"},
}

// LocalizedRegion returns the display label for a known subdivision.
func (g GeoCity) LocalizedRegion() string {
	code := strings.ToUpper(g.Country)
	key := strings.ToLower(strings.TrimSpace(g.Region))
	if name := overseasChineseRegions[code][key]; name != "" {
		return name
	}
	key = strings.TrimSuffix(strings.TrimSuffix(key, " city"), " province")
	if code == "CN" {
		if city := placenames.ChineseCity(key); city != "" {
			return city
		}
	}
	if name := chinesePlaceNames[code][key]; name != "" {
		return name
	}
	return g.Region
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
	return NewGeoIPWithMMDBDir(dataDir, "")
}

func NewGeoIPWithMMDBDir(dataDir, mmdbDir string) *GeoIP {
	if mmdbDir == "" {
		mmdbDir = dataDir
	}
	g := &GeoIP{}
	// 官方 v3 起文件更名为 ip2region_v4.xdb，旧名 ip2region.xdb（v2）同样接受
	if x, err := loadXDB(filepath.Join(dataDir, "ip2region.xdb")); err == nil {
		g.xdb = x
	} else if x, err := loadXDB(filepath.Join(dataDir, "ip2region_v4.xdb")); err == nil {
		g.xdb = x
	}
	g.loadMMDB(mmdbDir)
	if g.xdb != nil {
		g.dataStatus = append(g.dataStatus, GeoDataStatus{
			Kind: "xdb", Path: g.xdb.path, ModTime: g.xdb.modTime,
		})
	}
	return g
}

func (g *GeoIP) loadMMDB(mmdbDir string) {
	var countryPath, cityPath, asnPath string
	g.country, countryPath = openGeoDatabase(mmdbDir, "dbip-country-lite.mmdb", "geoip.mmdb", "GeoLite2-Country.mmdb")
	g.city, cityPath = openGeoDatabase(mmdbDir, "dbip-city-lite.mmdb", "geoip_city.mmdb", "GeoLite2-City.mmdb")
	g.asn, asnPath = openGeoDatabase(mmdbDir, "dbip-asn-lite.mmdb", "geoip_asn.mmdb", "GeoLite2-ASN.mmdb")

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
}

// ReloadMMDB opens the complete replacement before publishing it to readers.
// If non-nil, selectVersion persists the selection after all three readers are open.
func (g *GeoIP) ReloadMMDB(dir string, selectVersion func() error) error {
	var next GeoIP
	next.loadMMDB(dir)
	closeReaders := func(readers ...*maxminddb.Reader) {
		for _, reader := range readers {
			if reader != nil {
				reader.Close()
			}
		}
	}
	if next.country == nil || next.city == nil || next.asn == nil {
		closeReaders(next.country, next.city, next.asn)
		return fmt.Errorf("无法打开整套 DB-IP Lite 数据库：%s", dir)
	}
	if selectVersion != nil {
		if err := selectVersion(); err != nil {
			closeReaders(next.country, next.city, next.asn)
			return err
		}
	}
	g.mu.Lock()
	oldCountry, oldCity, oldASN := g.country, g.city, g.asn
	g.country, g.city, g.asn = next.country, next.city, next.asn
	if g.xdb != nil {
		next.dataStatus = append(next.dataStatus, GeoDataStatus{Kind: "xdb", Path: g.xdb.path, ModTime: g.xdb.modTime})
	}
	g.dataStatus = next.dataStatus
	g.mu.Unlock()
	closeReaders(oldCountry, oldCity, oldASN)
	return nil
}

// ReloadXDB validates the new reader before selecting it and replacing the live one.
func (g *GeoIP) ReloadXDB(path string, selectVersion func() error) error {
	next, err := loadXDB(path)
	if err != nil {
		return err
	}
	if err := next.validateIndex(); err != nil {
		return err
	}
	if selectVersion != nil {
		if err := selectVersion(); err != nil {
			return err
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.xdb = next
	status := GeoDataStatus{Kind: "xdb", Path: next.path, ModTime: next.modTime}
	for i := range g.dataStatus {
		if g.dataStatus[i].Kind == "xdb" {
			g.dataStatus[i] = status
			return nil
		}
	}
	g.dataStatus = append(g.dataStatus, status)
	return nil
}

func (g *GeoIP) XDBPath() string {
	path, _ := g.XDBIdentity()
	return path
}

// XDBIdentity describes the file contents currently serving lookups.
func (g *GeoIP) XDBIdentity() (path, gitDigest string) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.xdb == nil {
		return "", ""
	}
	return g.xdb.path, g.xdb.gitDigest
}

// CloseMMDB releases the MMDB readers. The separately loaded XDB is unaffected.
func (g *GeoIP) CloseMMDB() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, reader := range []*maxminddb.Reader{g.country, g.city, g.asn} {
		if reader != nil {
			reader.Close()
		}
	}
	g.country, g.city, g.asn = nil, nil, nil
	g.dataStatus = nil
	if g.xdb != nil {
		g.dataStatus = append(g.dataStatus, GeoDataStatus{Kind: "xdb", Path: g.xdb.path, ModTime: g.xdb.modTime})
	}
}

// DataStatus 返回当前实际加载的数据源；返回切片与内部快照相互独立。
func (g *GeoIP) DataStatus() []GeoDataStatus {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]GeoDataStatus, len(g.dataStatus))
	copy(out, g.dataStatus)
	return out
}

func (g *GeoIP) ActiveMMDBVersion(root string) string {
	for _, source := range g.DataStatus() {
		dir := filepath.Dir(source.Path)
		if source.Kind == "mmdb" && filepath.Dir(dir) == filepath.Clean(root) {
			return strings.TrimPrefix(filepath.Base(dir), ".previous-")
		}
	}
	return ""
}

// CompleteMMDBBuildMonth reports the month reached by all three MMDBs.
func (g *GeoIP) CompleteMMDBBuildMonth() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.country == nil || g.city == nil || g.asn == nil {
		return ""
	}
	month := ""
	for _, source := range g.dataStatus {
		if source.Kind != "mmdb" {
			continue
		}
		if source.BuildTime.IsZero() {
			return ""
		}
		buildMonth := source.BuildTime.UTC().Format("2006-01")
		if month == "" || buildMonth < month {
			month = buildMonth
		}
	}
	return month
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
	out := g.cityInfo(ip)
	out.City = out.LocalizedCity()
	return out
}

func (g *GeoIP) cityInfo(ip string) GeoCity {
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
			out.ISP = reg.ISP
			return out
		}
	}
	return g.cityDatabaseInfo(ip)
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
	if out.Country == "" && g.country != nil {
		out.Country = g.countryOf(ip)
	}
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
	if mode != "block" && mode != "allow" {
		return true
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.country == nil && g.city == nil {
		return false
	}
	c := g.countryOf(ip)
	if c == "" {
		return mode != "allow"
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
