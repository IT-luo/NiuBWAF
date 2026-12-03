package proxy

import (
	"strings"

	"golang.org/x/text/language"
	"golang.org/x/text/language/display"
)

// 地理质心表：攻击轨迹弧线 / 国家榜坐标回退。
// mmdb 城市库带经纬度；ip2region 仅中国省市名，故中国按省份质心回退，海外无城市记录时按国家质心回退。

var countryCentroid = map[string][2]float64{
	"US": {39.8, -98.6}, "CN": {35.9, 104.2}, "RU": {61.5, 105.3}, "DE": {51.2, 10.4},
	"GB": {54.0, -2.5}, "FR": {46.6, 2.2}, "JP": {36.2, 138.3}, "KR": {36.5, 127.9},
	"SG": {1.35, 103.82}, "NL": {52.1, 5.3}, "BE": {50.5, 4.5}, "CA": {56.1, -106.3},
	"AU": {-25.3, 133.8}, "IN": {21.0, 78.0}, "BR": {-10.8, -52.9}, "IT": {42.8, 12.8},
	"ES": {40.3, -3.7}, "SE": {62.0, 15.0}, "LT": {55.2, 23.9}, "PL": {52.1, 19.4},
	"UA": {49.0, 32.0}, "TR": {39.0, 35.2}, "VN": {16.2, 107.8}, "TH": {15.1, 101.0},
	"ID": {-2.5, 118.0}, "MY": {4.2, 102.0}, "PH": {12.9, 121.8}, "IR": {32.4, 53.7},
	"SA": {24.0, 45.1}, "AE": {24.0, 54.0}, "ZA": {-29.0, 25.0}, "MX": {23.6, -102.5},
	"AR": {-35.4, -65.2}, "CL": {-35.7, -71.5}, "CO": {4.6, -74.3}, "EG": {26.8, 30.8},
	"NG": {9.1, 8.7}, "KE": {0.2, 37.9}, "RO": {45.9, 25.0}, "BG": {42.7, 25.5},
	"CZ": {49.8, 15.5}, "AT": {47.6, 14.6}, "CH": {46.8, 8.2}, "DK": {56.0, 10.0},
	"NO": {60.5, 8.5}, "FI": {64.0, 26.0}, "IE": {53.4, -8.2}, "PT": {39.6, -8.0},
	"GR": {39.1, 21.8}, "HU": {47.2, 19.5}, "LV": {56.9, 24.9}, "EE": {58.6, 25.0},
	"RS": {44.0, 21.0}, "IL": {31.4, 35.0}, "PK": {30.4, 69.3}, "BD": {23.7, 90.4},
	"NZ": {-41.8, 172.8}, "HK": {22.32, 114.17}, "MO": {22.20, 113.55}, "TW": {25.03, 121.57},
}

var countryNames = map[string]string{
	"US": "美国", "CN": "中国", "RU": "俄罗斯", "DE": "德国", "GB": "英国", "FR": "法国",
	"JP": "日本", "KR": "韩国", "SG": "新加坡", "NL": "荷兰", "BE": "比利时", "CA": "加拿大",
	"AU": "澳大利亚", "IN": "印度", "BR": "巴西", "IT": "意大利", "ES": "西班牙", "SE": "瑞典",
	"LT": "立陶宛", "PL": "波兰", "UA": "乌克兰", "TR": "土耳其", "VN": "越南", "TH": "泰国",
	"ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾", "IR": "伊朗", "SA": "沙特阿拉伯",
	"AE": "阿联酋", "ZA": "南非", "MX": "墨西哥", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
	"EG": "埃及", "NG": "尼日利亚", "KE": "肯尼亚", "RO": "罗马尼亚", "BG": "保加利亚",
	"CZ": "捷克", "AT": "奥地利", "CH": "瑞士", "DK": "丹麦", "NO": "挪威", "FI": "芬兰",
	"IE": "爱尔兰", "PT": "葡萄牙", "GR": "希腊", "HU": "匈牙利", "LV": "拉脱维亚", "EE": "爱沙尼亚",
	"RS": "塞尔维亚", "IL": "以色列", "PK": "巴基斯坦", "BD": "孟加拉国", "NZ": "新西兰",
	"HK": "中国香港", "MO": "中国澳门", "TW": "中国台湾",
	"UNKNOWN": "未知 / 内网",
}

// CountryDisplayName translates a country code for display while preserving unknown values.
func CountryDisplayName(code string) string {
	key := strings.ToUpper(strings.TrimSpace(code))
	if n, ok := countryNames[key]; ok {
		return n
	}
	if len(key) == 2 {
		if region, err := language.ParseRegion(key); err == nil {
			if name := display.SimplifiedChinese.Regions().Name(region); name != "" {
				return name
			}
		}
	}
	return code
}

var provinceCentroid = map[string][2]float64{
	"北京": {39.90, 116.40}, "天津": {39.13, 117.20}, "河北": {38.04, 114.51}, "山西": {37.87, 112.55},
	"内蒙古": {40.82, 111.65}, "辽宁省": {41.80, 123.43}, "吉林": {43.88, 125.32}, "黑龙江": {45.76, 126.65},
	"上海": {31.23, 121.47}, "江苏": {32.06, 118.80}, "浙江": {30.27, 120.16}, "安徽": {31.86, 117.29},
	"福建": {26.08, 119.30}, "江西": {28.68, 115.89}, "山东": {36.67, 116.99}, "河南": {34.76, 113.65},
	"湖北": {30.59, 114.34}, "湖南": {28.23, 112.94}, "广东": {23.13, 113.26}, "广西": {22.82, 108.32},
	"海南": {20.02, 110.35}, "重庆": {29.56, 106.55}, "四川": {30.66, 104.07}, "贵州": {26.65, 106.63},
	"云南": {25.04, 102.71}, "西藏": {29.65, 91.11}, "陕西": {34.26, 108.94}, "甘肃": {36.06, 103.83},
	"青海": {36.62, 101.78}, "宁夏": {38.47, 106.28}, "新疆": {43.79, 87.63}, "台湾": {25.03, 121.57},
	"香港": {22.32, 114.17}, "澳门": {22.20, 113.55},
}

// provinceCoords 兼容 ip2region 的行政区后缀（广东省/北京市/广西壮族自治区/香港特别行政区…）
func provinceCoords(region string) ([2]float64, bool) {
	if region == "" {
		return [2]float64{}, false
	}
	if c, ok := provinceCentroid[region]; ok {
		return c, true
	}
	for _, suf := range []string{"维吾尔自治区", "壮族自治区", "回族自治区", "特别行政区", "自治区", "省", "市"} {
		if t := strings.TrimSuffix(region, suf); t != region {
			if c, ok := provinceCentroid[t]; ok {
				return c, true
			}
		}
	}
	for k, c := range provinceCentroid {
		if strings.HasPrefix(region, k) {
			return c, true
		}
	}
	return [2]float64{}, false
}

// Coordinates 优先使用城市库经纬度，再按省份或国家回退。
func (g GeoCity) Coordinates() (float64, float64) {
	if g.Latitude != 0 || g.Longitude != 0 {
		return g.Latitude, g.Longitude
	}
	if g.Country == "CN" || g.Country == "" {
		for _, key := range []string{g.Region, g.City} {
			if c, ok := provinceCoords(key); ok {
				return c[0], c[1]
			}
		}
	}
	if c, ok := countryCentroid[g.Country]; ok {
		return c[0], c[1]
	}
	return 0, 0
}
