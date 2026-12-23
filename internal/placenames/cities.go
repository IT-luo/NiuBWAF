package placenames

var cities = map[string]string{
	"beijing": "北京市", "tianjin": "天津市", "shanghai": "上海市", "chongqing": "重庆市",
	"shenzhen": "深圳市", "guangzhou": "广州市", "hangzhou": "杭州市", "nanjing": "南京市",
	"chengdu": "成都市", "wuhan": "武汉市", "xi'an": "西安市", "xian": "西安市",
	"xiamen": "厦门市", "fuzhou": "福州市",
}

func ChineseCity(key string) string { return cities[key] }
