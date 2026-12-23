package engine

import (
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestLoginPasswordRule932240Tuning(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	exclusions := []Exclusion{{RuleID: 932240, URLPrefix: "/account/login", Param: "password"}}
	for _, tc := range []struct {
		path, field string
		blocked     bool
	}{
		{"/account/login", "password", false},
		{"/account/login", "username", true},
		{"/account/profile", "password", true},
	} {
		body := url.Values{tc.field: {"Demo7$@R@Example8"}}.Encode()
		r := &RequestInfo{ClientIP: "127.0.0.1", ServerIP: "127.0.0.1", Method: "POST", URL: tc.path, Proto: "HTTP/1.1", Body: []byte(body),
			Headers: http.Header{"Host": {"test.local"}, "Content-Type": {"application/x-www-form-urlencoded"}, "User-Agent": {"Mozilla/5.0"}, "Accept": {"text/html"}}}
		r.Headers.Set("Content-Length", strconv.Itoa(len(body)))
		res := e.Detect("strict", exclusions, r)
		if res.Blocked != tc.blocked || (tc.blocked && res.RuleID != 932240) {
			t.Errorf("%s %s: blocked=%v rule=%d", tc.path, tc.field, res.Blocked, res.RuleID)
		}
	}
}

func TestDetect(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	plain := e.engineWithoutPrefilter(t)
	cases := []struct {
		name    string
		method  string
		url     string
		body    string
		blocked bool
	}{
		{"normal", "GET", "/index.html?id=123", "", false},
		{"sqli", "GET", "/product?id=1%20UNION%20SELECT%20username,password%20FROM%20users--", "", true},
		{"xss", "GET", "/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E", "", true},
		{"cmdi", "GET", "/ping?host=;cat%20/etc/passwd", "", true},
		{"traversal", "GET", "/download?file=../../../../etc/passwd", "", true},
		{"post-sqli", "POST", "/login", "username=admin'--&password=x", true},
	}
	for _, c := range cases {
		h := http.Header{}
		h.Set("Host", "test.local")
		h.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
		h.Set("Accept", "text/html")
		if c.body != "" {
			h.Set("Content-Type", "application/x-www-form-urlencoded")
			h.Set("Content-Length", strconv.Itoa(len(c.body)))
		}
		request := &RequestInfo{
			ClientIP: "1.2.3.4", ServerIP: "127.0.0.1",
			Method: c.method, URL: c.url, Proto: "HTTP/1.1",
			Headers: h, Body: []byte(c.body),
		}
		res := e.Detect("balanced", nil, request)
		if unfiltered := plain.Detect("balanced", nil, request); unfiltered != res {
			t.Errorf("%s: prefilter changed the result: with=%+v without=%+v", c.name, res, unfiltered)
		}
		if res.Blocked != c.blocked {
			t.Errorf("%s: blocked=%v want=%v (rule=%d msg=%s)", c.name, res.Blocked, c.blocked, res.RuleID, res.Msg)
		} else {
			t.Logf("%s: blocked=%v rule=%d msg=%s", c.name, res.Blocked, res.RuleID, res.Msg)
		}
		if c.name == "post-sqli" && res.RuleID/1000 != 942 {
			t.Errorf("POST regression should exercise SQL detection, got rule %d", res.RuleID)
		}
	}
}

func (e *Engine) engineWithoutPrefilter(t *testing.T) *Engine {
	t.Helper()
	plain := &Engine{matched: &sync.Map{}, wafs: map[string]coraza.WAF{}}
	plain.SetScanLimit(e.ScanLimit())
	for _, mode := range []string{"balanced", "strict"} {
		waf, err := plain.buildWAFWithCRS(mode, nil, nil, maxScanLimit, "Include "+crsRuleGlob+"\n")
		if err != nil {
			t.Fatal(err)
		}
		plain.wafs[mode] = waf
	}
	return plain
}

func TestParanoiaLevels(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("Host", "test.local")
	h.Set("User-Agent", "Mozilla/5.0")
	h.Set("Accept", "text/html")
	info := &RequestInfo{
		ClientIP: "1.2.3.4", ServerIP: "127.0.0.1",
		Method: "GET", URL: "/?q=%27%20is%20null%20%27", Proto: "HTTP/1.1", Headers: h,
	}
	if res := e.Detect("balanced", nil, info); res.Blocked {
		t.Errorf("PL2 载荷在平衡模式不应拦截: rule=%d msg=%s", res.RuleID, res.Msg)
	}
	if res := e.Detect("strict", nil, info); !res.Blocked {
		t.Errorf("PL2 载荷在严格模式应拦截（942110+942120）")
	}
}

func TestCRSAllowsNormalBusinessRequests(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	plain := e.engineWithoutPrefilter(t)
	for _, tc := range []struct {
		name, method, path, contentType, body string
	}{
		{name: "中文搜索与标点", method: http.MethodGet, path: "/search?q=" + url.QueryEscape("北京 茶具 / 春季")},
		{name: "联系人表单", method: http.MethodPost, path: "/account/contact", contentType: "application/x-www-form-urlencoded",
			body: url.Values{"name": {"O'Connor"}, "department": {"Research & Development"}}.Encode()},
		{name: "JSON 订单", method: http.MethodPost, path: "/api/orders", contentType: "application/json",
			body: `{"product":"Mug","quantity":2,"note":"Gift wrap please"}`},
		{name: "多语言目录 JSON", method: http.MethodPost, path: "/api/catalog", contentType: "application/json",
			body: `{"items":[{"name":"北京茶具","description":"手工陶瓷杯，容量 250 mL"},{"name":"Café de São Paulo","description":"Garden catalog\nSeasonal products"}]}`},
		{name: "XML 属性", method: http.MethodPost, path: "/api/catalog", contentType: "application/xml",
			body: `<item id="42" color="blue"><name>Ceramic cup</name></item>`},
		{name: "表单文件上传", method: http.MethodPost, path: "/api/receipts", contentType: "multipart/form-data; boundary=TestReceipt",
			body: "--TestReceipt\r\nContent-Disposition: form-data; name=\"receipt\"; filename=\"order-100.txt\"\r\nContent-Type: text/plain\r\n\r\nReceipt for order 100\r\n--TestReceipt--\r\n"},
	} {
		for _, mode := range []string{"balanced", "strict"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				headers := http.Header{"Host": {"test.local"}, "User-Agent": {"Mozilla/5.0"}, "Accept": {"*/*"}}
				if tc.contentType != "" {
					headers.Set("Content-Type", tc.contentType)
					headers.Set("Content-Length", strconv.Itoa(len(tc.body)))
				}
				request := &RequestInfo{
					ClientIP: "192.0.2.10", ServerIP: "127.0.0.1", Method: tc.method, Proto: "HTTP/1.1",
					URL: tc.path, Headers: headers, Body: []byte(tc.body),
				}
				res := e.Detect(mode, nil, request)
				if unfiltered := plain.Detect(mode, nil, request); unfiltered != res {
					t.Errorf("prefilter changed the result: with=%+v without=%+v", res, unfiltered)
				}
				if res.Blocked {
					t.Errorf("normal request blocked by rule %d: %s", res.RuleID, res.Msg)
				}
			})
		}
	}
}

func TestExclusions(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("Host", "test.local")
	h.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
	h.Set("Accept", "text/html")
	mk := func(url string) *RequestInfo {
		return &RequestInfo{ClientIP: "1.2.3.4", ServerIP: "127.0.0.1", Method: "GET", URL: url, Proto: "HTTP/1.1", Headers: h}
	}
	sqli := "/product?id=1%20UNION%20SELECT%20username,password%20FROM%20users--"
	other := "/other?id=1%20UNION%20SELECT%20username,password%20FROM%20users--"
	if res := e.Detect("balanced", nil, mk(sqli)); !res.Blocked {
		t.Fatal("基线：SQLi 应被拦截")
	}
	rules := []int{942100, 942190, 942270, 942360}
	mkExcl := func(prefix, param string) []Exclusion {
		out := make([]Exclusion, len(rules))
		for i, id := range rules {
			out[i] = Exclusion{RuleID: id, URLPrefix: prefix, Param: param}
		}
		return out
	}
	cases := []struct {
		name   string
		excl   []Exclusion
		outURL string
	}{
		{"全局豁免", mkExcl("", ""), ""},
		{"URL前缀豁免", mkExcl("/product", ""), other},
		{"参数级豁免", mkExcl("", "id"), "/product?foo=1%20UNION%20SELECT%20username,password%20FROM%20users--"},
	}
	for _, c := range cases {
		if res := e.Detect("balanced", c.excl, mk(sqli)); res.Blocked {
			t.Errorf("%s: 豁免后仍拦截 rule=%d msg=%s", c.name, res.RuleID, res.Msg)
		}
		if c.outURL != "" {
			if res := e.Detect("balanced", c.excl, mk(c.outURL)); !res.Blocked {
				t.Errorf("%s: 豁免范围外的攻击仍应拦截", c.name)
			}
		}
	}
}
func TestStrictJSONArrayFieldExclusions(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id    int
		value string
	}{
		{932200, `"Children's books & games / office supplies"`},
		{942134, `"Confirm the size is < 24 cm and the weight is > 320 g."`},
		{941320, `"<p>Open Monday–Friday, 9 am to 5 pm.</p>"`},
	} {
		body := func(field string) []byte {
			return []byte(`{"items":[{"` + field + `":` + tc.value + `},{"` + field + `":` + tc.value + `}]}`)
		}
		req := &RequestInfo{ClientIP: "192.0.2.1", ServerIP: "127.0.0.1", Method: "POST", URL: "/api/editor?locale=en", Proto: "HTTP/1.1",
			Headers: http.Header{"Host": {"example.test"}, "Content-Type": {"application/json"}, "User-Agent": {"Mozilla/5.0"}, "Accept": {"application/json"}},
			Body:    body("content")}
		req.Headers.Set("Content-Length", strconv.Itoa(len(req.Body)))
		if got := e.Detect("strict", nil, req); !got.Blocked || got.RuleID != tc.id {
			t.Fatalf("fixture for rule %d did not reproduce the false positive: %+v", tc.id, got)
		}
		scope := []Exclusion{{RuleID: tc.id, URLPrefix: "/api/editor", Param: "json.items[].content"}}
		if tc.id == 941320 {
			// HTML markup in this field also triggers the SQL comparison heuristic.
			scope = append(scope, Exclusion{RuleID: 942134, URLPrefix: "/api/editor", Param: "json.items[].content"})
		}
		if err := e.PrepareExclusions("strict", scope, false); err != nil {
			t.Fatal(err)
		}
		if got := e.Detect("strict", scope, req); got.Blocked {
			t.Fatalf("scoped rule %d still blocks the fixture: %+v", tc.id, got)
		}
		req.Body = body("other")
		req.Headers.Set("Content-Length", strconv.Itoa(len(req.Body)))
		if got := e.Detect("strict", scope, req); !got.Blocked {
			t.Fatalf("rule %d exemption affected a different field", tc.id)
		}
		req.URL, req.Body = "/api/editor-other", body("content")
		req.Headers.Set("Content-Length", strconv.Itoa(len(req.Body)))
		if got := e.Detect("strict", scope, req); !got.Blocked {
			t.Fatalf("rule %d exemption affected a sibling route", tc.id)
		}
	}
}

func TestConfirmCodeInj(t *testing.T) {
	e, err := New()
	if err != nil {
		t.Fatal(err)
	}
	yes := []struct{ uri, body string }{
		{"/x", "<?php eval($_POST[cmd]);?>"},
		{"/x", "(#_memberAccess=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS)"},
	}
	for _, c := range yes {
		if !e.confirmCodeInj(c.uri, []byte(c.body)) {
			t.Fatalf("应确认代码注入: %q %q", c.uri, c.body)
		}
	}
	no := []struct{ uri, body string }{
		{"/list?page=2&sort=name", "quarterly revenue summary and meeting notes"},
		{"/", ""},
	}
	for _, c := range no {
		if e.confirmCodeInj(c.uri, []byte(c.body)) {
			t.Fatalf("不应确认代码注入: %q %q", c.uri, c.body)
		}
	}
}

func TestSoleDetectionRule(t *testing.T) {
	if got := soleDetectionRule(nil); got != 0 {
		t.Fatalf("空匹配应返回 0, got %d", got)
	}
}
