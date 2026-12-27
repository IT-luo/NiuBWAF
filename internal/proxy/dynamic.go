package proxy

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"

	"niubwaf/internal/store"
)

// dynRuleID 动态防护日志规则号，避开 CRS/语义/自定义规则号段
const (
	dynRuleID     = 100300
	dynTokenTTL   = 2 * time.Minute
	dynNonceLimit = 8192 // 每个站点独立计数
	dynIPLimit    = 32
	dynPageTokens = 4
)

type dynNonce struct {
	ip     string
	expiry int64
}

type dynNoncePool struct {
	nonces    map[string]dynNonce
	ipCount   map[string]int
	lastClean int64
}

// dynBodyRe 从请求体提取动态令牌：兼容 urlencoded / multipart / JSON 三种承载形式
var dynBodyRe = regexp.MustCompile(`niub_dyn_token["'\s:=]+(\d{1,20}\.[0-9a-f]{48}\.[0-9a-f]{64})`)

func isStateChanging(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// dynSign 与 captcha 签名做域分隔（"dyn|" 前缀），令牌与验证 cookie 不可互相复用。
func (p *Proxy) dynSign(ip string, siteID int64, expiry int64, nonce string) string {
	mac := hmac.New(sha256.New, p.dynSecret)
	fmt.Fprintf(mac, "dyn|%s|%d|%d|%s", ip, siteID, expiry, nonce)
	return hex.EncodeToString(mac.Sum(nil))
}

func (pool *dynNoncePool) remove(nonce string, entry dynNonce) {
	delete(pool.nonces, nonce)
	if pool.ipCount[entry.ip] <= 1 {
		delete(pool.ipCount, entry.ip)
	} else {
		pool.ipCount[entry.ip]--
	}
}

func (pool *dynNoncePool) clean(now int64) {
	if pool.lastClean == now {
		return
	}
	pool.lastClean = now
	for nonce, entry := range pool.nonces {
		if entry.expiry <= now {
			pool.remove(nonce, entry)
		}
	}
}

func (p *Proxy) pruneDynPools(sites map[string]*cachedSite) {
	p.dynMu.Lock()
	defer p.dynMu.Unlock()
	active := make(map[int64]bool, len(sites))
	for _, site := range sites {
		active[site.ID] = site.Enabled && (site.DynamicMode == "observe" || site.DynamicMode == "block")
	}
	for id := range p.dynPools {
		if !active[id] {
			delete(p.dynPools, id)
		}
	}
}

func (p *Proxy) issueDynToken(ip string, siteID int64) string {
	issuedAt := time.Now()
	now := issuedAt.Unix()
	expiry := issuedAt.Add(dynTokenTTL).Unix()

	p.dynMu.Lock()
	defer p.dynMu.Unlock()
	if p.dynPools == nil {
		p.dynPools = map[int64]*dynNoncePool{}
	}
	pool := p.dynPools[siteID]
	if pool == nil {
		pool = &dynNoncePool{nonces: map[string]dynNonce{}, ipCount: map[string]int{}}
		p.dynPools[siteID] = pool
	}
	pool.clean(now)
	if len(pool.nonces) >= dynNonceLimit || pool.ipCount[ip] >= dynIPLimit {
		return ""
	}
	nonce := store.RandToken()
	pool.nonces[nonce] = dynNonce{ip: ip, expiry: expiry}
	pool.ipCount[ip]++
	return fmt.Sprintf("%d.%s.%s", expiry, nonce, p.dynSign(ip, siteID, expiry, nonce))
}

// consumeDynTokenValue 校验签名、IP/站点/有效期及服务端 nonce，并在同一锁内原子消费。
func (p *Proxy) consumeDynTokenValue(token, ip string, siteID int64) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[1]) != 48 || len(parts[2]) != sha256.Size*2 {
		return false
	}
	expiry, err := strconv.ParseInt(parts[0], 10, 64)
	now := time.Now().Unix()
	if err != nil || now >= expiry {
		return false
	}
	if !hmac.Equal([]byte(parts[2]), []byte(p.dynSign(ip, siteID, expiry, parts[1]))) {
		return false
	}

	p.dynMu.Lock()
	defer p.dynMu.Unlock()
	pool := p.dynPools[siteID]
	if pool == nil {
		return false
	}
	entry, ok := pool.nonces[parts[1]]
	if !ok {
		return false
	}
	if entry.expiry <= now {
		pool.remove(parts[1], entry)
		return false
	}
	if entry.ip != ip || entry.expiry != expiry {
		return false
	}
	pool.remove(parts[1], entry)
	return true
}

const dynamicTokenHeader = "X-NiuB-Dyn-Token"

// consumeDynToken 优先取请求头，其次扫描请求体隐藏字段。
func (p *Proxy) consumeDynToken(r *http.Request, body []byte, ip string, siteID int64) bool {
	return p.consumeRequestToken(r, body, nil, ip, siteID)
}

func (p *Proxy) consumeRequestToken(r *http.Request, body []byte, upload *io.SectionReader, ip string, siteID int64) bool {
	if t := r.Header.Get(dynamicTokenHeader); t != "" && p.consumeDynTokenValue(t, ip, siteID) {
		return true
	}
	if upload != nil {
		loc := dynBodyRe.FindReaderSubmatchIndex(bufio.NewReader(upload))
		if loc == nil {
			return false
		}
		value := make([]byte, loc[3]-loc[2])
		_, err := upload.ReadAt(value, int64(loc[2]))
		return err == nil && p.consumeDynTokenValue(string(value), ip, siteID)
	}
	if m := dynBodyRe.FindSubmatch(body); m != nil {
		return p.consumeDynTokenValue(string(m[1]), ip, siteID)
	}
	return false
}

// injectDynamic 在 HTML 响应 </body> 前植入混淆脚本，向后续写操作自动附带动态令牌
func (p *Proxy) injectDynamic(body []byte, contentType, ip string, siteID int64) []byte {
	token := p.issueDynToken(ip, siteID)
	if token == "" {
		return body
	}
	tokens := []string{token}
	for len(tokens) < dynPageTokens {
		next := p.issueDynToken(ip, siteID)
		if next == "" {
			break
		}
		tokens = append(tokens, next)
	}
	script := dynScript(strings.Join(tokens, ","))
	enc, name, _ := charset.DetermineEncoding(body, contentType)
	width, offset := 1, 0
	if name == "utf-16le" || name == "utf-16be" {
		width = 2
		if name == "utf-16be" {
			offset = 1
		}
		var err error
		script, err = enc.NewEncoder().Bytes(script)
		if err != nil {
			return body
		}
	}
	idx := closingBodyOffset(body, width, offset)
	if idx == len(body) {
		if idx%width != 0 {
			return body
		}
		return append(body, script...)
	}
	out := make([]byte, 0, len(body)+len(script))
	out = append(out, body[:idx]...)
	out = append(out, script...)
	out = append(out, body[idx:]...)
	return out
}

// Tokenize markup so template strings inside script elements are skipped.
func closingBodyOffset(body []byte, width, offset int) int {
	markup := body
	if width == 2 {
		markup = make([]byte, len(body)/2)
		for i := range markup {
			pos := i * 2
			markup[i] = ' '
			if body[pos+1-offset] == 0 {
				markup[i] = body[pos+offset]
			}
		}
	}
	tokenizer := html.NewTokenizer(bytes.NewReader(markup))
	pos := 0
	for {
		kind := tokenizer.Next()
		start := pos
		pos += len(tokenizer.Raw())
		if kind == html.ErrorToken {
			return len(body)
		}
		if kind == html.EndTagToken {
			name, _ := tokenizer.TagName()
			if bytes.Equal(name, []byte("body")) {
				return start * width
			}
		}
	}
}

// dynScript 复用 captcha 的字符码数组混淆，正则爬虫拿不到明文令牌与算法。
// 静态 JS 的字符码在 init 预计算，每请求仅编码令牌，避免重复编码 ~2KB 脚本。
func dynScript(token string) []byte {
	vn := fmt.Sprintf("_0x%x", rand.Int63())
	inner := fmt.Sprintf("var %s=[%s,%s,%s];var %s=String.fromCharCode.apply(null,%s);(0,eval)(%s);",
		vn, dynPrefixCSV, csvCodes(token), dynSuffixCSV, vn+"s", vn, vn+"s")
	return []byte("<script>" + inner + "</script>")
}

func csvCodes(s string) string {
	codes := make([]string, len(s))
	for i := range s {
		codes[i] = strconv.Itoa(int(s[i]))
	}
	return strings.Join(codes, ",")
}

var dynPrefixCSV, dynSuffixCSV string

func init() {
	i := strings.Index(dynCoreJS, "%s")
	dynPrefixCSV = csvCodes(dynCoreJS[:i])
	dynSuffixCSV = csvCodes(dynCoreJS[i+2:])
}

// dynCoreJS 仅加固写操作（fetch/XHR/表单），不改写既有字段，最大限度避免误伤正常站点。
// 令牌仅附带到同源请求，杜绝跨站泄露；IIFE 包裹使顶层 return 合法。
const dynCoreJS = `(function(){if(window.__niubDyn)return;window.__niubDyn=1;
var T='%s'.split(',');
function take(){return T.shift()||'';}
function add(n){if(n&&T.indexOf(n)<0)T.push(n);}
function writes(m){return m==='POST'||m==='PUT'||m==='PATCH'||m==='DELETE';}
function so(u){try{var s=typeof u==='string'?u:(u&&u.url)||'';if(!s)return false;if(s.charAt(0)==='/'&&s.charAt(1)!=='/')return true;return new URL(s,location.href).origin===location.origin;}catch(e){return false;}}
function at(f,b){try{if(!f)return;var i=f.querySelector('input[data-niub-dynamic]');var m=(b&&b.getAttribute('formmethod'))||f.method;var u=(b&&b.getAttribute('formaction'))||f.action;if(!m||m.toUpperCase()!=='POST'||!so(u)){if(i)i.remove();return;}if(!i){i=document.createElement('input');i.type='hidden';i.name='niub_dyn_token';i.setAttribute('data-niub-dynamic','');f.appendChild(i);}i.value=take();}catch(e){}}
document.addEventListener('submit',function(e){at(e.target,e.submitter);},true);
var os=HTMLFormElement.prototype.submit;HTMLFormElement.prototype.submit=function(){at(this);return os.apply(this,arguments);};
function nt(r){try{if(so(r.url))add(r.headers.get('X-NiuB-Dyn-Token'));}catch(e){}return r;}
var of=window.fetch;if(of)window.fetch=function(u,o){o=o||{};try{var m=(o.method||(u&&u.method)||'GET').toUpperCase();if(writes(m)&&so(u)){var h=new Headers(o.headers||(u&&u.headers)||{});var t=take();if(t){h.set('X-NiuB-Dyn-Token',t);o=Object.assign({},o,{headers:h});}}}catch(e){}return of.call(this,u,o).then(nt);};
var oo=XMLHttpRequest.prototype.open,osend=XMLHttpRequest.prototype.send;
XMLHttpRequest.prototype.open=function(m,u){this.__m=(m||'GET').toUpperCase();this.__u=u;return oo.apply(this,arguments);};
XMLHttpRequest.prototype.send=function(b){try{var x=this;if(!x.__nl){x.__nl=1;x.addEventListener('load',function(){try{if(so(x.responseURL))add(x.getResponseHeader('X-NiuB-Dyn-Token'));}catch(e){}});}if(writes(this.__m)&&so(this.__u)){var t=take();if(t)this.setRequestHeader('X-NiuB-Dyn-Token',t);}}catch(e){}return osend.call(this,b);};

})();`
