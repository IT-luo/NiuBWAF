package proxy

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// ip2region xdb 纯 Go 读取器：全文件内存缓存 + 向量索引二分，零依赖
// 兼容 v2（段索引 start|end|ptr u32|len u16）与 v3（start|end|len u16|ptr u32，仅 IPv4 库）
const (
	xdbHeaderLen = 256
	xdbVecIdxLen = 256 * 256 * 8
	xdbSegLen    = 14
	maxXDBSize   = 100 << 20
)

type xdbSearcher struct {
	buff      []byte
	v3        bool
	lenPtr    int // 段索引内 dataLen 字段偏移（v2=12, v3=8）
	ptrOff    int // 段索引内 dataPtr 字段偏移（v2=8, v3=10）
	path      string
	modTime   time.Time
	gitDigest string
}

func loadXDB(path string) (*xdbSearcher, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(file, maxXDBSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) < xdbHeaderLen+xdbVecIdxLen+xdbSegLen {
		return nil, fmt.Errorf("xdb 文件过短: %d 字节", len(b))
	}
	if len(b) > maxXDBSize {
		return nil, fmt.Errorf("xdb 文件超出大小上限")
	}
	x := &xdbSearcher{buff: b, path: path, modTime: info.ModTime()}
	switch v := binary.LittleEndian.Uint16(b[0:2]); v {
	case 2:
		x.lenPtr, x.ptrOff = 12, 8
	case 3:
		if ipver := binary.LittleEndian.Uint16(b[16:18]); ipver != 4 {
			return nil, fmt.Errorf("仅支持 IPv4 xdb 库, 当前 IPVersion=%d", ipver)
		}
		x.v3 = true
		x.lenPtr, x.ptrOff = 8, 10
	default:
		return nil, fmt.Errorf("不支持的 xdb 版本: %d", v)
	}
	// GitHub identifies this file by its Git blob digest.
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(x.buff))
	h.Write(x.buff)
	x.gitDigest = fmt.Sprintf("%x", h.Sum(nil))

	return x, nil
}

func (x *xdbSearcher) validateIndex() error {
	start := int(binary.LittleEndian.Uint32(x.buff[8:12]))
	end := int(binary.LittleEndian.Uint32(x.buff[12:16]))
	if start < xdbHeaderLen+xdbVecIdxLen || end < start || end > len(x.buff)-xdbSegLen ||
		(end-start)%xdbSegLen != 0 {
		return fmt.Errorf("xdb 段索引范围无效")
	}
	for i := xdbHeaderLen; i < xdbHeaderLen+xdbVecIdxLen; i += 8 {
		first := int(binary.LittleEndian.Uint32(x.buff[i : i+4]))
		last := int(binary.LittleEndian.Uint32(x.buff[i+4 : i+8]))
		if first == 0 || last == 0 {
			continue
		}
		// The final IPv4 vector in published files can end one segment past
		// the last index record.
		if first < start || first > end || last < first || last > end+xdbSegLen ||
			(first-start)%xdbSegLen != 0 || (last-start)%xdbSegLen != 0 {
			return fmt.Errorf("xdb 向量索引范围无效")
		}
	}
	for i := start; i <= end; i += xdbSegLen {
		size := int(binary.LittleEndian.Uint16(x.buff[i+x.lenPtr : i+x.lenPtr+2]))
		ptr := int(binary.LittleEndian.Uint32(x.buff[i+x.ptrOff : i+x.ptrOff+4]))
		if size != 0 && (ptr < xdbHeaderLen+xdbVecIdxLen || ptr > len(x.buff)-size) {
			return fmt.Errorf("xdb 地域记录指针无效")
		}
	}
	return nil
}

type xdbRegion struct {
	Country  string
	Province string
	City     string
	ISP      string
	ISO      string
}

// 区域串格式：v2 = 国家|区域|省份|城市|ISP；v3 = 国家|省份|城市|ISP|ISO 国家码，空字段为 "0"
func parseXDBRegion(s string, v3 bool) xdbRegion {
	p := strings.Split(s, "|")
	get := func(i int) string {
		if i < len(p) && p[i] != "0" {
			return p[i]
		}
		return ""
	}
	r := xdbRegion{Country: get(0)}
	if v3 {
		r.Province, r.City, r.ISP, r.ISO = get(1), get(2), get(3), get(4)
	} else {
		r.Province, r.City, r.ISP = get(2), get(3), get(4)
	}
	return r
}

func (x *xdbSearcher) lookup(ip string) (xdbRegion, bool) {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil || x == nil {
		return xdbRegion{}, false
	}
	target := binary.BigEndian.Uint32(v4)
	off := xdbHeaderLen + (int(v4[0])*256+int(v4[1]))*8
	startPtr := binary.LittleEndian.Uint32(x.buff[off : off+4])
	endPtr := binary.LittleEndian.Uint32(x.buff[off+4 : off+8])
	if startPtr < xdbHeaderLen+xdbVecIdxLen || endPtr < startPtr || uint64(endPtr) > uint64(len(x.buff)) {
		return xdbRegion{}, false
	}
	if uint64(endPtr)+xdbSegLen > uint64(len(x.buff)) {
		if endPtr-startPtr < xdbSegLen {
			return xdbRegion{}, false
		}
		endPtr -= xdbSegLen
	}
	lo, hi := 0, int(endPtr-startPtr)/xdbSegLen
	for lo <= hi {
		mid := (lo + hi) / 2
		p := int(startPtr) + mid*xdbSegLen
		sip := binary.LittleEndian.Uint32(x.buff[p : p+4])
		eip := binary.LittleEndian.Uint32(x.buff[p+4 : p+8])
		if target < sip {
			hi = mid - 1
			continue
		}
		if target > eip {
			lo = mid + 1
			continue
		}
		dlen := int(binary.LittleEndian.Uint16(x.buff[p+x.lenPtr : p+x.lenPtr+2]))
		dptr := binary.LittleEndian.Uint32(x.buff[p+x.ptrOff : p+x.ptrOff+4])
		if dlen == 0 || uint64(dptr)+uint64(dlen) > uint64(len(x.buff)) {
			return xdbRegion{}, false
		}
		return parseXDBRegion(string(x.buff[dptr:int(dptr)+dlen]), x.v3), true
	}
	return xdbRegion{}, false
}
