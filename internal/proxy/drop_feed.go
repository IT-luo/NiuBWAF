package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"
)

const dropSource = "Spamhaus DROP"

type dropSnapshot struct {
	ranges  map[netip.Prefix]bool
	updated time.Time
}

type DROPFeed struct {
	intelRefresh
	snapshot  atomic.Pointer[dropSnapshot]
	nextEvent atomic.Int64
}

type DROPMatch struct {
	Source  string    `json:"source"`
	Prefix  string    `json:"prefix"`
	Updated time.Time `json:"updated"`
}

func (f *DROPFeed) Start(ctx context.Context) {
	f.startLoop(ctx, "intel.spamhaus_drop", 2*time.Hour, f.refresh)
}

func readDROPRanges(r io.Reader, bits int, dst map[netip.Prefix]bool) error {
	const maxBytes = 4 << 20
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	scanner := bufio.NewScanner(limited)
	count := 0
	for scanner.Scan() {
		var row struct {
			CIDR      string `json:"cidr"`
			Timestamp int64  `json:"timestamp"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &row); err != nil {
			return err
		}
		if row.CIDR == "" && row.Timestamp > 0 {
			continue
		}
		prefix, err := netip.ParsePrefix(row.CIDR)
		if err != nil || prefix.Addr().BitLen() != bits || prefix.Bits() == 0 {
			return fmt.Errorf("invalid DROP network prefix")
		}
		dst[prefix.Masked()] = true
		count++
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if limited.N == 0 || count == 0 {
		return fmt.Errorf("DROP response empty or too large")
	}
	return nil
}

func (f *DROPFeed) refresh() {
	if !f.begin() {
		return
	}
	defer f.writer.Unlock()
	f.task.Begin()
	err := f.download()
	f.task.End(f.context(), err)
}

func (f *DROPFeed) download() error {
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	next := &dropSnapshot{ranges: make(map[netip.Prefix]bool)}
	for _, src := range []struct {
		file string
		bits int
	}{{"drop_v4.json", 32}, {"drop_v6.json", 128}} {
		resp, err := getIntelResponse(f.context(), client, "https://www.spamhaus.org/drop/"+src.file)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return fmt.Errorf("fetch Spamhaus %s: HTTP %d", src.file, resp.StatusCode)
		}
		err = readDROPRanges(resp.Body, src.bits, next.ranges)
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("parse Spamhaus %s: %w", src.file, err)
		}
	}
	next.updated = time.Now()
	f.snapshot.Store(next)
	return nil
}

func (f *DROPFeed) Match(ip string) *DROPMatch {
	if f == nil {
		return nil
	}
	snapshot := f.snapshot.Load()
	if snapshot == nil {
		return nil
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return nil
	}
	addr = addr.Unmap()
	for n := addr.BitLen(); n > 0; n-- {
		prefix := netip.PrefixFrom(addr, n).Masked()
		if snapshot.ranges[prefix] {
			return &DROPMatch{dropSource, prefix.String(), snapshot.updated}
		}
	}
	return nil
}

func (p *Proxy) ExternalBlocklistStatus() map[string]any {
	if p != nil && p.DROP != nil {
		if snapshot := p.DROP.snapshot.Load(); snapshot != nil {
			return map[string]any{"source": dropSource, "available": true, "updated": snapshot.updated, "ranges": len(snapshot.ranges)}
		}
	}
	return map[string]any{"source": dropSource, "available": false}
}

func (p *Proxy) ExternalBlocklistMatch(ip string) *DROPMatch {
	if p == nil {
		return nil
	}
	return p.DROP.Match(ip)
}

func (p *Proxy) emitDROP(ip, domain, requestID, action string, status int) {
	if p.DROP == nil || p.Hub == nil {
		return
	}
	now := time.Now()
	next := p.DROP.nextEvent.Load()
	if now.UnixNano() < next {
		return
	}
	hit := p.DROP.Match(ip)
	if hit == nil || !p.DROP.nextEvent.CompareAndSwap(next, now.Add(50*time.Millisecond).UnixNano()) {
		return
	}
	p.Hub.Broadcast(map[string]any{"type": "external_intel", "ts": now.Format(time.RFC3339), "ip": ip, "domain": domain, "req_id": requestID, "action": action, "status": status, "external_intel": hit})
}
