package torfeed

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const OfficialURL = "https://check.torproject.org/torbulkexitlist"

const SnapshotHeader = "# snapshot-at: "

// SnapshotTime reads the publisher's timestamp from the first line. Legacy
// lists remain usable without asserting when they were produced.
func SnapshotTime(body string) time.Time {
	line, _, _ := strings.Cut(body, "\n")
	value, ok := strings.CutPrefix(strings.TrimSpace(line), SnapshotHeader)
	if !ok {
		return time.Time{}
	}
	stamp, err := time.Parse(time.RFC3339, value)
	if err != nil || stamp.After(time.Now().Add(5*time.Minute)) {
		return time.Time{}
	}
	return stamp.UTC()
}

// Parse accepts a complete plain-text exit list. A malformed row invalidates
// the whole response so an error page or partial export cannot replace it.
func Parse(body string) (map[string]bool, error) {
	ips := make(map[string]bool)
	for i, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ip, err := netip.ParseAddr(line)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("invalid Tor exit address on line %d", i+1)
		}
		ips[ip.Unmap().String()] = true
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("Tor exit list is empty")
	}
	return ips, nil
}
