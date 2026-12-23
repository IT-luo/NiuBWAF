package torfeed

import (
	"fmt"
	"net/netip"
	"strings"
)

const OfficialURL = "https://check.torproject.org/torbulkexitlist"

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
