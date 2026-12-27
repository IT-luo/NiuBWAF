package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"niubwaf/internal/store"
)

type SiteDiagnostics struct {
	SiteMatch         string             `json:"site_match"`
	TrafficObservedAt *time.Time         `json:"traffic_observed_at,omitempty"`
	Ingress           *SiteIngressStatus `json:"ingress,omitempty"`
	OriginCount       int                `json:"origin_count"`
	Origins           []OriginDiagnostic `json:"origins"`
}

type OriginDiagnostic struct {
	URL        string     `json:"url"`
	TCP        string     `json:"tcp"`
	TLS        string     `json:"tls"`
	HTTP       string     `json:"http"`
	HTTPStatus int        `json:"http_status,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	DurationMS int64      `json:"duration_ms"`
	CheckedAt  *time.Time `json:"checked_at,omitempty"`
}

// DiagnoseSite checks a snapshot of the configured site's live routing entry.
// Only a caller explicitly requesting an origin check causes network activity.
func (p *Proxy) DiagnoseSite(ctx context.Context, config *store.Site, checkOrigins bool) SiteDiagnostics {
	result := SiteDiagnostics{SiteMatch: "not_loaded", Origins: []OriginDiagnostic{}}
	if !config.Enabled {
		result.SiteMatch = "disabled"
		return result
	}
	if p == nil {
		return result
	}
	site := p.ingressSite(config.ID, strings.ToLower(config.Domain))
	if site == nil || !site.Enabled || site.Upstream != config.Upstream {
		return result
	}
	result.SiteMatch = "loaded"
	result.Ingress = p.SiteIngressStatus(site.ID, site.Domain)
	result.TrafficObservedAt = p.SiteTrafficObservedAt(site.ID, site.Domain)
	result.OriginCount = len(site.targets)
	targets := site.targets[:min(result.OriginCount, 32)]
	for _, target := range targets {
		origin := OriginDiagnostic{URL: store.DisplayUpstreamURL(target.u), TCP: "not_run", TLS: "not_run", HTTP: "not_run"}
		if origin.URL == "" {
			origin.Reason = "invalid_configuration"
		} else if target.static != nil {
			origin.TCP, origin.TLS = "not_applicable", "not_applicable"
		} else if target.u.Scheme != "https" {
			origin.TLS = "not_applicable"
		}
		result.Origins = append(result.Origins, origin)
	}
	if checkOrigins {
		ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		var workers sync.WaitGroup
		next := make(chan int, len(targets))
		for i := range targets {
			next <- i
		}
		close(next)
		for range min(len(targets), 4) {
			workers.Go(func() {
				for i := range next {
					if result.Origins[i].Reason != "" {
						continue
					}
					if ctx.Err() != nil {
						result.Origins[i].Reason = "check_budget"
						continue
					}
					result.Origins[i].check(ctx, targets[i])
				}
			})
		}
		workers.Wait()
	}
	return result
}

func (result *OriginDiagnostic) check(ctx context.Context, target *upstreamTarget) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	started := time.Now()
	defer func() {
		checkedAt := time.Now().UTC()
		result.CheckedAt = &checkedAt
		result.DurationMS = time.Since(started).Milliseconds()
	}()

	if target.static != nil {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, result.URL+"/", nil)
		if err != nil {
			result.Reason = "invalid_configuration"
			return
		}
		resp, err := http.NewFileTransportFS(target.static).RoundTrip(req)
		if err != nil {
			result.HTTP, result.Reason = "failed", "no_http_response"
			return
		}
		resp.Body.Close()
		result.HTTP, result.HTTPStatus = "responded", resp.StatusCode
		return
	}

	// Follow the same scheme, address and Host selection as live proxy traffic.
	// Use a fixed root GET without query, credentials, redirects or response body.
	address := target.dialAddress
	if address == "" {
		address = target.u.Host
	}
	endpoint := url.URL{Scheme: target.u.Scheme, Host: address, Path: "/"}
	var tcpConnected atomic.Bool
	var tlsOutcome atomic.Pointer[string]
	transport := newUpstreamTransport(1)
	transport.DisableKeepAlives = true
	transport.MaxResponseHeaderBytes = 64 << 10
	transport.DialContext = func(_ context.Context, network, address string) (net.Conn, error) {
		conn, err := dialUpstream(ctx, network, address)
		if err == nil {
			tcpConnected.Store(true)
		}
		return conn, err
	}
	defer transport.CloseIdleConnections()
	trace := &httptrace.ClientTrace{TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
		outcome := "passed"
		if err != nil {
			outcome = originTLSError(err)
		}
		tlsOutcome.Store(&outcome)
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, endpoint.String(), nil)
	if err != nil {
		result.Reason = "invalid_configuration"
		return
	}
	req.Host = target.u.Host
	req.Header.Set("User-Agent", healthCheckUserAgent)
	resp, err := transport.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !tcpConnected.Load() {
		result.TCP = "failed"
		result.Reason = "connection_failed"
		var dns *net.DNSError
		if errors.As(err, &dns) {
			result.Reason = "origin_dns_failed"
		}
		if ctx.Err() != nil {
			result.Reason = "timeout"
		}
		return
	}
	result.TCP = "passed"
	if target.u.Scheme == "https" {
		if outcome := tlsOutcome.Load(); outcome != nil && *outcome == "passed" {
			result.TLS = "passed"
		} else {
			result.TLS = "failed"
			result.Reason = "tls_handshake_failed"
			if ctx.Err() != nil {
				result.Reason = "timeout"
			} else if outcome != nil {
				result.Reason = *outcome
			}
			return
		}
	}
	if err != nil {
		result.HTTP = "failed"
		result.Reason = "no_http_response"
		if ctx.Err() != nil {
			result.Reason = "timeout"
		}
		return
	}
	result.HTTP = "responded"
	result.HTTPStatus = resp.StatusCode
}

func originTLSError(err error) string {
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var certInvalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	switch {
	case errors.As(err, &authority):
		return "certificate_untrusted"
	case errors.As(err, &hostname):
		return "certificate_name_mismatch"
	case errors.As(err, &certInvalid) && certInvalid.Reason == x509.Expired:
		return "certificate_outside_validity"
	case errors.As(err, &verification):
		return "certificate_invalid"
	default:
		return "tls_handshake_failed"
	}
}
