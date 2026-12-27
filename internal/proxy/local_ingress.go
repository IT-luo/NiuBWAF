package proxy

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

func localIngressClient(listener string) *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			// Keep the configured site domain for HTTP Host and TLS validation.
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, listener)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func requestLocalIngress(ctx context.Context, client *http.Client, target, token string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set(ingressVerificationHeader, token)
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
	return resp.StatusCode, nil
}

func (p *Proxy) RunLocalIngressVerification(ctx context.Context, siteID int64, domain string, options IngressVerificationOptions) (*SiteIngressStatus, error) {
	initial, err := p.runLocalIngress(ctx, siteID, domain, options, nil)
	if err != nil || initial.Pass == nil || initial.Pass.Reason != "https_redirect" {
		return initial, err
	}
	options.Scheme = "https"
	return p.runLocalIngress(ctx, siteID, domain, options, initial.Pass)
}

func (p *Proxy) runLocalIngress(ctx context.Context, siteID int64, domain string, options IngressVerificationOptions, redirect *IngressProbeResult) (*SiteIngressStatus, error) {
	listener := p.HTTPAddr
	if options.Scheme == "https" {
		listener = p.HTTPSAddr
	}
	host, rawPort, err := net.SplitHostPort(listener)
	port, portErr := strconv.Atoi(rawPort)
	if err != nil || portErr != nil || port < 1 || port > 65535 {
		return nil, errors.New("当前协议未配置可用的 WAF 监听端口")
	}
	switch host {
	case "", "0.0.0.0", "localhost":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	if net.ParseIP(host) == nil {
		return nil, errors.New("内网验收需要 WAF 监听本机 IP 地址")
	}
	options.Port = port
	started, err := p.StartIngressVerification(siteID, domain, options)
	if err != nil {
		return nil, err
	}
	client := localIngressClient(net.JoinHostPort(host, rawPort))
	defer client.CloseIdleConnections()
	for _, step := range []struct {
		token string
		block bool
	}{{started.PassToken, false}, {started.BlockToken, true}} {
		code, requestErr := requestLocalIngress(ctx, client, started.Status.EntryURL, step.token)
		p.ingress.mu.Lock()
		session := p.ingress.sessions[siteID]
		if session == nil || !session.status.CreatedAt.Equal(started.Status.CreatedAt) {
			p.ingress.mu.Unlock()
			return nil, errors.New("本次验收已被新的验证替换")
		}
		slot := &session.status.Pass
		done, claimed := session.passDone, session.passToken == [sha256.Size]byte{}
		if step.block {
			slot = &session.status.Block
			done, claimed = session.blockDone, session.blockToken == [sha256.Size]byte{}
		}
		if claimed && *slot == nil {
			p.ingress.mu.Unlock()
			// Headers can arrive before the proxy records completion of a streamed response.
			timer := time.NewTimer(time.Second)
			select {
			case <-done:
			case <-timer.C:
			case <-ctx.Done():
			}
			timer.Stop()
			p.ingress.mu.Lock()
			if p.ingress.sessions[siteID] != session {
				p.ingress.mu.Unlock()
				return nil, errors.New("本次验收已被新的验证替换")
			}
		}
		if *slot == nil {
			failure := &IngressProbeResult{ObservedAt: time.Now().UTC(), Status: code, Reason: "local_probe_not_observed"}
			if requestErr != nil {
				failure.Reason = "local_request_failed"
				failure.Error = requestErr.Error()
			}
			*slot = failure
		}
		session.status.HTTPRedirect = redirect
		p.ingress.mu.Unlock()
	}
	status := p.SiteIngressStatus(siteID, domain)
	if status == nil || !status.CreatedAt.Equal(started.Status.CreatedAt) {
		return nil, errors.New("验收期间站点或验证记录已变更")
	}
	return status, nil
}
