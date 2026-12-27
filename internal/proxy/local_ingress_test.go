package proxy

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestLocalIngressRequestUsesListenerAndDoesNotFollowRedirect(t *testing.T) {
	var receivedHost, receivedToken string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHost = r.Host
		receivedToken = r.Header.Get(ingressVerificationHeader)
		http.Redirect(w, r, "http://unreachable.invalid/", http.StatusFound)
	}))
	defer server.Close()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := localIngressClient(server.Listener.Addr().String())
	defer client.CloseIdleConnections()
	status, err := requestLocalIngress(context.Background(), client, "http://site.invalid:"+port+"/health", "probe")
	if err != nil || status != http.StatusFound || receivedHost != "site.invalid:"+port || receivedToken != "probe" {
		t.Fatalf("status=%d host=%q token=%q err=%v", status, receivedHost, receivedToken, err)
	}
}

func TestLocalIngressVerificationRunsBothChecks(t *testing.T) {
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer origin.Close()
	p, st := newShadowTestProxy(t, origin.URL)
	site := addShadowTestSite(t, st, "site.invalid", origin.URL)
	p.Reload()
	listener := httptest.NewServer(p)
	defer listener.Close()
	p.HTTPAddr = listener.Listener.Addr().String()
	result, err := p.RunLocalIngressVerification(context.Background(), site.ID, site.Domain, IngressVerificationOptions{
		Scheme: "http", Port: 1, Path: "/health", Source: "local",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Verified || result.Pass == nil || result.Pass.OriginStatus != http.StatusNotFound ||
		result.Block == nil || !result.Block.Matched || calls.Load() != 1 {
		t.Fatalf("unexpected results: %+v, origin requests: %d", result, calls.Load())
	}
}

func TestLocalIngressFollowsConfiguredHTTPSRedirectWithTLSValidation(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request reached origin despite invalid TLS")
	}))
	defer origin.Close()
	p, st := newShadowTestProxy(t, origin.URL)
	site := addShadowTestSite(t, st, "site.invalid", origin.URL)
	site.HTTPRedirect = true
	if _, err := st.UpdateSite(site, false); err != nil {
		t.Fatal(err)
	}
	p.Reload()
	plain := httptest.NewServer(p)
	defer plain.Close()
	secure := httptest.NewTLSServer(p)
	defer secure.Close()
	p.HTTPAddr = plain.Listener.Addr().String()
	p.HTTPSAddr = secure.Listener.Addr().String()
	result, err := p.RunLocalIngressVerification(context.Background(), site.ID, site.Domain, IngressVerificationOptions{
		Scheme: "http", Path: "/health", Source: "local",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.HTTPRedirect == nil || result.HTTPRedirect.Status != http.StatusMovedPermanently ||
		result.Pass == nil || result.Pass.Reason != "local_request_failed" || result.Verified {
		t.Fatalf("expected observed redirect and separate TLS failure, got %+v", result)
	}
}
