package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"niubwaf/internal/store"
)

func TestSiteAliasesShareOriginAndSiteRules(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin-Host", r.Header.Get("X-Forwarded-Host"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	p, st := newShadowTestProxy(t, origin.URL)
	site := &store.Site{Name: "app", Domain: "app.test", DomainAliases: "www.app.test", Upstream: origin.URL, Enabled: true}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: site.Domains(),
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	site.CertPEM = string(certPEM)
	site.KeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err := p.EditRuntime(func(edit *store.RuntimeEdit) error { return edit.CreateSite(site) }); err != nil {
		t.Fatal(err)
	}
	if err := p.EditRuntime(func(edit *store.RuntimeEdit) error {
		return edit.CreateRule(&store.CustomRule{SiteID: site.ID, Name: "block private", Enabled: true,
			Conditions: `[{"field":"path","op":"eq","value":"/private"}]`, Action: "block"})
	}); err != nil {
		t.Fatal(err)
	}
	https := httptest.NewUnstartedServer(p)
	https.TLS = p.TLSConfig()
	https.StartTLS()
	defer https.Close()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("could not load test certificate")
	}
	for _, host := range []string{"app.test", "www.app.test"} {
		conn, err := tls.Dial("tcp", https.Listener.Addr().String(), &tls.Config{
			RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12,
		})
		if err != nil {
			t.Fatalf("TLS handshake for %s: %v", host, err)
		}
		conn.Close()
		for path, status := range map[string]int{"/": http.StatusNoContent, "/private": http.StatusForbidden} {
			w := httptest.NewRecorder()
			p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://"+host+path, nil))
			if w.Code != status {
				t.Errorf("%s%s: got %d, want %d", host, path, w.Code, status)
			}
			if path == "/" && w.Header().Get("X-Origin-Host") != host {
				t.Errorf("upstream Host: got %q, want %q", w.Header().Get("X-Origin-Host"), host)
			}
		}
	}
	conflict := &store.Site{Name: "duplicate", Domain: "www.app.test", Upstream: origin.URL, Enabled: true}
	if err := p.EditRuntime(func(edit *store.RuntimeEdit) error { return edit.CreateSite(conflict) }); err == nil {
		t.Fatal("allowed a primary domain already used as an alias")
	}
	sites, err := st.ListSites()
	if err != nil || len(sites) != 1 || sites[0].DomainAliases != "www.app.test" {
		t.Fatalf("unexpected saved sites after conflict: %+v, %v", sites, err)
	}
}
