package geodata

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func signedMirror(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, ".json.sig") {
			handler.ServeHTTP(w, r)
			return
		}
		request := r.Clone(r.Context())
		request.URL.Path = strings.TrimSuffix(request.URL.Path, ".sig")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			w.WriteHeader(recorder.Code)
			return
		}
		_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString(ed25519.Sign(private, recorder.Body.Bytes())))
	}))
	t.Cleanup(server.Close)
	return server, base64.StdEncoding.EncodeToString(public)
}

func TestUpdateRequiresAnIndependentlyTrustedSignature(t *testing.T) {
	ctx := context.Background()
	const month = "2026-12"
	digest := strings.Repeat("a", 64)
	payload := `{"month":"2026-12","sha256":{"dbip-country-lite-2026-12.mmdb.gz":"` + digest +
		`","dbip-city-lite-2026-12.mmdb.gz":"` + digest + `","dbip-asn-lite-2026-12.mmdb.gz":"` + digest + `"}}`
	server, publicKey := signedMirror(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dbip.json" {
			_, _ = io.WriteString(w, payload)
			return
		}
		http.NotFound(w, r)
	})
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	untrusted, err := NewWithPublicKey(t.TempDir(), server.URL, base64.StdEncoding.EncodeToString(public))
	if err != nil {
		t.Fatal(err)
	}
	untrusted.client.Transport = server.Client().Transport
	if err := untrusted.Discover(ctx); err == nil {
		t.Fatal("a signature from a different key was accepted")
	}
	trusted, err := NewWithPublicKey(t.TempDir(), server.URL, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	trusted.client.Transport = server.Client().Transport
	if err := trusted.Discover(ctx); err != nil || trusted.Status().Latest != month {
		t.Fatalf("signed release was not discovered: %v", err)
	}
	unsigned, err := New(t.TempDir(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	unsigned.client.Transport = server.Client().Transport
	if err := unsigned.Discover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := unsigned.Check(ctx); !errors.Is(err, ErrUntrustedUpdate) {
		t.Fatalf("unsigned download = %v", err)
	}
}
