package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type serviceUpdateProofKey struct{}

// The SCM Running state only confirms that a process started. Probe the
// console and each enabled proxy listener on the local machine before the
// replacement is allowed to mark itself ready.
func verifyProgramListeners(ctx context.Context, services []boundService) error {
	// The bound local socket is the target, including on installations using
	// automatically generated certificates. No proxy or redirect is used.
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	for i, service := range services {
		host, port, err := net.SplitHostPort(service.listener.Addr().String())
		if err != nil {
			return err
		}
		if host == "" || host == "0.0.0.0" {
			host = "127.0.0.1"
		}
		if host == "::" {
			host = "::1"
		}
		if host != "localhost" && net.ParseIP(strings.SplitN(host, "%", 2)[0]) == nil {
			return errors.New("update probe requires a local listener address")
		}
		scheme := "http"
		if service.useTLS {
			scheme = "https"
		}
		path, want := "/", http.StatusNotFound
		if i == 0 {
			want = http.StatusOK
			if host == "localhost" || net.ParseIP(host).IsLoopback() {
				path = "/_niubwaf/health"
			}
		}
		address := url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port), Path: path}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
		if err != nil {
			return err
		}
		if i > 0 {
			req.Host = "update-probe.invalid"
		}
		response, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("%s probe: %w", service.name, err)
		}
		_ = response.Body.Close()
		if response.StatusCode != want {
			return fmt.Errorf("%s probe returned HTTP %d", service.name, response.StatusCode)
		}
	}
	return nil
}

func withProgramHealth(next http.Handler, version string, ping func(context.Context) error, atRetiringLimit func(context.Context) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_niubwaf/health" {
			next.ServeHTTP(w, r)
			return
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || !net.ParseIP(host).IsLoopback() || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if ping(ctx) != nil {
			http.Error(w, "program not ready", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("X-NiuBWAF-Worker-PID", strconv.Itoa(os.Getpid()))
		if atRetiringLimit != nil && atRetiringLimit(ctx) {
			w.Header().Set("X-NiuBWAF-Retiring-Limit-Reached", "true")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, version)
	})
}
