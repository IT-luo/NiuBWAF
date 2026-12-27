package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/proxy"
	"niubwaf/internal/store"

	"golang.org/x/net/websocket"
)

type testServiceUpgrade struct {
	listener net.Listener
	retire   chan struct{}
}

func TestCheckListenPorts(t *testing.T) {
	const loopback = "127.0.0.1:0"
	reserve := func() net.Listener {
		t.Helper()
		listener, err := net.Listen("tcp", loopback)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		return listener
	}
	httpListener, tlsListener, adminListener := reserve(), reserve(), reserve()
	httpAddr, tlsAddr, adminAddr := httpListener.Addr().String(), tlsListener.Addr().String(), adminListener.Addr().String()
	_ = adminListener.Close()
	err := checkListenPorts(httpAddr, tlsAddr, adminAddr)
	if err == nil || !strings.Contains(err.Error(), "-proxy") || !strings.Contains(err.Error(), "-tls") || strings.Contains(err.Error(), "-admin") {
		t.Fatalf("expected both occupied addresses, got %v", err)
	}
	_ = httpListener.Close()
	_ = tlsListener.Close()
	if err := checkListenPorts(httpAddr, httpAddr, adminAddr); err == nil || !strings.Contains(err.Error(), "-tls") {
		t.Fatalf("expected overlapping listeners to be rejected, got %v", err)
	}
	if err := checkListenPorts(httpAddr, tlsAddr, adminAddr); err != nil {
		t.Fatalf("expected addresses to be released after preflight, got %v", err)
	}
}

func (u testServiceUpgrade) Listener(int) (net.Listener, error) { return u.listener, nil }
func (u testServiceUpgrade) Ready() error                       { return nil }
func (u testServiceUpgrade) Retire() <-chan struct{}            { return u.retire }

func TestHTTPManagementConnectionClosesOnRetirement(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	upgrade := testServiceUpgrade{listener: listener, retire: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ready, done := make(chan struct{}), make(chan error, 1)
	finishRetirement := make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/idle" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		fmt.Fprintln(w, "ready")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})}
	go func() {
		done <- runHTTPServices(ctx, []httpService{{name: "admin", server: server, maxConnections: 2, shutdownOnRetire: true}}, upgrade, func([]boundService) { close(ready) }, func() {
			select {
			case <-finishRetirement:
			case <-ctx.Done():
			}
		})
	}()
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("management server did not start")
	}
	idle, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	idle.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(idle, "GET /idle HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	idleReader := bufio.NewReader(idle)
	idleResponse, err := http.ReadResponse(idleReader, nil)
	if err != nil {
		t.Fatal(err)
	}
	idleResponse.Body.Close()
	if idleResponse.StatusCode != http.StatusNoContent || idleResponse.Close {
		t.Fatalf("expected an idle management keep-alive, got %d (close=%t)", idleResponse.StatusCode, idleResponse.Close)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	close(upgrade.retire)
	idle.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = idleReader.ReadByte()
	close(finishRetirement)
	if err != io.EOF {
		t.Fatalf("retirement did not close the idle management connection before cleanup: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("retirement did not close the management event stream")
	}
}

func TestHTTPServiceRetirementKeepsEstablishedConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "drain.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	worker := &proxy.Proxy{Ana: proxy.NewAnalytics(db, nil)}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	address := listener.Addr().String()
	upgrade := testServiceUpgrade{listener: listener, retire: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	emit := make(chan string, 1)
	handler := http.NewServeMux()
	handler.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintln(w, "data: connected")
		w.(http.Flusher).Flush()
		for {
			select {
			case value := <-emit:
				fmt.Fprintf(w, "data: %s\n", value)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	handler.Handle("/ws", websocket.Handler(func(conn *websocket.Conn) {
		for {
			var message string
			if err := websocket.Message.Receive(conn, &message); err != nil {
				return
			}
			if err := websocket.Message.Send(conn, message); err != nil {
				return
			}
		}
	}))
	handler.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		defer worker.Ana.Record(proxy.ReqStat{IP: "192.0.2.1", Status: http.StatusOK})
		fmt.Fprint(w, "ok")
	})
	active := make(chan struct{})
	retired := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		// All three slots are occupied when retirement begins.
		services := []httpService{{name: "test", server: &http.Server{Handler: handler}, maxConnections: 3}}
		err := runHTTPServices(ctx, services, upgrade, func([]boundService) { close(active) }, func() { close(retired) })
		flushErr := worker.FinishBackgroundJobs(ctx)
		db.Close()
		if err == nil {
			err = flushErr
		}
		done <- err
	}()
	select {
	case <-active:
	case <-ctx.Done():
		t.Fatal("worker never became ready")
	}

	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+address+"/events", nil)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	stream := bufio.NewReader(response.Body)
	assertEvent := func(want string) {
		line, err := stream.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "data: "+want {
			t.Fatalf("SSE got %q, %v, want %q", line, err, want)
		}
	}
	assertEvent("connected")
	ws, err := websocket.Dial("ws://"+address+"/ws", "", "http://"+address)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.SetDeadline(time.Now().Add(6 * time.Second))
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	httpReader := bufio.NewReader(conn)
	assertRequest := func() {
		if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", address); err != nil {
			t.Fatal(err)
		}
		result, err := http.ReadResponse(httpReader, nil)
		if err != nil {
			t.Fatal(err)
		}
		result.Body.Close()
		if result.StatusCode != http.StatusOK {
			t.Fatalf("unexpected response status: %d", result.StatusCode)
		}
	}
	assertRequest()

	close(upgrade.retire)
	select {
	case <-retired:
	case <-ctx.Done():
		t.Fatal("old worker did not retire")
	}
	if fresh, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		fresh.Close()
		t.Fatal("retired worker still accepts new TCP connections")
	}
	select {
	case err := <-done:
		t.Fatalf("worker exited with established connections: %v", err)
	default:
	}
	assertRequest()
	if err := websocket.Message.Send(ws, "after retirement"); err != nil {
		t.Fatal(err)
	}
	var echo string
	if err := websocket.Message.Receive(ws, &echo); err != nil || echo != "after retirement" {
		t.Fatalf("WebSocket got %q, %v", echo, err)
	}
	emit <- "after retirement"
	assertEvent("after retirement")
	conn.Close()
	ws.Close()
	response.Body.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("retired worker did not exit after connections drained")
	}
	reopened, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if totals := proxy.NewAnalytics(reopened, nil).Snapshot(2).Totals; totals.Req != 2 {
		t.Fatalf("post-drain disk checkpoint has %d requests, want 2", totals.Req)
	}
}
