package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpgradeConnectionReportsCountWhileRetiring(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	retired := make(chan struct{})
	worker := &upgradeWorker{retired: retired, ready: writer}
	server, client := net.Pipe()
	defer client.Close()
	conn := &upgradeConn{Conn: server, connections: &worker.connections}
	worker.connections.Add(1)
	close(retired)
	done := make(chan struct{})
	go func() {
		defer close(done)
		worker.reportRetiringConnections()
	}()
	var sample [8]byte
	if _, err := io.ReadFull(reader, sample[:]); err != nil || binary.BigEndian.Uint64(sample[:]) != 1 {
		t.Fatalf("open connection sample = %v, err = %v", sample, err)
	}
	var closes sync.WaitGroup
	for range 10 {
		closes.Go(func() { conn.Close() })
	}
	closes.Wait()
	if _, err := io.ReadFull(reader, sample[:]); err != nil || binary.BigEndian.Uint64(sample[:]) != 0 {
		t.Fatalf("closed connection sample = %v, err = %v", sample, err)
	}
	writer.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("connection reporter did not stop")
	}
}

func TestCandidateRevalidatesBeforeReadyAndActivation(t *testing.T) {
	for _, fail := range []int{1, 2, 0} {
		replies, ready, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		control, commands, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		w := &upgradeWorker{ready: ready, control: control, active: make(chan struct{}), retired: make(chan struct{})}
		t.Cleanup(w.Close)
		t.Cleanup(func() { replies.Close(); commands.Close() })
		checks := 0
		invalid := errors.New("invalid latest config")
		w.validate = func() error {
			checks++
			if checks == fail {
				return invalid
			}
			return nil
		}
		done := make(chan error, 1)
		go func() { done <- w.Ready() }()
		if fail != 1 {
			var signal [1]byte
			if _, err := io.ReadFull(replies, signal[:]); err != nil || signal[0] != upgradeReady {
				t.Fatalf("ready: %q %v", signal, err)
			}
			if _, err := commands.Write([]byte{upgradeActivate}); err != nil {
				t.Fatal(err)
			}
		}
		ack, err := io.ReadAll(replies)
		if err != nil {
			t.Fatal(err)
		}
		err = <-done
		if fail == 0 {
			if err != nil || checks != 2 || string(ack) != string(upgradeActivate) {
				t.Fatalf("activation: %q checks=%d err=%v", ack, checks, err)
			}
		} else if !errors.Is(err, invalid) || len(ack) != 0 {
			t.Fatalf("failed check %d: %q %v", fail, ack, err)
		}
		select {
		case <-w.active:
			if fail != 0 {
				t.Fatal("invalid candidate accepting")
			}
		default:
			if fail == 0 {
				t.Fatal("valid candidate not accepting")
			}
		}
	}
}

func TestUpgradeListenerPreservesAcceptedConnection(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	active, retired := make(chan struct{}), make(chan struct{})
	var open atomic.Int64
	listener := &upgradeListener{
		Listener: tcp, active: active, retired: retired, closed: make(chan struct{}),
		connections: &open,
	}
	defer listener.Close()

	type acceptResult struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, err := listener.Accept()
		accepted <- acceptResult{conn, err}
	}()
	client, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case result := <-accepted:
		if result.conn != nil {
			result.conn.Close()
		}
		t.Fatalf("upgraded listener accepted before activation: %v", result.err)
	case <-time.After(30 * time.Millisecond):
	}
	close(active)
	var server net.Conn
	select {
	case result := <-accepted:
		if result.err != nil {
			t.Fatal(result.err)
		}
		server = result.conn
	case <-time.After(2 * time.Second):
		t.Fatal("activated listener did not accept pending connection")
	}
	defer server.Close()
	if count := open.Load(); count != 1 {
		t.Fatalf("open accepted connections = %d", count)
	}

	close(retired)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if conn, err := listener.Accept(); err == nil {
		conn.Close()
		t.Fatal("retired listener accepted a new connection")
	}
	if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Write([]byte("still open")); err != nil {
		t.Fatal(err)
	}
	want := "still open"
	reply := make([]byte, len(want))
	if _, err := io.ReadFull(client, reply); err != nil || string(reply) != want {
		t.Fatalf("retirement interrupted the accepted connection: reply=%q err=%v", reply, err)
	}
}
