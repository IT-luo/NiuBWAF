package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	upgradeCandidateEnv      = "NIUBWAF_HOT_UPGRADE_CANDIDATE"
	upgradeReady        byte = 'R'
	upgradeActivate     byte = 'A'
	upgradeRetire       byte = 'D'
)

// An upgrade worker may initialize its listeners and HTTP servers immediately.
// Accept waits at the activation gate until the supervisor has received Ready.
type upgradeWorker struct {
	validate      func() error // candidate only, configured before Ready
	listeners     []*upgradeListener
	ready         *os.File
	control       *os.File
	scope         string
	relay         string
	active        chan struct{}
	retired       chan struct{}
	statusAddress string
	connections   atomic.Int64
}

func (w *upgradeWorker) Listener(index int) (net.Listener, error) {
	if index < 0 || index >= len(w.listeners) {
		return nil, fmt.Errorf("升级监听器索引无效: %d", index)
	}
	if w.listeners[index] == nil {
		return nil, nil
	}
	return w.listeners[index], nil
}

func (w *upgradeWorker) SessionScope() string    { return w.scope }
func (w *upgradeWorker) HubRelayAddress() string { return w.relay }
func (w *upgradeWorker) Retire() <-chan struct{} { return w.retired }

func (w *upgradeWorker) Ready() error {
	keepReady := false
	defer func() {
		if !keepReady {
			w.ready.Close()
		}
	}()
	if w.validate != nil {
		if err := w.validate(); err != nil {
			return fmt.Errorf("热升级就绪校验失败: %w", err)
		}
	}
	_, err := w.ready.Write([]byte{upgradeReady})
	if err != nil {
		return fmt.Errorf("通知热升级就绪失败: %w", err)
	}
	var cmd [1]byte
	if _, err := io.ReadFull(w.control, cmd[:]); err != nil || cmd[0] != upgradeActivate {
		return fmt.Errorf("工作进程就绪后未收到激活信号")
	}
	if w.validate != nil {
		if err := w.validate(); err != nil {
			return fmt.Errorf("热升级激活校验失败: %w", err)
		}
	}
	if _, err := w.ready.Write([]byte{upgradeActivate}); err != nil {
		return err
	}
	// A new supervisor keeps reading this pipe after the activation ACK.
	// An older supervisor doesn't advertise status and receives only the ACK.
	keepReady = w.statusAddress != ""
	close(w.active)
	go func() {
		// Retirement and supervisor EOF both stop new accepts.
		_, _ = io.ReadFull(w.control, cmd[:])
		close(w.retired)
	}()
	if keepReady {
		go w.reportRetiringConnections()
	}
	return nil
}

func (w *upgradeWorker) reportRetiringConnections() {
	<-w.retired
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		var sample [8]byte
		binary.BigEndian.PutUint64(sample[:], uint64(w.connections.Load()))
		if _, err := w.ready.Write(sample[:]); err != nil {
			return
		}
		<-ticker.C
	}
}

func (w *upgradeWorker) Close() {
	_ = w.ready.Close()
	_ = w.control.Close()
	for _, listener := range w.listeners {
		if listener != nil {
			_ = listener.Close()
		}
	}
}

type upgradeListener struct {
	net.Listener
	active      <-chan struct{}
	retired     <-chan struct{}
	closed      chan struct{}
	once        sync.Once
	connections *atomic.Int64
}

func (l *upgradeListener) Accept() (net.Conn, error) {
	select {
	case <-l.active:
	case <-l.retired:
		return nil, net.ErrClosed
	case <-l.closed:
		return nil, net.ErrClosed
	}
	select {
	case <-l.retired:
		return nil, net.ErrClosed
	default:
	}
	conn, err := l.Listener.Accept()
	if err != nil || l.connections == nil {
		return conn, err
	}
	l.connections.Add(1)
	return &upgradeConn{Conn: conn, connections: l.connections}, nil
}

type upgradeConn struct {
	net.Conn
	connections *atomic.Int64
	once        sync.Once
}

func (c *upgradeConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.connections.Add(-1) })
	return err
}

func (l *upgradeListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.closed)
		err = l.Listener.Close()
	})
	return err
}
