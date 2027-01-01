// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// shortListener fails its first accepts as a listener of a process without
// descriptors does.
type shortListener struct {
	net.Listener
	errs []error
	n    atomic.Int32
}

func (l *shortListener) Accept() (net.Conn, error) {
	if n := int(l.n.Add(1)); n <= len(l.errs) {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept", l.errs[n-1])}
	}
	return l.Listener.Accept()
}

// A server that is out of descriptors for a moment serves on; one whose
// listener failed ends.
func TestServeOutlivesAShortageOfDescriptors(t *testing.T) {
	serve := func(errs ...error) (*Server, chan error) {
		s, err := New()
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ep, err := implicit.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close(); _ = ep.Close() })
		if err := s.UseListeners(&shortListener{Listener: l, errs: errs}, nil, ep); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- s.Serve() }()
		return s, done
	}
	s, done := serve(syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM)
	dialPeer(t, s).register()
	select {
	case err := <-done:
		t.Fatalf("Serve ended: %v", err)
	default:
	}
	_, done = serve(syscall.EINVAL)
	select {
	case err := <-done:
		if !errors.Is(err, syscall.EINVAL) {
			t.Errorf("Serve = %v, want the listener's error", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("Serve goes on with a listener that failed")
	}
}

type tapConn struct {
	*net.UDPConn
	got chan int
}

func (c *tapConn) WriteToUDPAddrPort(b []byte, a netip.AddrPort) (int, error) {
	if a.Addr().IsMulticast() {
		if m, err := implicit.Decode(b); err == nil {
			select {
			case c.got <- len(m.Payload):
			default:
			}
		}
		return len(b), nil
	}
	return c.UDPConn.WriteToUDPAddrPort(b, a)
}

// A Class 0 multicast production has no sequence count, and is not shared
// with Class 1 connections.
func TestClass0Multicast(t *testing.T) {
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tap := &tapConn{UDPConn: uc, got: make(chan int, 1)}
	ep := testenv.Must(implicit.ListenConn(tap))
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	addAssemblies(t, s)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UseListeners(l, nil, ep); err != nil {
		t.Fatal(err)
	}
	run(t, s)
	t.Cleanup(func() { _ = ep.Close() })
	p := dialPeer(t, s)
	p.register()
	fo := fwdOpen(0, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
	fo.TOParams.Type = cip.ConnectionMulticast
	p.mustOpen(fo)
	select {
	case n := <-tap.got:
		if n != asmSize {
			t.Errorf("payloads of %d octets on a Class 0 connection of %d", n, asmSize)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing multicast")
	}
	other := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmInputOnly, asmIn))
	other.Serial++
	other.OTParams.Size = 2
	other.TOParams.Type = cip.ConnectionMulticast
	if r, _ := p.open(other); connStatus(r) != cip.ConnStatusInconsistentProduceFormat {
		t.Errorf("Class 1 on a Class 0 production: %+v", r)
	}
}

type hangConn struct {
	*net.UDPConn
	hang atomic.Bool
	rel  chan struct{}
}

func (c *hangConn) WriteToUDPAddrPort(b []byte, a netip.AddrPort) (int, error) {
	if c.hang.Load() {
		<-c.rel
	}
	return c.UDPConn.WriteToUDPAddrPort(b, a)
}

// Shutdown keeps its bound with a shared endpoint whose Conn hangs, however
// many connections the server has on it.
func TestShutdownBoundedOnASharedEndpoint(t *testing.T) {
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	hc := &hangConn{UDPConn: uc, rel: make(chan struct{})}
	ep := testenv.Must(implicit.ListenConn(hc, implicit.WithCloseTimeout(2*time.Second)))
	s, err := New(WithCloseTimeout(200 * time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	addAssemblies(t, s)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UseListeners(l, nil, ep); err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	p := dialPeer(t, s)
	p.register()
	sock := newIOSocket(t)
	const n = 4
	for range n {
		fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmInputOnly, asmIn))
		fo.OTParams.Size = 2
		p.mustOpen(fo, sock.sockaddrTO())
	}
	hc.hang.Store(true)
	time.Sleep(100 * time.Millisecond) // every connection produces once
	start := time.Now()
	_ = s.Shutdown(context.Background())
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Shutdown took %v, bound 200 ms", d)
	}
	if c := ep.Connections(); c != 0 {
		t.Errorf("%d connections left on the endpoint", c)
	}
	if a := ep.Abandoned(); a != n {
		t.Errorf("the endpoint abandoned %d goroutines, want %d", a, n)
	}
	close(hc.rel)
	_ = ep.Close()
}

// Shutdown keeps its bound with TLS sessions whose peers read nothing: the
// close_notify of each would wait for 5 s.
func TestShutdownBoundedWithStalledTLSPeers(t *testing.T) {
	cert := selfSigned(t)
	s := startServer(t, apart(), WithCloseTimeout(time.Second), WithTLS(&tls.Config{Certificates: []tls.Certificate{cert}}))
	for range 3 {
		raw, err := net.Dial("tcp4", s.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		p := &peer{t: t, c: tls.Client(raw, &tls.Config{InsecureSkipVerify: true})}
		p.register() // and reads nothing more
	}
	s.mu.Lock()
	var srv []net.Conn
	for ss := range s.conns {
		srv = append(srv, ss.conn.(*tls.Conn).NetConn())
	}
	s.mu.Unlock()
	junk := make([]byte, 64<<10)
	for _, c := range srv {
		for {
			_ = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			if _, err := c.Write(junk); err != nil {
				break
			}
		}
	}
	start := time.Now()
	if err := s.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown = %v: a stalled peer is no abandoned application code", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Shutdown took %v, bound 1 s", d)
	}
}

// A Class 3 connection whose timer fired while a request came in goes on.
func TestClass3TimerLooksAtTheLastRequest(t *testing.T) {
	s := startIOServer(t)
	p := dialPeer(t, s)
	p.register()
	fo := fwdOpen(3, cip.TriggerApplication, cip.ObjectPath(cip.ClassMessageRouter, 1))
	p.mustOpen(fo)
	s.cm.mu.Lock()
	ec := s.cm.conns[fo.Triad].(*explicitConn)
	s.cm.mu.Unlock()
	s.cm.timedOut(ec) // the timer fired; the opening is recent
	if len(s.Connections()) != 1 {
		t.Fatal("removed although it was used just now")
	}
	ec.mu.Lock()
	ec.last = time.Now().Add(-ec.timeout)
	ec.mu.Unlock()
	s.cm.timedOut(ec)
	if len(s.Connections()) != 0 {
		t.Error("kept past its timeout")
	}
}

// An I/O connection that owns an output is asked for in one step with the
// write: no Set_Attribute_Single overwrites its data.
func TestOwnedOutputIsNotSet(t *testing.T) {
	s := startIOServer(t)
	a := s.Assembly(asmOut)
	called := false
	a.OnWrite(func([]byte, bool) { called = true })
	a.mu.Lock()
	a.owner = &ioConn{}
	a.mu.Unlock()
	if stored, _ := a.writeFree(make([]byte, asmSize)); stored || called {
		t.Errorf("stored %v, OnWrite called %v", stored, called)
	}
	a.mu.Lock()
	a.owner = nil
	a.mu.Unlock()
	if stored, ok := a.writeFree(make([]byte, asmSize)); !stored || !ok || !called {
		t.Errorf("free: stored %v, ok %v, OnWrite called %v", stored, ok, called)
	}
}

// A read deadline the application left on its UDP socket does not keep the
// server's goroutine spinning.
func TestUDPReadErrorsPause(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	s.pause(20 * time.Millisecond)
	if d := time.Since(start); d < 20*time.Millisecond {
		t.Errorf("pause of %v", d)
	}
	_ = s.Close()
	start = time.Now()
	s.pause(time.Minute)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("a closed server paused for %v", d)
	}
}
