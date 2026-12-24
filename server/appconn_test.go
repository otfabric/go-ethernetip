// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// gate holds the methods of an application's listener or connection that
// block: each signals entered with its name, then waits for release,
// whatever closes meanwhile.
type gate struct {
	block    map[string]bool // read-only once the server serves
	entered  chan string
	release  chan struct{}
	released sync.Once
}

func newGate(block ...string) *gate {
	g := &gate{block: map[string]bool{}, entered: make(chan string, 16), release: make(chan struct{})}
	for _, m := range block {
		g.block[m] = true
	}
	return g
}

// hold blocks the method m when the gate blocks it, and reports whether
// it did.
func (g *gate) hold(m string) bool {
	if !g.block[m] {
		return false
	}
	g.entered <- m
	<-g.release
	return true
}

func (g *gate) open() { g.released.Do(func() { close(g.release) }) }

// await waits until the method m entered the gate.
func (g *gate) await(t *testing.T, m string) {
	t.Helper()
	select {
	case got := <-g.entered:
		if got != m {
			t.Fatalf("%s entered the gate, want %s", got, m)
		}
	case <-time.After(boundWait):
		t.Fatalf("%s was not called", m)
	}
}

// gateListener is an application's listener whose Close, and whose
// connections' methods, the gate may hold. addr, when set, is what its
// connections report as their remote address.
type gateListener struct {
	net.Listener
	g    *gate
	addr net.Addr
}

func (l *gateListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &gateConn{Conn: c, g: l.g, addr: l.addr}, nil
}

func (l *gateListener) Close() error {
	l.g.hold("listener Close")
	return l.Listener.Close()
}

// gateConn is a connection whose Read, Write, Close and RemoteAddr the gate
// may hold; a held Read or Write fails once released, ignoring any Close.
type gateConn struct {
	net.Conn
	g    *gate
	addr net.Addr
}

func (c *gateConn) Read(b []byte) (int, error) {
	if c.g.hold("Read") {
		return 0, net.ErrClosed
	}
	return c.Conn.Read(b)
}

func (c *gateConn) Write(b []byte) (int, error) {
	if c.g.hold("Write") {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func (c *gateConn) Close() error {
	c.g.hold("Close")
	return c.Conn.Close()
}

func (c *gateConn) RemoteAddr() net.Addr {
	c.g.hold("RemoteAddr")
	if c.addr != nil {
		return c.addr
	}
	return c.Conn.RemoteAddr()
}

// customAddr is an address of the application's own type.
type customAddr struct{}

func (customAddr) Network() string { return "custom" }
func (customAddr) String() string  { return "custom peer" }

// appListenerServer serves l, an application's listener on tl, with the
// options opts, until the end of the test, after the gate opened.
func appListenerServer(t *testing.T, l *gateListener, opts ...Option) *Server {
	t.Helper()
	s, err := New(append([]Option{WithCloseTimeout(closeBound)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := implicit.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ep.Close() })
	if err := s.UseListeners(l, nil, ep); err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- s.Serve() }()
	t.Cleanup(func() {
		_ = s.Close()
		select {
		case err := <-served:
			if !errors.Is(err, ethernetip.ErrClosed) {
				t.Errorf("Serve = %v, want ErrClosed", err)
			}
		case <-time.After(testenv.LeakWait):
			t.Error("Serve did not return after Close")
		}
	})
	t.Cleanup(l.g.open)
	return s
}

// appListener returns an application's listener on loopback held by g.
func appListener(t *testing.T, g *gate) *gateListener {
	t.Helper()
	tl, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &gateListener{Listener: tl, g: g}
}

// dialRaw connects to s and returns the connection, closed at the end of
// the test.
func dialRaw(t *testing.T, s *Server) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp4", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestApplicationConnectionBounded (C1, C11): the methods of an
// application's listener (UseListeners) and of the connections it accepts
// run inside the server's accounting, never on Close's caller: Close
// returns within its bound while one of them ignores it, and counts the
// goroutines it abandoned; once the methods return, no goroutine is left.
func TestApplicationConnectionBounded(t *testing.T) {
	listServices, err := encap.Packet{Header: encap.Header{Command: encap.CommandListServices}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// answered connects to s and waits for the answer to a request.
	answered := func(t *testing.T, s *Server) {
		c := dialRaw(t, s)
		if _, err := c.Write(listServices); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(boundWait))
		if _, _, err := encap.ReadPacket(c, nil, 0); err != nil {
			t.Fatalf("no reply: %v", err)
		}
	}
	for _, tc := range []struct {
		method string
		// abandoned is the count once Close returned; late the count
		// once the gate opened.
		abandoned, late uint64
		setup           func(t *testing.T, s *Server)
	}{
		// The session goroutine, in Read.
		{"Read", 1, 1, func(t *testing.T, s *Server) { dialRaw(t, s) }},
		// The session goroutine, in Write of its reply.
		{"Write", 1, 1, func(t *testing.T, s *Server) {
			c := dialRaw(t, s)
			if _, err := c.Write(listServices); err != nil {
				t.Fatal(err)
			}
		}},
		// The goroutine of the connection's Close, and the session
		// goroutine in a Read that only Close would end.
		{"Close", 2, 2, answered},
		// The goroutine of the listener's Close, and Serve's goroutine in
		// an Accept that only Close would end (it accepted one connection
		// before).
		{"listener Close", 2, 2, answered},
		// The connection's goroutine, in RemoteAddr; once it returns, the
		// connection is closed after Close returned, and counted.
		{"RemoteAddr", 1, 2, func(t *testing.T, s *Server) { dialRaw(t, s) }},
	} {
		t.Run(tc.method, func(t *testing.T) {
			g := newGate(tc.method)
			s := appListenerServer(t, appListener(t, g))
			tc.setup(t, s)
			if tc.method != "Close" && tc.method != "listener Close" {
				g.await(t, tc.method)
			}
			var err error
			if !returnsWithin(boundWait, func() { err = s.Shutdown(context.Background()) }) {
				t.Fatalf("Close has not returned after %v (WithCloseTimeout %v) while the application's %s ignores it; Abandoned=%d",
					boundWait, closeBound, tc.method, s.Abandoned())
			}
			if tc.method == "Close" || tc.method == "listener Close" {
				g.await(t, tc.method)
			}
			if n := s.Abandoned(); n != tc.abandoned || !errors.Is(err, ethernetip.ErrClosed) {
				t.Fatalf("Shutdown = %v, Abandoned = %d while the application's %s blocks, want ErrClosed and %d", err, n, tc.method, tc.abandoned)
			}
			g.open()
			testenv.NoGoroutine(t, "server.(*")
			if n, r := s.Abandoned(), s.AbandonedRunning(); n != tc.late || r != 0 {
				t.Fatalf("Abandoned = %d, AbandonedRunning = %d once the %s returned, want %d and 0", n, r, tc.method, tc.late)
			}
		})
	}
}

// TestApplicationConnectionServed: a connection of an application's
// listener is served through the accounting: its remote address, of the
// application's own type, is reported as its network and text; a method
// that does not return normally ends the connection; Close abandons
// nothing.
func TestApplicationConnectionServed(t *testing.T) {
	opened := make(chan net.Addr, 1)
	l := appListener(t, newGate())
	l.addr = customAddr{}
	s := appListenerServer(t, l, WithSecurityEvents(func(e SecurityEvent) {
		if e.Kind == EventConnectionOpened {
			opened <- e.Peer.Remote
		}
	}))
	p := dialPeer(t, s)
	p.register()
	p.roundTrip(encap.CommandListServices, 0, nil)
	select {
	case a := <-opened:
		if _, ok := a.(customAddr); ok || a.Network() != "custom" || a.String() != "custom peer" {
			t.Fatalf("remote address %T %q %q, want a copy of the custom address", a, a.Network(), a.String())
		}
	case <-time.After(boundWait):
		t.Fatal("the connection was not reported")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	p.expectClosed()
	if n := s.Abandoned(); n != 0 {
		t.Fatalf("Abandoned = %d", n)
	}
}

// TestAcceptedWhileClosing: a connection of an application's listener
// whose RemoteAddr returns after Close began, within Close's bound, takes
// no place, is not served and is closed; nothing is abandoned.
func TestAcceptedWhileClosing(t *testing.T) {
	g := newGate("RemoteAddr")
	s := appListenerServer(t, appListener(t, g), WithCloseTimeout(time.Minute))
	c := dialRaw(t, s)
	g.await(t, "RemoteAddr")
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	waitFor(t, "Close to begin", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.closed
	})
	g.open()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(boundWait):
		t.Fatal("Close has not returned")
	}
	if n, conns, sources := s.Abandoned(), s.tcpConns(), len(s.bySource); n != 0 || conns != 0 || sources != 0 {
		t.Fatalf("Abandoned %d, %d connections, %d sources held", n, conns, sources)
	}
	_ = c.SetReadDeadline(time.Now().Add(boundWait))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		t.Fatalf("the connection was not closed: %v", err)
	}
}

// isTimeout reports whether err is a timeout.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// panicConn is a connection whose Read or Write panics.
type panicConn struct {
	net.Conn
	method string
}

func (c *panicConn) Read(b []byte) (int, error) {
	if c.method == "Read" {
		panic("Read")
	}
	return c.Conn.Read(b)
}

func (c *panicConn) Write(b []byte) (int, error) {
	if c.method == "Write" {
		panic("Write")
	}
	return c.Conn.Write(b)
}

// panicListener accepts panicConns.
type panicListener struct {
	net.Listener
	method string
}

func (l *panicListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &panicConn{Conn: c, method: l.method}, nil
}

// TestApplicationConnectionPanics (C10): a Read or Write of an
// application's connection that panics ends that connection, its failure
// logged, and the server goes on.
func TestApplicationConnectionPanics(t *testing.T) {
	for _, method := range []string{"Read", "Write"} {
		t.Run(method, func(t *testing.T) {
			log := &recLogger{}
			s, err := New(WithLogger(log))
			if err != nil {
				t.Fatal(err)
			}
			ep, err := implicit.Listen("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ep.Close() })
			tl, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.UseListeners(&panicListener{Listener: tl, method: method}, nil, ep); err != nil {
				t.Fatal(err)
			}
			go func() { _ = s.Serve() }()
			t.Cleanup(func() { _ = s.Close() })
			p := dialPeer(t, s)
			p.send(encap.CommandListServices, 0, nil)
			p.expectClosed()
			if !log.waitLine("callback=net.Conn." + method + " (UseListeners)") {
				t.Fatalf("the failure of %s is not logged", method)
			}
		})
	}
}
