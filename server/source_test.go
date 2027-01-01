// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
)

// fromListener is a TCP listener on loopback whose connections report the
// remote addresses queued by the test, one for each in turn, so that a
// test connects from any source.
type fromListener struct {
	net.Listener
	remotes chan net.Addr
}

func (l *fromListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	select {
	case a := <-l.remotes:
		return fromConn{Conn: c, remote: a}, nil
	default:
		return c, nil
	}
}

type fromConn struct {
	net.Conn
	remote net.Addr
}

func (c fromConn) RemoteAddr() net.Addr { return c.remote }

// noIPAddr is a remote address without an IP address, as an application's
// listener may report.
type noIPAddr string

func (a noIPAddr) Network() string { return "pipe" }
func (a noIPAddr) String() string  { return string(a) }

// startFrom starts a server with opts on a fromListener.
func startFrom(t *testing.T, opts ...Option) (*Server, *fromListener) {
	t.Helper()
	s, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ep, err := implicit.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ep.Close() })
	l := &fromListener{Listener: ln, remotes: make(chan net.Addr, 1)}
	if err := s.UseListeners(l, nil, ep); err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve() }()
	t.Cleanup(func() { _ = s.Close() })
	return s, l
}

// dial connects to s from the IP address from, or from the address a
// without an IP address when from does not parse as one.
func (l *fromListener) dial(t *testing.T, s *Server, from string) *peer {
	t.Helper()
	var a net.Addr = noIPAddr(from)
	if ip, err := netip.ParseAddr(from); err == nil {
		a = net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 50000))
	}
	l.remotes <- a
	return dialPeer(t, s)
}

// served fails t unless the server serves p.
func served(t *testing.T, p *peer, what string) {
	t.Helper()
	if r := p.roundTrip(encap.CommandListServices, 0, nil); r.Status != encap.StatusSuccess {
		t.Fatalf("%s: ListServices status %s", what, r.Status)
	}
}

// registerStatus sends a RegisterSession and returns the answer's status.
func registerStatus(p *peer) encap.Status {
	p.t.Helper()
	r := p.roundTrip(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode())
	if r.Status == encap.StatusSuccess {
		p.handle = r.Session
	}
	return r.Status
}

func TestSourceOf(t *testing.T) {
	tcp := func(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }
	pfx := netip.MustParsePrefix
	for _, tc := range []struct {
		a    net.Addr
		want netip.Prefix
	}{
		{tcp("192.0.2.7:44818"), pfx("192.0.2.7/32")},
		{tcp("[::ffff:192.0.2.7]:1"), pfx("192.0.2.7/32")},
		{tcp("[2001:db8:1:2:3:4:5:6]:1"), pfx("2001:db8:1:2::/64")},
		{tcp("[fe80::1%en0]:1"), pfx("fe80::/64")},
		{net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2001:db8::1]:2222")), pfx("2001:db8::/64")},
		{noIPAddr("app"), netip.Prefix{}},
		{nil, netip.Prefix{}},
	} {
		if got := sourceOf(tc.a); got != tc.want {
			t.Errorf("sourceOf(%v) = %v, want %v", tc.a, got, tc.want)
		}
	}
}

// TestSourceShares: the shares one source has of the server's pools,
// from the limits and the options that set them.
func TestSourceShares(t *testing.T) {
	for _, tc := range []struct {
		opts               []Option
		sessions, tcp, cip int
	}{
		{nil, 8, 18, 16},
		{[]Option{WithMaxSessions(1), WithMaxConnections(2)}, 1, 2, 1},
		{[]Option{WithMaxSessions(4)}, 1, 3, 16},
		{[]Option{WithMaxSessions(4), WithMaxSessionsPerSource(3)}, 3, 4, 16},
		{[]Option{WithMaxSessions(1000)}, 125, 252, 16},
		{[]Option{WithMaxConnections(1), WithMaxConnectionsPerOriginator(1)}, 8, 18, 1},
		{[]Option{WithMaxConnections(16), WithMaxConnectionsPerOriginator(0)}, 8, 18, 2},
		{[]Option{WithMaxConnections(16), WithMaxConnectionsPerOriginator(15)}, 8, 18, 15},
	} {
		s, err := New(tc.opts...)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.shares; got.sessions != tc.sessions || got.tcp != tc.tcp || got.cip != tc.cip {
			t.Errorf("shares %+v, want %d sessions, %d TCP, %d CIP (of %d, %d, %d)", got, tc.sessions, tc.tcp, tc.cip,
				s.opts.maxSessions, s.maxTCPConns(), s.opts.maxConnections)
		}
		if tcpTotal := s.maxTCPConns(); s.shares.tcp >= tcpTotal || s.shares.tcp <= s.shares.sessions {
			t.Errorf("TCP share %d of %d, %d sessions", s.shares.tcp, tcpTotal, s.shares.sessions)
		}
	}
}

// TestSourceShareOptions: a share at or above its pool's total is
// refused, unless the total is 1.
func TestSourceShareOptions(t *testing.T) {
	for _, tc := range []struct {
		opts []Option
		ok   bool
	}{
		{[]Option{WithMaxSessionsPerSource(0)}, false},
		{[]Option{WithMaxSessionsPerSource(-1)}, false},
		{[]Option{WithMaxSessions(4), WithMaxSessionsPerSource(4)}, false},
		{[]Option{WithMaxSessions(4), WithMaxSessionsPerSource(5)}, false},
		{[]Option{WithMaxSessions(4), WithMaxSessionsPerSource(3)}, true},
		{[]Option{WithMaxSessions(1), WithMaxSessionsPerSource(1)}, true},
		{[]Option{WithMaxSessions(1), WithMaxSessionsPerSource(2)}, false},
		{[]Option{WithMaxConnections(4), WithMaxConnectionsPerOriginator(4)}, false},
		{[]Option{WithMaxConnections(4), WithMaxConnectionsPerOriginator(5)}, false},
		{[]Option{WithMaxConnections(4), WithMaxConnectionsPerOriginator(3)}, true},
		{[]Option{WithMaxConnections(1), WithMaxConnectionsPerOriginator(1)}, true},
		{[]Option{WithMaxConnections(1), WithMaxConnectionsPerOriginator(2)}, false},
		{[]Option{WithMaxConnectionsPerOriginator(128)}, false},
		{[]Option{WithMaxConnectionsPerOriginator(-1)}, false},
	} {
		_, err := New(tc.opts...)
		if tc.ok != (err == nil) || err != nil && !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("New(%d options): %v, want success %v", len(tc.opts), err, tc.ok)
		}
	}
}

// TestTCPShareIPv4: one IPv4 source holds its share of the TCP
// connections, sending nothing; its next connection, also as an
// IPv4-mapped IPv6 address, is closed at accept and reported, while
// another source is served, and a connection closed makes room again.
func TestTCPShareIPv4(t *testing.T) {
	ev := &recEvents{}
	s, l := startFrom(t, WithMaxSessions(1), WithInactivityTimeout(0), WithSecurityEvents(ev.add))
	if s.maxTCPConns() != 18 || s.shares.tcp != 2 {
		t.Fatalf("%d TCP connections, a source's share %d", s.maxTCPConns(), s.shares.tcp)
	}
	a := []*peer{l.dial(t, s, "192.0.2.1"), l.dial(t, s, "192.0.2.1")}
	waitFor(t, "connections", func() bool { return s.tcpConns() == 2 })
	l.dial(t, s, "192.0.2.1").expectClosed()
	l.dial(t, s, "::ffff:192.0.2.1").expectClosed()
	served(t, l.dial(t, s, "192.0.2.2"), "another source")
	waitFor(t, "reports", func() bool {
		n := uint64(0)
		for _, e := range ev.of(EventConnectionRefused) {
			if e.Limit == LimitTCPConnectionsPerSource {
				n += e.Count
			}
		}
		return n == 2
	})
	_ = a[0].c.Close()
	waitFor(t, "connection released", func() bool { return s.tcpConns() == 2 })
	served(t, l.dial(t, s, "192.0.2.1"), "the source after a close")
	served(t, a[1], "the source's connection")
}

// TestTCPShareIPv6: the addresses of one IPv6 /64 are one source.
func TestTCPShareIPv6(t *testing.T) {
	s, l := startFrom(t, WithMaxSessions(1), WithInactivityTimeout(0))
	l.dial(t, s, "2001:db8:1:2::1")
	l.dial(t, s, "2001:db8:1:2:ffff::9")
	waitFor(t, "connections", func() bool { return s.tcpConns() == 2 })
	l.dial(t, s, "2001:db8:1:2::77").expectClosed()
	served(t, l.dial(t, s, "2001:db8:1:3::1"), "another /64")
}

// TestTCPShareWithoutIP: the connections whose remote address has no IP
// address share one source's share, and take none of another's.
func TestTCPShareWithoutIP(t *testing.T) {
	s, l := startFrom(t, WithMaxSessions(1), WithInactivityTimeout(0))
	l.dial(t, s, "app-1")
	l.dial(t, s, "app-2")
	waitFor(t, "connections", func() bool { return s.tcpConns() == 2 })
	l.dial(t, s, "app-3").expectClosed()
	served(t, l.dial(t, s, "192.0.2.1"), "a source with an address")
}

// TestTCPShareFromAccept: a connection holds its place from accept,
// whatever it does: one waiting for the Authorizer, one that sent nothing
// and one with a registered session; the next is closed at accept,
// before the Authorizer is asked.
func TestTCPShareFromAccept(t *testing.T) {
	entered, release := make(chan struct{}, 4), make(chan struct{})
	var hold, asked atomic.Bool
	var admitted atomic.Int32
	auth := func(_ context.Context, op Operation) error {
		if op.Kind != OpConnection || remoteIP(op.Peer.Remote) != netip.MustParseAddr("192.0.2.1") {
			return nil
		}
		if hold.Load() {
			asked.Store(true)
			entered <- struct{}{}
			<-release
		} else {
			admitted.Add(1)
		}
		return nil
	}
	s, l := startFrom(t, WithMaxSessions(4), WithInactivityTimeout(0), WithAuthorizer(auth))
	defer close(release)
	if s.shares.tcp != 3 {
		t.Fatalf("a source's TCP share %d", s.shares.tcp)
	}
	reg := l.dial(t, s, "192.0.2.1")
	reg.register()
	l.dial(t, s, "192.0.2.1")
	// Without this the Authorizer may be asked about the second connection
	// only when it holds, and about the third after asked is reset.
	waitFor(t, "the first two connections admitted", func() bool { return admitted.Load() == 2 })
	hold.Store(true)
	l.dial(t, s, "192.0.2.1")
	<-entered
	waitFor(t, "connections", func() bool { return s.tcpConns() == 3 })
	asked.Store(false)
	l.dial(t, s, "192.0.2.1").expectClosed()
	if asked.Load() {
		t.Error("the Authorizer was asked about a connection beyond the share")
	}
	served(t, l.dial(t, s, "192.0.2.2"), "another source")
}

// TestSessionShare: one source registers its share of the sessions; its
// next RegisterSession is answered as a full table is and reported,
// another source registers, and a session that ends makes room again.
func TestSessionShare(t *testing.T) {
	ev := &recEvents{}
	s, l := startFrom(t, WithMaxSessions(4), WithSecurityEvents(ev.add))
	first := l.dial(t, s, "192.0.2.1")
	first.register()
	over := l.dial(t, s, "192.0.2.1")
	if st := registerStatus(over); st != encap.StatusInsufficientMemory {
		t.Fatalf("a second session of the source: %s", st)
	}
	if n := s.Sessions(); n != 1 {
		t.Fatalf("%d sessions after the refusal, want the source's 1", n)
	}
	waitFor(t, "the report", func() bool {
		e := ev.of(EventLimit)
		return len(e) == 1 && e[0].Limit == LimitSessionsPerSource && e[0].EncapStatus == encap.StatusInsufficientMemory
	})
	l.dial(t, s, "192.0.2.2").register()
	_ = first.c.Close()
	waitFor(t, "session released", func() bool { return s.Sessions() == 1 })
	if st := registerStatus(over); st != encap.StatusSuccess {
		t.Fatalf("the source after its session ended: %s", st)
	}
}

// TestSessionShareOption: WithMaxSessionsPerSource sets the share; with
// one session in all, the one source that has it holds the server's.
func TestSessionShareOption(t *testing.T) {
	s, l := startFrom(t, WithMaxSessions(4), WithMaxSessionsPerSource(2))
	l.dial(t, s, "2001:db8::1").register()
	l.dial(t, s, "2001:db8::2").register()
	if st := registerStatus(l.dial(t, s, "2001:db8::3")); st != encap.StatusInsufficientMemory {
		t.Fatalf("a third session of the /64: %s", st)
	}
	l.dial(t, s, "2001:db8:0:1::1").register()

	ev := &recEvents{}
	s, l = startFrom(t, WithMaxSessions(1), WithSecurityEvents(ev.add))
	l.dial(t, s, "192.0.2.1").register()
	if st := registerStatus(l.dial(t, s, "192.0.2.2")); st != encap.StatusInsufficientMemory {
		t.Fatalf("a session beyond the server's one: %s", st)
	}
	waitFor(t, "the report", func() bool {
		e := ev.of(EventLimit)
		return len(e) == 1 && e[0].Limit == LimitSessions
	})
}

// TestConnectionShareIPv6: the sessions of one IPv6 /64 share one
// originator's share of the CIP connections.
func TestConnectionShareIPv6(t *testing.T) {
	s, l := startFrom(t, WithMaxConnections(16))
	p := l.dial(t, s, "2001:db8:1:2::1")
	p.register()
	p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
	q := l.dial(t, s, "2001:db8:1:2::2")
	q.register()
	q.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
	resp, _ := q.open(fwdOpen(3, cip.TriggerApplication, explicitPath))
	outOfConnections(t, resp, "beyond the /64's share")
	r := l.dial(t, s, "2001:db8:1:3::1")
	r.register()
	r.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
}

// TestConnectionShareWithoutIP: the originators whose remote address has
// no IP address share one originator's share of the CIP connections.
func TestConnectionShareWithoutIP(t *testing.T) {
	s, l := startFrom(t, WithMaxConnections(16))
	for _, from := range []string{"app-1", "app-2"} {
		p := l.dial(t, s, from)
		p.register()
		p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
	}
	p := l.dial(t, s, "app-3")
	p.register()
	resp, _ := p.open(fwdOpen(3, cip.TriggerApplication, explicitPath))
	outOfConnections(t, resp, "beyond the share of those without an address")
	q := l.dial(t, s, "192.0.2.1")
	q.register()
	q.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
}

// TestRegisterSessionAfterDisconnect: a connection that Disconnect ends
// while its RegisterSession is decided registers no session and holds
// none of its source's share; its places are given back once, the other
// connection of its source keeping its own.
func TestRegisterSessionAfterDisconnect(t *testing.T) {
	var s *Server
	var ended atomic.Bool
	ev := &recEvents{}
	events := func(e SecurityEvent) {
		ev.add(e)
		if e.Kind == EventDecision && e.Op == OpRegisterSession && ended.CompareAndSwap(false, true) {
			s.Disconnect(e.Peer.Conn)
		}
	}
	allow := func(context.Context, Operation) error { return nil }
	s, l := startFrom(t, WithMaxSessions(1), WithAuthorizer(allow), WithSecurityEvents(events))
	src := netip.MustParsePrefix("192.0.2.1/32")
	held := l.dial(t, s, "192.0.2.1")
	served(t, held, "the source's other connection")
	p := l.dial(t, s, "192.0.2.1")
	p.send(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode())
	p.expectClosed()
	waitFor(t, "connection released", func() bool { return s.tcpConns() == 1 })
	s.mu.Lock()
	sessions, held1 := len(s.sessions), *s.bySource[src]
	s.mu.Unlock()
	if sessions != 0 || held1 != (sourceCount{tcp: 1}) {
		t.Fatalf("%d sessions, the source holds %+v after the connection ended; want 0, one TCP place", sessions, held1)
	}
	// It is refused as a decision returned too late is, and at no limit.
	// Disconnect gives the place back before the connection's goroutine reports it.
	waitFor(t, "refusal", func() bool { return len(ev.of(EventSessionRefused)) > 0 })
	if e := ev.of(EventSessionRefused); len(e) != 1 || !errors.Is(e[0].Err, ErrDecisionEnded) || len(ev.of(EventLimit)) != 0 {
		t.Fatalf("refusals %+v, limits %+v; want one, ErrDecisionEnded, and none", e, ev.of(EventLimit))
	}
	// The share of two TCP places: the one released is back, once.
	served(t, l.dial(t, s, "192.0.2.1"), "the place released")
	l.dial(t, s, "192.0.2.1").expectClosed()
	held.register()
	if st := registerStatus(l.dial(t, s, "192.0.2.2")); st != encap.StatusInsufficientMemory {
		t.Fatalf("a session beyond the server's one: %s", st)
	}
}
