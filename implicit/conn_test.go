// SPDX-License-Identifier: MIT

package implicit

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
)

// plainConn is a Conn that is not a *net.UDPConn: a UDP socket behind the
// four methods.
type plainConn struct {
	c      *net.UDPConn
	mu     sync.Mutex
	closes int
}

func newPlainConn(t *testing.T) *plainConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return &plainConn{c: c}
}

func (p *plainConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	return p.c.ReadFromUDPAddrPort(b)
}

func (p *plainConn) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	return p.c.WriteToUDPAddrPort(b, to)
}

func (p *plainConn) LocalAddr() net.Addr { return p.c.LocalAddr() }

func (p *plainConn) Close() error {
	p.mu.Lock()
	p.closes++
	p.mu.Unlock()
	return p.c.Close()
}

// groupConn is a MulticastConn that records its calls.
type groupConn struct {
	*plainConn
	mu      sync.Mutex
	calls   []string
	joinErr error
}

func (g *groupConn) record(s string) {
	g.mu.Lock()
	g.calls = append(g.calls, s)
	g.mu.Unlock()
}

func (g *groupConn) JoinGroup(group, ifaddr netip.Addr) error {
	if g.joinErr != nil {
		return g.joinErr
	}
	g.record("join " + group.String() + " " + ifaddr.String())
	return nil
}

func (g *groupConn) LeaveGroup(group, ifaddr netip.Addr) error {
	g.record("leave " + group.String() + " " + ifaddr.String())
	return nil
}

func (g *groupConn) SetMulticastInterface(ifaddr netip.Addr) error {
	g.record("interface " + ifaddr.String())
	return nil
}

func (g *groupConn) recorded() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.calls...)
}

// TestEndpointOnSuppliedConn: an endpoint serves a Conn of the
// application's as it serves a socket, and Consumes names the connection
// IDs it hands to a connection.
func TestEndpointOnSuppliedConn(t *testing.T) {
	pc := newPlainConn(t)
	m := newRecMetrics()
	e := NewEndpoint(pc, WithMetrics(m))
	t.Cleanup(func() { _ = e.Close() })
	if want := pc.c.LocalAddr().(*net.UDPAddr).AddrPort(); e.LocalAddr() != want {
		t.Fatalf("LocalAddr = %v, want %v", e.LocalAddr(), want)
	}
	p := newPeer(t, e.LocalAddr())
	var got dataLog
	c := open(t, e, Config{Class: 1, ConsumedID: 0x31, ConsumeSize: 2, Timeout: 5 * time.Second, consume: got.onData,
		ProducedID: 0x32, Destination: p.addr(), ProduceRPI: 2 * time.Millisecond, ProduceSize: 1})
	if !e.Consumes(0x31) || e.Consumes(0x32) || e.Consumes(0x33) {
		t.Errorf("Consumes(0x31, 0x32, 0x33) = %v, %v, %v; want true, false, false", e.Consumes(0x31), e.Consumes(0x32), e.Consumes(0x33))
	}
	p.send(0x31, 1, []byte{1, 0, 0xAB, 0xCD})
	waitFor(t, "the consumed data", func() bool { return got.n() == 1 })
	if msg := p.recv(); msg.ConnID != 0x32 {
		t.Errorf("produced connection ID %#x, want 0x32", msg.ConnID)
	}
	p.send(0x33, 1, []byte{1, 0, 0, 0})
	waitFor(t, "the unknown datagram dropped", func() bool { return m.drops(DropUnknownConnection) == 1 })
	c.Close()
	if e.Consumes(0x31) {
		t.Error("Consumes(0x31) after the connection closed")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.closes != 1 {
		t.Errorf("Conn closed %d times, want 1", pc.closes)
	}
}

// TestSuppliedConnWithoutMulticast: an endpoint whose Conn does not join
// groups opens no multicast connection, and keeps no trace of it.
func TestSuppliedConnWithoutMulticast(t *testing.T) {
	e := NewEndpoint(newPlainConn(t))
	t.Cleanup(func() { _ = e.Close() })
	_, err := e.Open(Config{ConsumedID: 1, Group: netip.MustParseAddr("239.192.13.40")})
	if !errors.Is(err, ethernetip.ErrUnsupported) {
		t.Fatalf("Open of a multicast consumer: %v, want ErrUnsupported", err)
	}
	if e.Connections() != 0 {
		t.Errorf("Connections = %d after the refused open", e.Connections())
	}
	open(t, e, Config{ConsumedID: 1})
}

// TestMulticastConnJoinsOnce: an endpoint on a MulticastConn sets the
// interface of its multicast datagrams through it, joins a group once for
// all its connections, and leaves it with the last.
func TestMulticastConnJoinsOnce(t *testing.T) {
	g := &groupConn{plainConn: newPlainConn(t)}
	lo := loopbackInterface(t)
	e := NewEndpoint(g, WithMulticastInterface(lo))
	t.Cleanup(func() { _ = e.Close() })
	group := netip.MustParseAddr("239.192.13.41")
	c1 := open(t, e, Config{ConsumedID: 1, Group: group})
	c2 := open(t, e, Config{ConsumedID: 2, Group: group})
	c1.Close()
	c2.Close()
	want := []string{"interface 127.0.0.1", "join 239.192.13.41 127.0.0.1", "leave 239.192.13.41 127.0.0.1"}
	if got := g.recorded(); !slices.Equal(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
	g.joinErr = errors.New("refused")
	if _, err := e.Open(Config{ConsumedID: 3, Group: group}); !errors.Is(err, g.joinErr) {
		t.Errorf("Open with a failing join: %v", err)
	}
	if e.Consumes(3) {
		t.Error("Consumes(3) after the failed join")
	}
}

// addrOnly is a net.Addr that is not a *net.UDPAddr.
type addrOnly string

func (a addrOnly) Network() string { return "udp" }
func (a addrOnly) String() string  { return string(a) }

type otherAddrConn struct {
	*plainConn
	addr net.Addr
}

func (o otherAddrConn) LocalAddr() net.Addr { return o.addr }

// TestLocalAddrOfAnyConn: the address of a Conn that is not a
// *net.UDPAddr is read from its text.
func TestLocalAddrOfAnyConn(t *testing.T) {
	for _, tc := range []struct {
		addr net.Addr
		want netip.AddrPort
	}{
		{addrOnly("0.0.0.0:2222"), netip.MustParseAddrPort("0.0.0.0:2222")},
		{addrOnly("not an address"), netip.AddrPort{}},
		{nil, netip.AddrPort{}},
	} {
		e := NewEndpoint(otherAddrConn{plainConn: newPlainConn(t), addr: tc.addr})
		if got := e.LocalAddr(); got != tc.want {
			t.Errorf("LocalAddr of %v = %v, want %v", tc.addr, got, tc.want)
		}
		_ = e.Close()
	}
}

func loopbackInterface(t *testing.T) *net.Interface {
	t.Helper()
	ifs, _ := net.Interfaces()
	for i := range ifs {
		if ifs[i].Flags&net.FlagLoopback != 0 && interfaceAddr(&ifs[i]) == netip.MustParseAddr("127.0.0.1") {
			return &ifs[i]
		}
	}
	t.Skip("no loopback interface with 127.0.0.1")
	return nil
}

// TestCloseLeavesGroupsOfMulticastConn: Close of an endpoint leaves the
// groups its connections still hold on a MulticastConn, whose socket may
// outlive the endpoint, before it closes the Conn.
func TestCloseLeavesGroupsOfMulticastConn(t *testing.T) {
	g := &groupConn{plainConn: newPlainConn(t)}
	lo := loopbackInterface(t)
	e := NewEndpoint(g, WithMulticastInterface(lo))
	group := netip.MustParseAddr("239.192.13.42")
	open(t, e, Config{ConsumedID: 1, Group: group})
	open(t, e, Config{ConsumedID: 2, Group: group})
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	want := []string{"interface 127.0.0.1", "join 239.192.13.42 127.0.0.1", "leave 239.192.13.42 127.0.0.1"}
	if got := g.recorded(); !slices.Equal(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
	if a := e.Abandoned(); a != 0 {
		t.Errorf("Abandoned = %d", a)
	}
}

// eofConn is a Conn whose reads end with io.EOF once it is closed, not
// with net.ErrClosed.
type eofConn struct {
	*plainConn
}

func (c eofConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, a, err := c.plainConn.ReadFromUDPAddrPort(b)
	if errors.Is(err, net.ErrClosed) {
		return 0, netip.AddrPort{}, io.EOF
	}
	return n, a, err
}

// TestCloseOfConnWithOtherError: the receiving goroutine of an endpoint
// whose Conn reports its end with another error than net.ErrClosed ends at
// Close and is not abandoned.
func TestCloseOfConnWithOtherError(t *testing.T) {
	e := NewEndpoint(eofConn{newPlainConn(t)}, WithCloseTimeout(time.Second))
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if a := e.Abandoned(); a != 0 {
		t.Errorf("Abandoned = %d, want 0: the receiving goroutine did not end", a)
	}
}
