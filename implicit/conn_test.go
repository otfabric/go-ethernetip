// SPDX-License-Identifier: MIT

package implicit

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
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
	mu       sync.Mutex
	calls    []string
	joinErr  error
	leaveErr error
}

func (g *groupConn) record(s string) {
	g.mu.Lock()
	g.calls = append(g.calls, s)
	g.mu.Unlock()
}

func (g *groupConn) setJoinErr(err error) {
	g.mu.Lock()
	g.joinErr = err
	g.mu.Unlock()
}

func (g *groupConn) JoinGroup(group, ifaddr netip.Addr) error {
	g.mu.Lock()
	err := g.joinErr
	g.mu.Unlock()
	if err != nil {
		return err
	}
	g.record("join " + group.String() + " " + ifaddr.String())
	return nil
}

func (g *groupConn) LeaveGroup(group, ifaddr netip.Addr) error {
	g.record("leave " + group.String() + " " + ifaddr.String())
	return g.leaveErr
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
	e := testenv.Must(ListenConn(pc, WithMetrics(m)))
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
	_ = c.Close()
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
	e := testenv.Must(ListenConn(newPlainConn(t)))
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
	e := testenv.Must(ListenConn(g, WithMulticastInterface(lo)))
	t.Cleanup(func() { _ = e.Close() })
	group := netip.MustParseAddr("239.192.13.41")
	c1 := open(t, e, Config{ConsumedID: 1, Group: group})
	c2 := open(t, e, Config{ConsumedID: 2, Group: group})
	_ = c1.Close()
	_ = c2.Close()
	want := []string{"interface 127.0.0.1", "join 239.192.13.41 127.0.0.1", "leave 239.192.13.41 127.0.0.1"}
	waitFor(t, "the group left", func() bool { return len(g.recorded()) == len(want) })
	if got := g.recorded(); !slices.Equal(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
	g.setJoinErr(errors.New("refused"))
	if _, err := e.Open(Config{ConsumedID: 3, Group: group}); err == nil || err.Error() != "join 239.192.13.41: refused" {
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
		e := testenv.Must(ListenConn(otherAddrConn{plainConn: newPlainConn(t), addr: tc.addr}))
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
	e := testenv.Must(ListenConn(g, WithMulticastInterface(lo)))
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
	e := testenv.Must(ListenConn(eofConn{newPlainConn(t)}, WithCloseTimeout(time.Second)))
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if a := e.Abandoned(); a != 0 {
		t.Errorf("Abandoned = %d, want 0: the receiving goroutine did not end", a)
	}
}

// routerConn is a Conn that routes the datagrams of a shared port as a
// port-sharing application would: its read holds the router's lock while
// it asks the endpoint whether to keep a datagram (Consumes), and
// JoinGroup takes the same lock to count the router's joins.
type routerConn struct {
	*plainConn
	mu    sync.Mutex
	ep    atomic.Pointer[Endpoint]
	joins int
}

func (r *routerConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	for {
		n, from, err := r.plainConn.ReadFromUDPAddrPort(b)
		if err != nil {
			return n, from, err
		}
		r.mu.Lock()
		keep := true
		if m, derr := Decode(b[:n]); derr == nil {
			if e := r.ep.Load(); e != nil {
				keep = e.Consumes(m.ConnID)
			}
		}
		r.mu.Unlock()
		if keep {
			return n, from, nil
		}
	}
}

func (r *routerConn) JoinGroup(group, ifaddr netip.Addr) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e := r.ep.Load(); e != nil {
		_ = e.Consumes(1) // reentrant: the endpoint's lock is not held
	}
	r.joins++
	return nil
}

func (r *routerConn) LeaveGroup(group, ifaddr netip.Addr) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.joins--
	return nil
}

func (r *routerConn) SetMulticastInterface(netip.Addr) error { return nil }

// TestMulticastConnRoutingNoDeadlock: a MulticastConn may call Consumes
// from JoinGroup, and hold a lock of its own across Consumes in its read
// that JoinGroup and LeaveGroup take too: the endpoint calls neither under
// its own lock (Q24 B1).
func TestMulticastConnRoutingNoDeadlock(t *testing.T) {
	r := &routerConn{plainConn: newPlainConn(t)}
	e := testenv.Must(ListenConn(r))
	r.ep.Store(e)
	t.Cleanup(func() { _ = e.Close() })
	p := newPeer(t, e.LocalAddr())
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for seq := uint32(1); ; seq++ {
			select {
			case <-stop:
				return
			default:
			}
			p.send(0x51, seq, []byte{1, 0, 0, 0})
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		group := netip.MustParseAddr("239.192.13.43")
		for i := range 50 {
			c, err := e.Open(Config{ConsumedID: uint32(0x100 + i), Group: group})
			if err != nil {
				t.Error(err)
				return
			}
			_ = c.Close()
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Open and Close of multicast consumers deadlocked with the Conn's read")
	}
	close(stop)
	wg.Wait()
	waitFor(t, "every group left", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.joins == 0 })
}

// stuckConn is a Conn whose methods block until released: a read that
// does not return at Close, a Close, a write or a JoinGroup that hang.
type stuckConn struct {
	*plainConn
	release            chan struct{}
	read, close, write bool
	join               bool
	left               atomic.Int32
}

func (s *stuckConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	if s.read {
		<-s.release
		return 0, netip.AddrPort{}, net.ErrClosed
	}
	return s.plainConn.ReadFromUDPAddrPort(b)
}

func (s *stuckConn) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	if s.write {
		<-s.release
	}
	return s.plainConn.WriteToUDPAddrPort(b, to)
}

func (s *stuckConn) Close() error {
	if s.close {
		<-s.release
	}
	return s.plainConn.Close()
}

func (s *stuckConn) JoinGroup(netip.Addr, netip.Addr) error {
	if s.join {
		<-s.release
	}
	return nil
}

func (s *stuckConn) LeaveGroup(netip.Addr, netip.Addr) error {
	s.left.Add(1)
	return nil
}

func (s *stuckConn) SetMulticastInterface(netip.Addr) error { return nil }

// TestShutdownBoundedOnStuckConn: the methods of a Conn of the
// application's are application code. A read that does not return at
// Close, a Close or a write that hangs, do not hold Close or Shutdown past
// their bound, nor run on their caller: the goroutine is abandoned and
// counted (Q24 B2).
func TestShutdownBoundedOnStuckConn(t *testing.T) {
	for _, tc := range []struct {
		name               string
		read, close, write bool
	}{
		{name: "read", read: true},
		{name: "close", close: true},
		{name: "write", write: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &stuckConn{plainConn: newPlainConn(t), release: make(chan struct{}),
				read: tc.read, close: tc.close, write: tc.write}
			t.Cleanup(func() { close(s.release) })
			e := testenv.Must(ListenConn(s, WithCloseTimeout(100*time.Millisecond)))
			if tc.write {
				p := newPeer(t, e.LocalAddr())
				open(t, e, Config{ProducedID: 0x61, Destination: p.addr(), ProduceRPI: time.Millisecond, ProduceSize: 1})
				time.Sleep(20 * time.Millisecond) // the first write is in progress
			}
			err := within(t, 3*time.Second, "Shutdown with a stuck "+tc.name, func() error { return e.Shutdown(context.Background()) })
			if !errors.Is(err, ethernetip.ErrClosed) || e.Abandoned() == 0 {
				t.Errorf("Shutdown = %v, Abandoned = %d; want ErrClosed and the stuck goroutine counted", err, e.Abandoned())
			}
		})
	}
}

// TestJoinGroupBoundedByCloseTimeout: Open of a multicast consumer waits
// for a JoinGroup that hangs until the close timeout, and fails with
// ErrTimeout; the join that succeeds later is left at once.
func TestJoinGroupBoundedByCloseTimeout(t *testing.T) {
	s := &stuckConn{plainConn: newPlainConn(t), release: make(chan struct{}), join: true}
	e := testenv.Must(ListenConn(s, WithCloseTimeout(100*time.Millisecond)))
	t.Cleanup(func() { _ = e.Close() })
	err := within(t, 3*time.Second, "Open with a hanging JoinGroup", func() error {
		_, err := e.Open(Config{ConsumedID: 1, Group: netip.MustParseAddr("239.192.13.44")})
		return err
	})
	if !errors.Is(err, ethernetip.ErrTimeout) {
		t.Fatalf("Open with a hanging JoinGroup: %v, want ErrTimeout", err)
	}
	if e.Consumes(1) || e.Connections() != 0 {
		t.Error("the connection stayed after the failed join")
	}
	close(s.release)
	waitFor(t, "the late join left", func() bool { return s.left.Load() == 1 })
}

// within returns what f returns, and fails the test when f has not
// returned within d: the call is unbounded.
func within(t *testing.T, d time.Duration, what string, f func() error) error {
	t.Helper()
	res := make(chan error, 1)
	go func() { res <- f() }()
	select {
	case err := <-res:
		return err
	case <-time.After(d):
		t.Fatalf("%s did not return within %v", what, d)
		return nil
	}
}

// TestJoinOnForeignInterfaceFails: a membership on an address that is no
// interface of the host fails, and leaves nothing counted.
func TestJoinOnForeignInterfaceFails(t *testing.T) {
	e := listen(t)
	m := membership{group: netip.MustParseAddr("239.192.13.45"), ifaddr: netip.MustParseAddr("192.0.2.1")}
	if err := e.join(m); err == nil {
		t.Skip("the system joined a group on a foreign address")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.groups) != 0 {
		t.Errorf("groups = %v after the failed join", e.groups)
	}
}

// TestCloseEndsJoinWait: Close ends the wait of an Open for its JoinGroup
// with ErrClosed.
func TestCloseEndsJoinWait(t *testing.T) {
	s := &stuckConn{plainConn: newPlainConn(t), release: make(chan struct{}), join: true}
	e := testenv.Must(ListenConn(s, WithCloseTimeout(5*time.Second)))
	res := make(chan error, 1)
	go func() {
		_, err := e.Open(Config{ConsumedID: 1, Group: netip.MustParseAddr("239.192.13.46")})
		res <- err
	}()
	time.Sleep(20 * time.Millisecond) // the join is in progress
	closed := make(chan error, 1)
	go func() { closed <- e.Close() }()
	select {
	case err := <-res:
		if !errors.Is(err, ethernetip.ErrClosed) {
			t.Errorf("Open = %v, want ErrClosed", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not end the wait for the join")
	}
	close(s.release)
	if err := <-closed; err != nil {
		t.Errorf("Close = %v", err)
	}
	if n := s.left.Load(); n != 1 {
		t.Errorf("LeaveGroup called %d times, want 1: the join that returned after Close is left", n)
	}
}

// TestLeaveGroupFailureLogged: a LeaveGroup that fails is logged, off the
// caller of Close.
func TestLeaveGroupFailureLogged(t *testing.T) {
	g := &groupConn{plainConn: newPlainConn(t), leaveErr: errors.New("refused")}
	log := &recLogger{}
	e := testenv.Must(ListenConn(g, WithLogger(log)))
	open(t, e, Config{ConsumedID: 1, Group: netip.MustParseAddr("239.192.13.47")})
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if !log.has("multicast group not left") {
		t.Error("the failed LeaveGroup was not logged")
	}
}

// TestCloseFromOnTimeoutClosesConn: Close called from OnTimeout on an
// endpoint whose MulticastConn holds a group leaves it and closes the
// Conn: the endpoint's receiving goroutine and its lane, which can never
// be its caller, are waited for, not abandoned (Q24 gap check F1).
func TestCloseFromOnTimeoutClosesConn(t *testing.T) {
	g := &groupConn{plainConn: newPlainConn(t)}
	e := testenv.Must(ListenConn(g))
	group := netip.MustParseAddr("239.192.13.48")
	open(t, e, Config{ConsumedID: 1, Group: group})
	res := make(chan error, 1)
	if _, err := e.Open(Config{ConsumedID: 2, Timeout: 20 * time.Millisecond,
		OnTimeout: func() { res <- e.Close() }}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-res:
		if err != nil {
			t.Errorf("Close from OnTimeout = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close from OnTimeout did not return")
	}
	g.mu.Lock()
	closes := g.closes
	g.mu.Unlock()
	if closes != 1 {
		t.Errorf("Conn closed %d times, want 1", closes)
	}
	if got := g.recorded(); !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "leave 239.192.13.48 ") }) {
		t.Errorf("calls = %q: the group was not left", got)
	}
	// Only the goroutine of OnTimeout, Close's caller, is abandoned.
	if a := e.Abandoned(); a != 1 {
		t.Errorf("Abandoned = %d, want 1 (the caller's own goroutine)", a)
	}
}

// TestCloseReportsStuckConnClose: Close reports a Conn whose Close did not
// return within the bound, and AbandonedRunning counts the goroutines left
// inside the Conn (Q24 gap check F2, F3).
func TestCloseReportsStuckConnClose(t *testing.T) {
	s := &stuckConn{plainConn: newPlainConn(t), release: make(chan struct{}), close: true}
	e := testenv.Must(ListenConn(s, WithCloseTimeout(50*time.Millisecond)))
	err := within(t, 3*time.Second, "Close with a stuck Conn.Close", e.Close)
	if !errors.Is(err, ethernetip.ErrTimeout) {
		t.Errorf("Close = %v, want ErrTimeout", err)
	}
	if n := e.AbandonedRunning(); n == 0 {
		t.Error("AbandonedRunning = 0 with the Conn's Close and read still running")
	}
	close(s.release)
	waitFor(t, "the abandoned calls returned", func() bool { return e.AbandonedRunning() == 0 })
}

// TestPendingJoinsBounded: while JoinGroup hangs, the joins that have not
// returned are bounded; one more fails with ErrBusy.
func TestPendingJoinsBounded(t *testing.T) {
	s := &stuckConn{plainConn: newPlainConn(t), release: make(chan struct{}), join: true}
	e := testenv.Must(ListenConn(s, WithCloseTimeout(50*time.Millisecond)))
	t.Cleanup(func() { close(s.release); _ = e.Close() })
	for i := range maxPendingJoins {
		g := netip.AddrFrom4([4]byte{239, 192, 14, byte(i)})
		if _, err := e.Open(Config{ConsumedID: uint32(i + 1), Group: g}); !errors.Is(err, ethernetip.ErrTimeout) {
			t.Fatalf("join %d: %v, want ErrTimeout", i, err)
		}
	}
	_, err := e.Open(Config{ConsumedID: 100, Group: netip.MustParseAddr("239.192.15.1")})
	if !errors.Is(err, ethernetip.ErrBusy) {
		t.Errorf("join past the bound: %v, want ErrBusy", err)
	}
}

// TestConnClosedAfterAbandonedJoin: Shutdown that abandons the Conn's lane
// on a JoinGroup that outlasts its bound still leaves the group and
// closes the Conn once JoinGroup returned: the endpoint owes the
// application that Close (Q24 second gap check N-A).
func TestConnClosedAfterAbandonedJoin(t *testing.T) {
	s := &stuckConn{plainConn: newPlainConn(t), release: make(chan struct{}), join: true}
	e := testenv.Must(ListenConn(s, WithCloseTimeout(100*time.Millisecond)))
	if _, err := e.Open(Config{ConsumedID: 1, Group: netip.MustParseAddr("239.192.13.49")}); !errors.Is(err, ethernetip.ErrTimeout) {
		t.Fatalf("Open = %v, want ErrTimeout", err)
	}
	err := within(t, 3*time.Second, "Close with a hanging JoinGroup", e.Close)
	if !errors.Is(err, ethernetip.ErrTimeout) || e.AbandonedRunning() == 0 {
		t.Fatalf("Close = %v, AbandonedRunning = %d; want ErrTimeout and the lane counted", err, e.AbandonedRunning())
	}
	close(s.release)
	closed := func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.closes == 1 }
	waitFor(t, "the Conn closed", closed)
	waitFor(t, "the abandoned goroutines returned", func() bool { return e.AbandonedRunning() == 0 })
	if n := s.left.Load(); n != 1 {
		t.Errorf("LeaveGroup called %d times, want 1: the late join is left before Close", n)
	}
}
