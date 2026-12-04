// SPDX-License-Identifier: MIT

package implicit

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/goid"
	"github.com/otfabric/go-ethernetip/internal/logx"
)

// Endpoint is a UDP socket of I/O messages: it receives datagrams and
// hands each to the [Connection] whose consumed connection ID it carries,
// and sends the datagrams of its connections. Several connections share
// one endpoint. An Endpoint is safe for concurrent use.
type Endpoint struct {
	conn    *net.UDPConn
	log     *logx.Logger
	metrics ethernetip.IOMetrics

	mu      sync.Mutex
	conns   map[uint32][]*Connection // consumers by consumed connection ID
	all     map[*Connection]struct{} // every open connection, producers too
	groups  map[membership]int       // multicast memberships, counted
	local   netip.Addr               // the default multicast interface address
	mcastIf *net.Interface
	closed  bool

	// faults, when set (by the package's chaos tests), decides the fate of
	// each datagram sent: it returns the datagrams to send now, which may
	// be none (dropped), the datagram twice (duplicated) or older ones
	// (reordered). It is called with the endpoint's send lock held.
	faults func(b []byte) [][]byte
	sendMu sync.Mutex

	wg sync.WaitGroup
	// recvID is the identifier (internal/goid) of the receiving goroutine,
	// set when it starts: Close called on it does not wait for it.
	recvID atomic.Uint64

	// malformed and unknown count the datagrams dropped before they reach
	// a connection (EndpointStats).
	malformed, unknown atomic.Uint64
	// drops reports dropped datagrams to IOMetrics.OnIODropped off the
	// receiving goroutine; nil without IOMetrics.
	drops *dropReports
}

// The reasons OnIODropped reports for an I/O datagram it drops.
const (
	// DropMalformed: the datagram, or its payload, does not decode.
	DropMalformed = "malformed"
	// DropUnknownConnection: no connection of the endpoint consumes its
	// connection ID.
	DropUnknownConnection = "unknown connection"
	// DropWrongSource: it comes from another address than the
	// connection's Source.
	DropWrongSource = "wrong source"
	// DropWrongSize: its data is not the connection's consumed size.
	DropWrongSize = "wrong size"
	// DropOldSequence: its encapsulation sequence number is not newer than
	// the last one consumed (a repeat, or out of order).
	DropOldSequence = "old encapsulation sequence"
)

// EndpointStats counts the datagrams an endpoint dropped before they
// reached a connection; a connection counts its own (Stats).
type EndpointStats struct {
	// Malformed datagrams did not decode as a common packet format.
	Malformed uint64
	// UnknownConnection datagrams named no connection of the endpoint.
	UnknownConnection uint64
	// DropReportsCoalesced are dropped datagrams, of the endpoint or of its
	// connections, that IOMetrics.OnIODropped was not called for on their
	// own: one call reported them with others of the same reason.
	DropReportsCoalesced uint64
}

// Stats returns the endpoint's counters. Reading them costs a few atomic
// loads; counting them costs the receiving goroutine one atomic add per
// dropped datagram.
func (e *Endpoint) Stats() EndpointStats {
	st := EndpointStats{Malformed: e.malformed.Load(), UnknownConnection: e.unknown.Load()}
	if e.drops != nil {
		st.DropReportsCoalesced = e.drops.coalescedDrops()
	}
	return st
}

// EndpointOption configures an [Endpoint].
type EndpointOption func(*Endpoint)

// WithLogger sets the endpoint's logger.
func WithLogger(l ethernetip.Logger) EndpointOption {
	return func(e *Endpoint) { e.log = logx.New(l, "io") }
}

// WithMetrics sets the endpoint's metrics; only a value that implements
// [ethernetip.IOMetrics] is used.
func WithMetrics(m ethernetip.Metrics) EndpointOption {
	return func(e *Endpoint) { e.metrics, _ = m.(ethernetip.IOMetrics) }
}

// WithMulticastInterface sets the interface the endpoint sends multicast
// from and joins groups on, when a connection does not name one
// (Config.Interface). By default an endpoint bound to one address uses
// that address's interface, and one bound to the wildcard address leaves
// the choice to the system (the interface of the default route). Note that
// an endpoint bound to a unicast address does not receive multicast on
// most systems: a consuming endpoint binds the wildcard address.
func WithMulticastInterface(ifi *net.Interface) EndpointOption {
	return func(e *Endpoint) { e.mcastIf = ifi }
}

// Listen opens an endpoint on a UDP address, "host:2222" or ":0" for any
// port.
func Listen(addr string, opts ...EndpointOption) (*Endpoint, error) {
	ua, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: I/O address %q: %w", ethernetip.ErrInvalidOption, addr, err)
	}
	c, err := net.ListenUDP("udp4", ua)
	if err != nil {
		return nil, err
	}
	return NewEndpoint(c, opts...), nil
}

// NewEndpoint returns an endpoint serving an open UDP socket. The endpoint
// owns it and closes it on Close.
func NewEndpoint(c *net.UDPConn, opts ...EndpointOption) *Endpoint {
	e := &Endpoint{conn: c, conns: map[uint32][]*Connection{}, all: map[*Connection]struct{}{}, groups: map[membership]int{}}
	for _, o := range opts {
		o(e)
	}
	if e.metrics != nil {
		e.drops = newDropReports(e)
	}
	// An endpoint bound to one address sends and joins multicast on that
	// address's interface rather than the one of the default route.
	ip := e.LocalAddr().Addr().Unmap()
	if e.mcastIf != nil {
		ip = interfaceAddr(e.mcastIf)
	}
	if ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() {
		if err := multicastInterface(c, ip); err != nil {
			e.log.Warn("multicast interface not set", "addr", ip, "err", err)
		} else {
			e.local = ip
		}
	}
	e.wg.Add(1)
	go e.receive(c)
	return e
}

// LocalAddr returns the address the endpoint is bound to.
func (e *Endpoint) LocalAddr() netip.AddrPort {
	return e.conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Close closes the endpoint and every connection on it. It waits for the
// goroutines of the endpoint and of its connections, the OnData and
// Produce calls in progress included, except the goroutine it is called
// on: called from OnData or Produce, it returns, and that goroutine ends
// when the callback returns.
func (e *Endpoint) Close() error {
	caller := goid.ID()
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	// Every connection, those that only produce too.
	conns := make([]*Connection, 0, len(e.all))
	for c := range e.all {
		conns = append(conns, c)
	}
	e.groups = map[membership]int{}
	e.mu.Unlock()
	for _, c := range conns {
		c.close(caller)
	}
	err := e.conn.Close()
	if caller == 0 || caller != e.recvID.Load() {
		e.wg.Wait()
	}
	if e.drops != nil {
		// After the receiving goroutine: nothing is dropped any more. An
		// OnIODropped call in progress is not waited for.
		e.drops.lane.Close()
	}
	return err
}

// receive reads the endpoint's datagrams. When application code it calls
// (OnData, IOMetrics) ends its goroutine with runtime.Goexit, the rest of
// the datagram in hand is not handled and a new goroutine receives from the
// next datagram on.
func (e *Endpoint) receive(c *net.UDPConn) {
	// Deferred first, run last: the goroutine that takes over is counted
	// before this one is not.
	defer e.wg.Done()
	returned := false
	defer callback.Resume(&returned, func() {
		e.wg.Add(1)
		go e.receive(c)
	})
	e.recvID.Store(goid.ID())
	buf := make([]byte, 65536)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				returned = true
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			// Errors such as ICMP port unreachable reported on the socket do
			// not end the endpoint.
			e.log.Debug("I/O receive error", "error", err)
			time.Sleep(time.Millisecond)
			continue
		}
		e.handle(from, buf[:n])
	}
}

func (e *Endpoint) handle(from netip.AddrPort, b []byte) {
	m, err := Decode(b)
	if err != nil {
		e.malformed.Add(1)
		e.drop(from, DropMalformed)
		return
	}
	e.mu.Lock()
	// A connection ID is shared by the listen-only connections of a
	// multicast production; a few fit without allocating.
	var stack [4]*Connection
	cs := append(stack[:0], e.conns[m.ConnID]...)
	e.mu.Unlock()
	if len(cs) == 0 {
		e.unknown.Add(1)
		e.drop(from, DropUnknownConnection)
		return
	}
	for _, c := range cs {
		c.consume(from, m)
	}
}

// drop reports a dropped datagram to IOMetrics.OnIODropped, off the
// receiving goroutine (dropReports).
func (e *Endpoint) drop(from netip.AddrPort, reason string) {
	if e.drops != nil {
		e.drops.add(from, reason)
	}
}

func (e *Endpoint) send(dst netip.AddrPort, b []byte) error {
	if e.faults == nil {
		_, err := e.conn.WriteToUDPAddrPort(b, dst)
		return err
	}
	e.sendMu.Lock()
	defer e.sendMu.Unlock()
	for _, d := range e.faults(b) {
		if _, err := e.conn.WriteToUDPAddrPort(d, dst); err != nil {
			return err
		}
	}
	return nil
}

// membership is one multicast group joined on one interface. Two
// connections may consume the same group address on different interfaces
// (targets on different networks can use the same group): each is a
// membership of its own.
type membership struct {
	group  netip.Addr
	ifaddr netip.Addr // the interface address, 0.0.0.0 for the system's choice
}

// membershipOf returns the membership a connection consuming group on ifi
// joins: the interface's address, else the endpoint's bound address, else
// the system's choice.
func (e *Endpoint) membershipOf(group netip.Addr, ifi *net.Interface) membership {
	ifaddr := interfaceAddr(ifi)
	if ifi == nil && e.local.IsValid() {
		ifaddr = e.local
	}
	return membership{group: group, ifaddr: ifaddr}
}

// join makes the endpoint's socket receive datagrams to a multicast group
// on an interface (IP_ADD_MEMBERSHIP on the socket itself, so that the
// group's datagrams to the endpoint's port arrive where the unicast ones
// do). Joins are counted per group and interface: the membership is left
// when the last connection that joined it closes.
func (e *Endpoint) join(m membership) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ethernetip.ErrClosed
	}
	if !m.group.Is4() || !m.group.IsMulticast() {
		return fmt.Errorf("%w: %s is not an IPv4 multicast group", ethernetip.ErrInvalidOption, m.group)
	}
	if e.groups[m] > 0 {
		e.groups[m]++
		return nil
	}
	if err := setMembership(e.conn, m.group, m.ifaddr, true); err != nil {
		return err
	}
	e.groups[m] = 1
	return nil
}

func (e *Endpoint) leave(m membership) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.groups[m] == 0 {
		return
	}
	e.groups[m]--
	if e.groups[m] == 0 {
		// Linux matches the membership to drop by its interface: leave on
		// the one joined.
		delete(e.groups, m)
		if !e.closed {
			_ = setMembership(e.conn, m.group, m.ifaddr, false)
		}
	}
}

// interfaceAddr returns the first IPv4 address of ifi, or 0.0.0.0 to let
// the system choose.
func interfaceAddr(ifi *net.Interface) netip.Addr {
	if ifi != nil {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() {
					return ip.Unmap()
				}
			}
		}
	}
	return netip.IPv4Unspecified()
}

// Connections returns the number of open consuming connections on the
// endpoint.
func (e *Endpoint) Connections() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, cs := range e.conns {
		n += len(cs)
	}
	return n
}
