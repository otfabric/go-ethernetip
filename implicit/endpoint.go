// SPDX-License-Identifier: MIT

package implicit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/appframe"
	"github.com/otfabric/go-ethernetip/internal/closewait"
	"github.com/otfabric/go-ethernetip/internal/logx"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// Endpoint is a UDP socket of I/O messages: it receives datagrams and
// hands each to the [Connection] whose consumed connection ID it carries,
// and sends the datagrams of its connections. Several connections share
// one endpoint. An Endpoint is safe for concurrent use.
type Endpoint struct {
	conn Conn
	// closeTimeout, among them, bounds Close and Shutdown.
	endpointOptions

	mu     sync.Mutex
	conns  map[uint32][]*Connection // consumers by consumed connection ID
	all    map[*Connection]struct{} // every open connection, producers too
	groups map[membership]*member   // multicast memberships, counted
	local  netip.Addr               // the default multicast interface address
	closed bool
	// closeDone is closed when the first Shutdown returns.
	closeDone chan struct{}
	closing   chan struct{} // closed by Shutdown
	// held are the memberships a Conn of the application's holds: joined,
	// and not left yet. Shutdown's last lane operation leaves them.
	held map[membership]struct{}
	// pending is the number of joins of the lane that have not returned.
	pending int

	// addr is the address of the socket, read once in newEndpoint.
	addr netip.AddrPort
	// lane runs JoinGroup, LeaveGroup and Close of a Conn of the
	// application's; nil for a *net.UDPConn, whose socket options and
	// Close are the library's own code.
	lane *connLane
	// closeErr receives the error of Close of a Conn of the application's.
	closeErr chan error

	// faults, when set (by the package's chaos tests), decides the fate of
	// each datagram sent: it returns the datagrams to send now, which may
	// be none (dropped), the datagram twice (duplicated) or older ones
	// (reordered). It is called with the endpoint's send lock held.
	faults func(b []byte) [][]byte
	sendMu sync.Mutex

	// wg counts the receiving goroutine (internal/workers), which runs no
	// application code. lanes counts the goroutines of the report lanes
	// (drops, io, errs) and of the log lane, which call application code
	// inside workers.Worker.App.
	wg, lanes workers.Group
	// connWG counts the goroutine of lane. It and wg are waited for with
	// WaitOthers: a Conn may not close its endpoint, so neither is ever
	// the caller of Shutdown, even one called from application code.
	connWG workers.Group
	// logLane writes the entries of laneLog: the delivery and report lanes
	// log a callback that did not return normally through it, so that the
	// application's logger never delays their deliveries.
	logLane *logx.Lane
	laneLog *logx.Logger
	// connAbandoned counts the connections' goroutines abandoned by Close
	// or Shutdown, and abandonedConns are those connections, for
	// AbandonedRunning (under mu).
	connAbandoned  atomic.Uint64
	abandonedConns map[*Connection]struct{}

	// malformed and unknown count the datagrams dropped before they reach
	// a connection (EndpointStats).
	malformed, unknown atomic.Uint64
	// drops reports dropped datagrams to IOMetrics.OnIODropped off the
	// receiving goroutine; nil without IOMetrics.
	drops *dropReports
	// io reports the datagrams sent and received to IOMetrics.OnIOSent and
	// OnIOReceived off the cyclic goroutines; nil without IOMetrics.
	io *ioReports
	// errs logs the socket errors of the cyclic goroutines off them.
	errs *faultReports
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
	// DropReportsDropped are dropped datagrams that IOMetrics.OnIODropped
	// was not called for at all, because the endpoint closed first or a
	// call ended its goroutine (runtime.Goexit) before their reason's
	// turn.
	DropReportsDropped uint64
	// IOReportsDropped are datagrams sent or received that
	// IOMetrics.OnIOSent or OnIOReceived was not called for, because 1024
	// waited for the calls before them, or because the endpoint closed
	// first. The connections' counters (Connection.Stats) count them.
	IOReportsDropped uint64
	// DroppedLogEntries are the endpoint's log entries that were not
	// written: the failures of OnData and of the IOMetrics calls, which
	// its log lane writes off the delivery goroutines, when 256 entries
	// waited for the logger, or when Close or Shutdown stopped the lane
	// first.
	DroppedLogEntries uint64
	// ReceiveErrors are reads from the socket that failed (such as an ICMP
	// error the system reports on it); SendErrors are datagrams of the
	// endpoint's connections that were not sent. Both are logged at Debug
	// level off the cyclic goroutines, one entry for those since the
	// previous one, with the latest error.
	ReceiveErrors, SendErrors uint64
}

// Stats returns the endpoint's counters. Reading them costs a few atomic
// loads; counting them costs the receiving goroutine one atomic add per
// dropped datagram.
func (e *Endpoint) Stats() EndpointStats {
	st := EndpointStats{Malformed: e.malformed.Load(), UnknownConnection: e.unknown.Load()}
	if e.drops != nil {
		st.DropReportsCoalesced, st.DropReportsDropped = e.drops.counts()
	}
	if e.io != nil {
		st.IOReportsDropped = e.io.droppedReports()
	}
	st.DroppedLogEntries = e.logLane.Dropped()
	f := e.errs.counts()
	st.ReceiveErrors, st.SendErrors = f[faultReceive], f[faultSend]
	return st
}

// EndpointOption configures an [Endpoint]. [Listen] and [ListenConn] return
// the error of an option with a value that it cannot have.
type EndpointOption func(*endpointOptions) error

type endpointOptions struct {
	log          *logx.Logger
	metrics      ethernetip.IOMetrics
	mcastIf      *net.Interface // WithMulticastInterface
	closeTimeout time.Duration  // WithCloseTimeout
}

func applyOptions(opts []EndpointOption) (endpointOptions, error) {
	o := endpointOptions{closeTimeout: DefaultCloseTimeout}
	for _, opt := range opts {
		if err := opt(&o); err != nil {
			return o, err
		}
	}
	return o, nil
}

// WithLogger sets the endpoint's logger.
func WithLogger(l ethernetip.Logger) EndpointOption {
	return func(o *endpointOptions) error { o.log = logx.New(l, "io"); return nil }
}

// WithMetrics sets the endpoint's metrics; only a value that implements
// [ethernetip.IOMetrics] is used. Its methods are called off the cyclic
// goroutines, on goroutines of the endpoint's that Close and Shutdown
// wait for within their bound and count past it (Abandoned); no call
// starts once they returned.
func WithMetrics(m ethernetip.Metrics) EndpointOption {
	return func(o *endpointOptions) error { o.metrics, _ = m.(ethernetip.IOMetrics); return nil }
}

// WithMulticastInterface sets the interface the endpoint sends multicast
// from and joins groups on, when a connection does not name one
// (Config.Interface). By default an endpoint bound to one address uses
// that address's interface, and one bound to the wildcard address leaves
// the choice to the system (the interface of the default route). Note that
// an endpoint bound to a unicast address does not receive multicast on
// most systems: a consuming endpoint binds the wildcard address.
func WithMulticastInterface(ifi *net.Interface) EndpointOption {
	return func(o *endpointOptions) error { o.mcastIf = ifi; return nil }
}

// DefaultCloseTimeout is how long Close and Shutdown, of an endpoint or of
// a connection, wait for application code in progress without
// WithCloseTimeout.
const DefaultCloseTimeout = 5 * time.Second

// WithCloseTimeout sets how long Close and Shutdown, of the endpoint or of
// a connection, wait for application code in progress (OnTimeout, OnData,
// IOMetrics, the logger) before they abandon it: see Endpoint.Shutdown.
// It bounds Shutdown whatever its context. A d that is not positive is an
// error (ethernetip.ErrInvalidOption), as for the client, the server and the
// scanner.
func WithCloseTimeout(d time.Duration) EndpointOption {
	return func(o *endpointOptions) error {
		if d <= 0 {
			return fmt.Errorf("%w: close timeout %v", ethernetip.ErrInvalidOption, d)
		}
		o.closeTimeout = d
		return nil
	}
}

// Listen opens an endpoint on a UDP address, "host:2222" or ":0" for any
// port.
func Listen(addr string, opts ...EndpointOption) (*Endpoint, error) {
	o, err := applyOptions(opts)
	if err != nil {
		return nil, err
	}
	ua, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: I/O address %q: %w", ethernetip.ErrInvalidOption, addr, err)
	}
	c, err := net.ListenUDP("udp4", ua)
	if err != nil {
		return nil, fmt.Errorf("implicit: %w", err) // listen udp4 <addr>: ...
	}
	return newEndpoint(c, o), nil
}

// Conn is the socket of an endpoint. A *net.UDPConn is one; an application
// supplies another to share one UDP port between endpoints, of its process
// or of others (each routes the datagrams it receives with Decode and
// Endpoint.Consumes). A read returns one whole datagram and its sender.
//
// A Conn that is not a *net.UDPConn is application code, run as the
// endpoint runs its callbacks: ReadFromUDPAddrPort on the endpoint's
// receiving goroutine and WriteToUDPAddrPort on the cyclic goroutines of
// its connections, concurrently, and the methods of a MulticastConn and
// Close in order on a goroutine of the endpoint's own; never under the
// endpoint's lock, and never on the caller of Close or Shutdown, which
// stop waiting for a call that has not returned at their bound and count
// it (Abandoned). The endpoint always closes the Conn: when Shutdown
// stopped waiting for an earlier JoinGroup or LeaveGroup, it leaves the
// groups still joined and closes the Conn once that call returned
// (AbandonedRunning counts it until then). After Close a read returns an error, which ends the
// receiving goroutine. LocalAddr is called once, by ListenConn, and
// returns the address the endpoint's peers send to, a *net.UDPAddr: a
// server announces its port in a Sockaddr Info item when it is not 2222.
// The methods may call the endpoint's Consumes, LocalAddr, Stats and
// Connections.
type Conn interface {
	ReadFromUDPAddrPort(b []byte) (n int, addr netip.AddrPort, err error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	LocalAddr() net.Addr
	Close() error
}

// MulticastConn is a Conn that joins multicast groups and chooses the
// interface of its multicast datagrams itself. An endpoint on a
// *net.UDPConn sets those socket options; an endpoint on another Conn calls
// these methods, and opens no multicast connection when its Conn is not a
// MulticastConn (ErrUnsupported). The address ifaddr is an interface's IPv4
// address, or 0.0.0.0 for the system's choice. SetMulticastInterface is
// called by ListenConn. The endpoint counts its joins: it joins a group on
// an interface once and leaves it when its last connection on it closes,
// and Close of the endpoint leaves the groups it still holds before it
// closes the Conn. Open of a multicast consumer waits for JoinGroup until
// the endpoint's close timeout (WithCloseTimeout), and fails with
// ErrTimeout past it; a JoinGroup that succeeds later is left. While 16
// joins have not returned, Open of a consumer of another group fails with
// ErrBusy.
type MulticastConn interface {
	Conn
	JoinGroup(group, ifaddr netip.Addr) error
	LeaveGroup(group, ifaddr netip.Addr) error
	SetMulticastInterface(ifaddr netip.Addr) error
}

// ListenConn returns an endpoint serving an open UDP socket, a *net.UDPConn or
// a Conn of the application's: the counterpart of Listen for a socket the
// application opened. It fails with ethernetip.ErrInvalidOption when c is nil
// (also a nil *net.UDPConn) or an option has a value that it cannot have; c is
// then still the caller's. Otherwise the endpoint owns c and closes it on Close.
// ListenConn calls the Conn's LocalAddr, and the SetMulticastInterface of a
// MulticastConn, on its caller.
func ListenConn(c Conn, opts ...EndpointOption) (*Endpoint, error) {
	if uc, ok := c.(*net.UDPConn); c == nil || ok && uc == nil {
		return nil, fmt.Errorf("%w: implicit: nil Conn", ethernetip.ErrInvalidOption)
	}
	o, err := applyOptions(opts)
	if err != nil {
		return nil, err
	}
	return newEndpoint(c, o), nil
}

func newEndpoint(c Conn, o endpointOptions) *Endpoint {
	e := &Endpoint{endpointOptions: o, conn: c, conns: map[uint32][]*Connection{}, all: map[*Connection]struct{}{}, groups: map[membership]*member{},
		closing: make(chan struct{}), held: map[membership]struct{}{}, abandonedConns: map[*Connection]struct{}{},
		closeDone: make(chan struct{})}
	e.logLane = logx.NewLane(&e.lanes)
	e.laneLog = e.log.OnLane(e.logLane)
	if e.metrics != nil {
		e.drops = newDropReports(e)
		e.io = newIOReports(e)
	}
	e.errs = newFaultReports(e)
	e.addr = connAddr(c)
	if _, own := c.(*net.UDPConn); !own {
		e.lane = newConnLane(e)
		e.closeErr = make(chan error, 1)
	}
	// An endpoint bound to one address sends and joins multicast on that
	// address's interface rather than the one of the default route.
	ip := e.LocalAddr().Addr().Unmap()
	if e.mcastIf != nil {
		ip = interfaceAddr(e.mcastIf)
	}
	if ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() {
		if err := e.setMulticastInterface(ip); err != nil {
			e.log.Warn("multicast interface not set", "addr", ip, "err", err)
		} else {
			e.local = ip
		}
	}
	w := e.wg.Add()
	go e.receive(c, w)
	return e
}

// LocalAddr returns the address the endpoint is bound to, as its Conn
// reported it when the endpoint was made.
func (e *Endpoint) LocalAddr() netip.AddrPort { return e.addr }

// connAddr returns the address of c: that of a *net.UDPAddr, or one read
// from the text of another net.Addr.
func connAddr(c Conn) netip.AddrPort {
	a := c.LocalAddr()
	if ua, ok := a.(*net.UDPAddr); ok {
		return ua.AddrPort()
	}
	if a == nil {
		return netip.AddrPort{}
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

// Consumes reports whether a connection of the endpoint consumes the
// datagrams that carry the connection ID id: those the endpoint hands to a
// connection rather than dropping as DropUnknownConnection. A Conn that
// shares its port with other endpoints routes each datagram it receives
// with it, from the ID Decode gives. It is safe to call from the Conn's
// ReadFromUDPAddrPort.
func (e *Endpoint) Consumes(id uint32) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.conns[id]) > 0
}

// Close closes the endpoint and every connection on it: Shutdown with no
// deadline of the caller's, bounded by WithCloseTimeout (5 s by default).
// It returns the error of closing the socket; Abandoned counts the
// goroutines it stopped waiting for.
func (e *Endpoint) Close() error {
	_, _, err := e.shutdown(context.Background())
	return err
}

// Shutdown closes the endpoint and every connection on it. It waits for
// the goroutines of the endpoint and of its connections until ctx ends or
// WithCloseTimeout (5 s by default) passed, whichever comes first: a ctx
// without a deadline is bounded too. Of those goroutines, the application
// code runs on the connections' OnTimeout and OnData goroutines and on the
// goroutines that call IOMetrics and log off the cyclic ones; the
// receiving and production goroutines run none. Past the bound Shutdown
// still waits for the library's own work, but no longer for application
// code in progress: its goroutine is counted (Abandoned, AbandonedRunning)
// and nothing it returns is used; nothing is delivered or reported once
// Shutdown returned. Called from application code that the endpoint or
// another component of the library called (OnTimeout, OnData, a metrics
// hook, the logger), Shutdown does not wait for the one goroutine left
// inside application code, which may be its caller: it counts it as
// abandoned at once. When it abandoned goroutines, Shutdown returns an
// error that matches ethernetip.ErrClosed and the error of the bound that
// ended, when one did, with their number; otherwise the error of closing
// the socket. Shutdown runs no application code on its caller. Close is
// safe to call more than once and from multiple goroutines, and so is
// Shutdown: a later call waits for the first to return, within its own
// bound, and then returns nil (past its bound, an error that matches
// ErrClosed and ctx's error); called from application code that the
// library runs, it returns nil at once. The methods of a Conn of the application's
// are application code: Shutdown waits for them within its bound, off its
// caller, also when called from application code (a Conn may not close its
// endpoint), and returns the error of its Close, or one that matches
// ErrClosed and ErrTimeout when it did not return in time.
func (e *Endpoint) Shutdown(ctx context.Context) error {
	n, cause, err := e.shutdown(ctx)
	if n > 0 {
		return abandonedError(n, cause)
	}
	return err
}

// abandonedError is the error of a Shutdown that abandoned n goroutines
// inside application code; cause is the error of the bound that ended, nil
// when none did (Shutdown called from application code).
func abandonedError(n uint64, cause error) error {
	if cause == nil {
		return fmt.Errorf("%w: %d goroutines abandoned in application code", ethernetip.ErrClosed, n)
	}
	return fmt.Errorf("%w: %w: %d goroutines abandoned in application code", ethernetip.ErrClosed, cause, n)
}

// shutdown is Shutdown; it returns the number of goroutines it abandoned,
// the error of the bound that ended (nil when none did), and the error of
// closing the socket.
func (e *Endpoint) shutdown(ctx context.Context) (n uint64, cause, err error) {
	ctx, cancel := context.WithTimeout(ctx, e.closeTimeout)
	defer cancel()
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		if err := closewait.Wait(ctx, e.closeDone, appframe.Inside()); err != nil {
			return 0, nil, fmt.Errorf("%w: the first Shutdown has not returned: %w", ethernetip.ErrClosed, err)
		}
		return 0, nil, nil
	}
	e.closed = true
	defer close(e.closeDone)
	close(e.closing)
	// Every connection, those that only produce too.
	conns := make([]*Connection, 0, len(e.all))
	for c := range e.all {
		conns = append(conns, c)
	}
	e.groups = map[membership]*member{}
	e.mu.Unlock()
	// Every connection stops before the first is waited for: application
	// code that takes the whole bound keeps no other connection producing.
	first := make([]bool, len(conns))
	for i, c := range conns {
		first[i] = c.stop()
	}
	for i, c := range conns {
		m, _ := c.finish(ctx, first[i]) // a close of it in progress reports for itself
		n += m
	}
	if e.lane == nil {
		// Closing a socket of its own drops its memberships.
		err = e.conn.Close()
	} else {
		// A Conn of the application's may share its socket with other
		// endpoints: the lane leaves the groups it holds when it gets
		// there (a join in progress included), then closes the Conn, off
		// the caller. The lane runs this last operation even when
		// Shutdown abandoned it on an earlier one.
		e.lane.add(func() {
			e.mu.Lock()
			held := make([]membership, 0, len(e.held))
			for m := range e.held {
				held = append(held, m)
			}
			e.mu.Unlock()
			for _, m := range held {
				e.leaveOn(m)
			}
			e.closeErr <- e.conn.Close()
		}, true)
	}
	n += uint64(e.wg.WaitOthers(ctx))
	n += uint64(e.connWG.WaitOthers(ctx))
	// After the receiving goroutine: nothing is dropped any more. The
	// lanes stop before their group is waited for: a call in progress is
	// waited for within the bound, and abandoned and counted past it.
	if e.drops != nil {
		e.drops.close()
		e.io.close()
	}
	e.errs.close()
	// The entries logged while closing (a LeaveGroup that failed) are
	// written within the bound, as the server's are.
	e.logLane.Drain(ctx)
	e.logLane.Close()
	n += uint64(e.lanes.Wait(ctx))
	if e.lane != nil {
		select {
		case err = <-e.closeErr:
		default:
			err = fmt.Errorf("%w: %w: the Conn's Close did not return within the bound", ethernetip.ErrClosed, ethernetip.ErrTimeout)
		}
	}
	return n, context.Cause(ctx), err
}

// Abandoned returns the number of goroutines of the endpoint and of its
// connections that Close and Shutdown (of the endpoint or of a connection)
// stopped waiting for because they were inside application code past
// their bound, or because they were left inside application code when
// Close or Shutdown was called from application code. It is cumulative.
func (e *Endpoint) Abandoned() uint64 {
	return e.wg.Abandoned() + e.connWG.Abandoned() + e.lanes.Abandoned() + e.connAbandoned.Load()
}

// AbandonedRunning returns the number of the goroutines Abandoned counts
// whose application code has not returned yet.
func (e *Endpoint) AbandonedRunning() uint64 {
	n := e.wg.AbandonedRunning() + e.connWG.AbandonedRunning() + e.lanes.AbandonedRunning()
	e.mu.Lock()
	defer e.mu.Unlock()
	for c := range e.abandonedConns {
		m := c.AbandonedRunning()
		if m == 0 {
			// Its goroutines start no application code any more.
			delete(e.abandonedConns, c)
		}
		n += m
	}
	return n
}

// connAbandons counts the n goroutines of c that a Close or Shutdown
// abandoned.
func (e *Endpoint) connAbandons(c *Connection, n uint64) {
	e.connAbandoned.Add(n)
	e.mu.Lock()
	defer e.mu.Unlock()
	// Those whose application code returned since are not kept until
	// somebody asks (AbandonedRunning).
	for o := range e.abandonedConns {
		if o.AbandonedRunning() == 0 {
			delete(e.abandonedConns, o)
		}
	}
	e.abandonedConns[c] = struct{}{}
}

// datagramReader is the endpoint's socket as receive reads it.
type datagramReader interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
}

// maxErrorBurst is the number of failed reads in a row after which the
// receiving goroutine pauses for a millisecond, so that a socket that
// keeps failing does not keep it spinning.
const maxErrorBurst = 64

// receive reads the endpoint's datagrams. It runs no application code but
// the read of a Conn of the application's, inside w's App: the
// connections deliver their data on goroutines of their own (OnData), and
// drops, IOMetrics and socket errors are reported off it.
func (e *Endpoint) receive(c datagramReader, w *workers.Worker) {
	defer e.wg.Done(w)
	buf := make([]byte, 65536)
	burst := 0
	var (
		n    int
		from netip.AddrPort
		err  error
	)
	read := func() { n, from, err = c.ReadFromUDPAddrPort(buf) }
	for {
		if e.lane == nil {
			read()
		} else if !w.App(read) {
			// A Conn of the application's is application code: past the
			// bound of Shutdown its read is abandoned and counted.
			return
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) || e.isClosed() {
				// A Conn of the application's may report its end with
				// another error.
				return
			}
			// Errors such as ICMP port unreachable reported on the socket do
			// not end the endpoint, nor does a read deadline that the
			// application left on it.
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				e.errs.add(faultReceive, err)
			}
			if burst++; burst == maxErrorBurst {
				burst = 0
				time.Sleep(time.Millisecond)
			}
			continue
		}
		burst = 0
		e.handle(from, buf[:n])
	}
}

// isClosed reports whether Close or Shutdown was called.
func (e *Endpoint) isClosed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closed
}

func (e *Endpoint) handle(from netip.AddrPort, b []byte) {
	m, err := Decode(b)
	if err != nil {
		e.malformed.Add(1)
		e.drop(from, 0, DropMalformed)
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
		e.drop(from, m.ConnID, DropUnknownConnection)
		return
	}
	for _, c := range cs {
		c.consume(from, m, len(b))
	}
}

// drop reports a dropped datagram, with connection ID id (0 when it did not
// decode), to IOMetrics.OnIODropped or OnIODroppedConn, off the receiving
// goroutine (dropReports).
func (e *Endpoint) drop(from netip.AddrPort, id uint32, reason string) {
	if e.drops != nil {
		e.drops.add(from, id, reason)
	}
}

// send sends b to dst on the goroutine of w, a connection's. The write of a
// Conn of the application's runs inside w's App; when w was abandoned it
// writes nothing and returns ErrClosed.
func (e *Endpoint) send(w *workers.Worker, dst netip.AddrPort, b []byte) error {
	if e.lane == nil {
		return e.write(dst, b)
	}
	var err error
	if !w.App(func() { err = e.write(dst, b) }) {
		return ethernetip.ErrClosed
	}
	return err
}

func (e *Endpoint) write(dst netip.AddrPort, b []byte) error {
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

// member is a multicast membership of the endpoint, counted over its
// connections (under mu). On a Conn of the application's the lane joins
// it: done is closed when JoinGroup returned, err is its error, and joined
// is set when it succeeded.
type member struct {
	n      int
	done   chan struct{}
	err    error
	joined bool
}

// join makes the endpoint's socket receive datagrams to a multicast group
// on an interface (IP_ADD_MEMBERSHIP on the socket itself, so that the
// group's datagrams to the endpoint's port arrive where the unicast ones
// do). Joins are counted per group and interface: the membership is left
// when the last connection that joined it closes. On a Conn of the
// application's the lane calls JoinGroup, never under mu; join waits for
// it until the endpoint's close timeout, then fails with ErrTimeout (a
// JoinGroup that succeeds later is left at once).
func (e *Endpoint) join(m membership) error {
	if !m.group.Is4() || !m.group.IsMulticast() {
		return fmt.Errorf("%w: %s is not an IPv4 multicast group", ethernetip.ErrInvalidOption, m.group)
	}
	mc, isMC := e.conn.(MulticastConn)
	if e.lane != nil && !isMC {
		return fmt.Errorf("%w: multicast on an endpoint whose Conn is not a MulticastConn", ethernetip.ErrUnsupported)
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return ethernetip.ErrClosed
	}
	g := e.groups[m]
	if g == nil && e.lane != nil && e.pending >= maxPendingJoins {
		e.mu.Unlock()
		return fmt.Errorf("%w: %d joins of the Conn have not returned", ethernetip.ErrBusy, maxPendingJoins)
	}
	if g == nil {
		g = &member{done: make(chan struct{})}
		if e.lane == nil {
			// The socket option of a socket of the endpoint's own.
			if err := setMembership(e.conn.(*net.UDPConn), m.group, m.ifaddr, true); err != nil {
				e.mu.Unlock()
				return err
			}
			g.joined = true
			close(g.done)
		} else {
			e.pending++
			e.lane.add(func() { e.joinOn(mc, m, g) }, false)
		}
		e.groups[m] = g
	}
	g.n++
	joined := g.joined
	e.mu.Unlock()
	if joined {
		return nil
	}
	t := time.NewTimer(e.closeTimeout)
	defer t.Stop()
	var err error
	select {
	case <-g.done:
		if g.err == nil {
			return nil
		}
		err = g.err
	case <-e.closing:
		err = ethernetip.ErrClosed
	case <-t.C:
		err = fmt.Errorf("%w: JoinGroup did not return within %v", ethernetip.ErrTimeout, e.closeTimeout)
	}
	e.mu.Lock()
	e.release(m, g)
	e.mu.Unlock()
	return err
}

// maxPendingJoins bounds the memberships whose JoinGroup has not returned:
// while one hangs, the lane holds the others, and a reopen that asks for
// another group each time would grow the queue without it.
const maxPendingJoins = 16

// joinOn calls JoinGroup on the lane, and leaves the group at once when no
// connection holds it any more (join gave up, or the endpoint closed).
func (e *Endpoint) joinOn(mc MulticastConn, m membership, g *member) {
	err := mc.JoinGroup(m.group, m.ifaddr)
	e.mu.Lock()
	e.pending--
	g.err = err
	g.joined = err == nil
	if g.joined {
		e.held[m] = struct{}{}
	}
	close(g.done)
	orphan := false
	if err != nil || g.n == 0 || e.closed {
		// Once closed, Shutdown's last operation leaves it.
		orphan = err == nil && !e.closed
		if e.groups[m] == g {
			delete(e.groups, m)
		}
	}
	e.mu.Unlock()
	if orphan {
		e.leaveOn(m)
	}
}

// leaveOn calls LeaveGroup on the lane.
func (e *Endpoint) leaveOn(m membership) {
	err := e.conn.(MulticastConn).LeaveGroup(m.group, m.ifaddr)
	e.mu.Lock()
	delete(e.held, m)
	e.mu.Unlock()
	if err != nil {
		e.laneLog.Warn("multicast group not left", "group", m.group, "err", err)
	}
}

func (e *Endpoint) leave(m membership) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if g := e.groups[m]; g != nil {
		e.release(m, g)
	}
}

// release ends one connection's hold on g; mu is held. The last one
// leaves a joined membership: the socket option of a socket of the
// endpoint's own, the lane for a Conn of the application's. A join in
// progress is left by joinOn when it returns.
func (e *Endpoint) release(m membership, g *member) {
	if e.groups[m] != g || g.n == 0 {
		return
	}
	g.n--
	if g.n > 0 || !g.joined {
		return
	}
	// Not closed: Shutdown empties groups when it closes the endpoint.
	delete(e.groups, m)
	if e.lane == nil {
		// Linux matches the membership to drop by its interface: leave on
		// the one joined.
		_ = setMembership(e.conn.(*net.UDPConn), m.group, m.ifaddr, false)
		return
	}
	e.lane.add(func() { e.leaveOn(m) }, false)
}

// setMulticastInterface makes the endpoint's socket send multicast
// datagrams from the interface of ifaddr.
func (e *Endpoint) setMulticastInterface(ifaddr netip.Addr) error {
	switch c := e.conn.(type) {
	case *net.UDPConn:
		return multicastInterface(c, ifaddr)
	case MulticastConn:
		return c.SetMulticastInterface(ifaddr)
	}
	return fmt.Errorf("%w: multicast on an endpoint whose Conn is not a MulticastConn", ethernetip.ErrUnsupported)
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
