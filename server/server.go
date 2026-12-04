// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/goid"
	"github.com/otfabric/go-ethernetip/internal/logx"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// Server is an EtherNet/IP target (adapter): it accepts sessions on TCP,
// answers ListIdentity and ListServices on UDP, routes explicit requests to
// its objects through the Message Router, and opens Class 0, 1 and 3
// connections for originators through its Connection Manager.
//
// Create it with [New], add assemblies and objects, then call
// [Server.ListenAndServe] (or [Server.Listen] and [Server.Serve]). A Server
// is safe for concurrent use; objects and assemblies can be changed while
// it serves.
type Server struct {
	opts options
	log  *logx.Logger
	sm   ethernetip.ServerMetrics

	jitterState atomic.Uint64 // see jitter
	connSeq     atomic.Uint64 // numbers the TCP connections (Peer.Conn)

	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	objects   map[cip.Class]Object
	symbols   SymbolHandler
	sessions  map[uint32]*session
	conns     map[*session]bool // every TCP connection, registered or not
	tcp       net.Listener
	udp       *net.UDPConn
	io        *implicit.Endpoint
	ownIO     bool
	listening bool
	closed    bool
	// wg counts the server's goroutines and the application code they
	// run: Shutdown joins them within its bound (internal/workers).
	wg workers.Group

	identity   *identityObject
	assemblies *assemblyObject
	cm         *connectionManager
	tcpip      *StandardObject
	ttl        uint8
	inactivity time.Duration

	// pendingDiscovery counts the delayed UDP replies waiting in timers.
	pendingDiscovery atomic.Int32
	// limitRefused counts the TCP connections refused at
	// LimitTCPConnections and not reported yet; limitReporting is held by
	// the one goroutine reporting them (refuseOverLimit), and limitRemote
	// is the address of the latest.
	limitRefused   atomic.Uint64
	limitReporting atomic.Bool
	limitRemote    atomic.Pointer[net.Addr]
	// udpDecisions counts the Authorizer's decisions on UDP discovery
	// requests in progress, each on a goroutine of its own, at most
	// maxUDPDecisions, and udpPlaces their senders' shares; udpEvents
	// reports the security events of the UDP socket and udpRefused logs
	// its refusals, both off its goroutine.
	udpDecisions atomic.Int32
	udpPlaces    udpDecisionPlaces
	udpEvents    *eventLane
	// reports reports the connections that end by timeout, off the
	// goroutines that detect it (reportLane).
	reports    *reportLane
	udpRefused *udpRefusals
	// delayed are the timers of the delayed UDP replies, by a sequence
	// number; under mu. Close stops them.
	delayed    map[uint64]delayedReply
	delayedSeq uint64
}

// New returns a server with the standard objects: Identity, Message Router,
// Assembly (without instances), Connection Manager, Port, TCP/IP Interface
// and Ethernet Link.
func New(opts ...Option) (*Server, error) {
	o := defaultOptions()
	for _, opt := range opts {
		if err := opt(&o); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	var seed [8]byte
	_, _ = rand.Read(seed[:])
	s := &Server{
		opts:       o,
		log:        logx.New(o.logger, "server"),
		ctx:        ctx,
		cancel:     cancel,
		objects:    map[cip.Class]Object{},
		sessions:   map[uint32]*session{},
		conns:      map[*session]bool{},
		ttl:        1,
		inactivity: o.inactivity,
	}
	s.sm, _ = o.metrics.(ethernetip.ServerMetrics)
	s.udpEvents = &eventLane{s: s, wake: make(chan struct{}, 1)}
	s.reports = newReportLane(s)
	s.udpRefused = newUDPRefusals(s)
	s.identity = newIdentityObject(s)
	s.assemblies = newAssemblyObject(s)
	s.cm = newConnectionManager(s)
	s.objects[cip.ClassIdentity] = s.identity
	s.objects[cip.ClassMessageRouter] = newMessageRouter(s)
	s.objects[cip.ClassAssembly] = s.assemblies
	s.objects[cip.ClassConnectionManager] = s.cm
	s.objects[cip.ClassPort] = newPortObject(s)
	s.tcpip = newTCPIPObject(s)
	s.objects[cip.ClassTCPIPInterface] = s.tcpip
	s.objects[cip.ClassEthernetLink] = newEthernetLinkObject(s)
	s.jitterState.Store(binary.LittleEndian.Uint64(seed[:]))
	return s, nil
}

// RegisterObject adds an object class, or replaces the one with the same
// class code (the standard objects too).
func (s *Server) RegisterObject(o Object) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[o.Class()] = o
}

// Object returns the object of class c, or nil.
func (s *Server) Object(c cip.Class) Object {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.objects[c]
}

// Classes returns the class codes of the registered objects, sorted.
func (s *Server) Classes() []cip.Class {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]cip.Class, 0, len(s.objects))
	for c := range s.objects {
		out = append(out, c)
	}
	slices.Sort(out)
	return out
}

// HandleSymbols sets the handler of requests whose path starts with a
// symbol segment; without one they are refused with path destination
// unknown.
func (s *Server) HandleSymbols(h SymbolHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.symbols = h
}

// Identity returns the identity the server reports.
func (s *Server) Identity() cip.Identity { return s.identity.get() }

// SetIdentityStatus sets the status word of the Identity object.
func (s *Server) SetIdentityStatus(st cip.IdentityStatus) { s.identity.setStatus(st) }

// ListenAndServe listens on addr for TCP sessions, on the same host and
// port over UDP for ListIdentity and ListServices (44818 by default; not
// with WithTLS), and on the I/O address (WithIOAddress, default UDP port
// 2222 of the same host), and serves until Close. addr defaults to port
// 44818 (2221 with WithTLS) when it has no port. It returns
// ethernetip.ErrClosed after Close.
func (s *Server) ListenAndServe(addr string) error {
	if err := s.Listen(addr); err != nil {
		return err
	}
	return s.Serve()
}

// Listen opens the server's sockets without serving them yet: the TCP
// listener on addr, a UDP socket on the same host and port (no error when
// it is taken, as by another server on the same host; ListIdentity is then
// served over TCP only), and the I/O endpoint. With WithTLS there is no
// UDP socket: the UDP side of the TLS port is EtherNet/IP over DTLS, which
// the library does not implement, and ListIdentity is served over the TLS
// connection only (UseListeners takes a UDP socket of the application's,
// such as one on port 44818).
func (s *Server) Listen(addr string) error {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		port := encap.TCPPort
		if s.opts.tls != nil {
			port = encap.SecurePort
		}
		addr = net.JoinHostPort(addr, strconv.Itoa(port))
	}
	host, _, _ := net.SplitHostPort(addr)
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	if s.opts.tls != nil {
		l = tls.NewListener(l, s.opts.tls)
	}
	// The UDP socket of the explicit port first, then the I/O endpoint: an
	// I/O endpoint on an ephemeral port could otherwise take the explicit
	// port's number (Windows hands out the same numbers for TCP and UDP),
	// and ListIdentity over UDP would be off for no visible reason.
	_, tcpPort, _ := net.SplitHostPort(l.Addr().String())
	var udp *net.UDPConn
	// With TLS the port is EtherNet/IP over TLS, and its UDP side is
	// EtherNet/IP over DTLS (IANA, ethernet-ip-s): no plain encapsulation
	// is served there.
	if s.opts.tls != nil {
		s.log.Debug("TLS: ListIdentity over UDP not served on the TLS port")
	} else if ua, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, tcpPort)); err == nil {
		if udp, err = net.ListenUDP("udp4", ua); err != nil {
			s.log.Warn("UDP explicit port not available: ListIdentity over UDP disabled", "error", err)
			udp = nil
		}
	}
	ioAddr := s.opts.ioAddr
	if ioAddr == "" {
		ioAddr = net.JoinHostPort(host, strconv.Itoa(encap.IOPort))
	}
	ep, err := implicit.Listen(ioAddr, implicit.WithLogger(s.opts.logger), implicit.WithMetrics(s.opts.metrics), implicit.WithCloseTimeout(s.opts.closeTimeout))
	if err != nil {
		_ = l.Close()
		if udp != nil {
			_ = udp.Close()
		}
		return fmt.Errorf("I/O endpoint: %w", err)
	}
	return s.serveOn(l, udp, ep, true)
}

// UseListeners makes the server serve sockets the application opened: a
// TCP (or TLS) listener, an optional UDP socket for ListIdentity, and the
// I/O endpoint, which the server shares with others (it is not closed by
// the server). Call Serve next. The server calls the listener's methods
// without holding its own lock: they may call the server.
func (s *Server) UseListeners(l net.Listener, udp *net.UDPConn, io *implicit.Endpoint) error {
	if l == nil || io == nil {
		return invalidOption("nil listener or I/O endpoint")
	}
	return s.serveOn(l, udp, io, false)
}

func (s *Server) serveOn(l net.Listener, udp *net.UDPConn, ep *implicit.Endpoint, ownIO bool) error {
	s.mu.Lock()
	if !s.closed && !s.listening {
		s.tcp, s.udp, s.io, s.ownIO, s.listening = l, udp, ep, ownIO, true
		s.mu.Unlock()
		return nil
	}
	closed := s.closed
	s.mu.Unlock()
	// After unlocking: l may be the application's listener (UseListeners),
	// whose Close is application code.
	_ = l.Close()
	if udp != nil {
		_ = udp.Close()
	}
	if ownIO {
		_ = ep.Close()
	}
	if closed {
		return ethernetip.ErrClosed
	}
	return invalidOption("server already listening")
}

// Serve serves the sockets opened by Listen or UseListeners until Close,
// and returns ethernetip.ErrClosed.
func (s *Server) Serve() error {
	s.mu.Lock()
	l, udp := s.tcp, s.udp
	if s.closed {
		// Close may already be waiting for the goroutines: none may start.
		s.mu.Unlock()
		return ethernetip.ErrClosed
	}
	if !s.listening {
		s.mu.Unlock()
		return invalidOption("Serve before Listen")
	}
	w := s.wg.Add()
	app := !s.ownIO // the listener of UseListeners is the application's
	s.mu.Unlock()
	defer s.wg.Done(w)
	if udp != nil {
		uw := s.wg.Add()
		go s.serveUDP(udp, uw)
	}
	s.log.Info("serving", "tcp", l.Addr().String(), "io", s.io.LocalAddr().String())
	var delay time.Duration
	for {
		c, err := s.accept(w, l, app)
		if err != nil {
			if s.ctx.Err() != nil {
				return ethernetip.ErrClosed
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				time.Sleep(delay)
				continue
			}
			return err
		}
		delay = 0
		cw := s.wg.Add()
		go s.serveConn(c, cw)
	}
}

// Addr returns the TCP address the server listens on, or nil before
// Listen.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	l := s.tcp
	s.mu.Unlock()
	if l == nil {
		return nil
	}
	// After unlocking: l may be the application's listener (UseListeners).
	return l.Addr()
}

// UDPAddr returns the address of the UDP explicit socket, or nil.
func (s *Server) UDPAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.udp == nil {
		return nil
	}
	return s.udp.LocalAddr()
}

// IOAddr returns the address of the I/O endpoint.
func (s *Server) IOAddr() netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.io == nil {
		return netip.AddrPort{}
	}
	return s.io.LocalAddr()
}

// Close stops the server: Shutdown bounded by WithCloseTimeout (5 s by
// default). It returns nil; Abandoned counts the goroutines it stopped
// waiting for.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), s.opts.closeTimeout)
	defer cancel()
	_ = s.Shutdown(ctx)
	return nil
}

// Shutdown stops the server: listeners close, sessions end, every
// connection is closed. It waits for the server's goroutines to end, the
// request handlers in progress included, until ctx ends. Past that bound
// it still waits for the library's own work, which ends once the sockets
// are closed, but no longer for the goroutines inside application code (a
// request handler, Object.ServeCIP, the Authorizer, a TLS handshake and
// its callbacks, an application listener's Accept, a security event, a
// metrics hook): they are counted (Abandoned), what they return is not
// used (no reply is sent, a decision refuses, a handshake fails), and no
// application code starts on the server's goroutines once Shutdown
// returned. It then returns an error that matches ethernetip.ErrClosed
// and ctx's error, with the number abandoned, and logs it.
//
// Shutdown called on a session goroutine, from a handler, does not wait for
// that goroutine, which ends when the handler returns. Nor does it wait for
// the Authorizer's decisions on UDP discovery requests, for the security
// events of the UDP socket or for a report of LimitTCPConnections in
// progress: they are counted until they return, what they decide is not
// answered, and no such report starts once Shutdown returned. The reports
// of the connections Shutdown ends, and of those that timed out before
// (security events, ServerMetrics, logging), are made on a goroutine of
// the server's own, never on Shutdown's caller, until ctx ends; those
// still waiting then are dropped and counted (DroppedReports), and one in
// progress is counted until it returns. Shutdown and Close are
// idempotent: a second call returns nil at once.
func (s *Server) Shutdown(ctx context.Context) error {
	caller := goid.ID()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.cancel()
	s.cm.shutdown.Store(true)
	l, udp, ep, ownIO := s.tcp, s.udp, s.io, s.ownIO
	// Every TCP connection, not only the registered ones: one that never
	// registers would otherwise hold Close until its inactivity timeout.
	sessions := make([]*session, 0, len(s.conns))
	var own *session
	for ss := range s.conns {
		sessions = append(sessions, ss)
		if caller != 0 && ss.goroutine == caller {
			own = ss
		}
	}
	delayed := s.delayed
	s.delayed = nil
	s.mu.Unlock()
	for _, d := range delayed {
		// A timer that already fired is sending its reply; Shutdown waits
		// for it below.
		if d.t.Stop() {
			s.pendingDiscovery.Add(-1)
			s.wg.Done(d.w)
		}
	}
	if l != nil {
		_ = l.Close()
	}
	if udp != nil {
		_ = udp.Close()
	}
	for _, ss := range sessions {
		ss.close()
	}
	s.cm.closeAll(ethernetip.ErrClosed)
	var epN uint64
	if ep != nil && ownIO {
		before := ep.Abandoned()
		_ = ep.Shutdown(ctx)
		epN = ep.Abandoned() - before
	}
	// No I/O connection writes an assembly any more: the deliveries to
	// OnWrite stop, without waiting for one in progress.
	s.assemblies.closeLanes()
	if own != nil {
		// Called from a handler on the session goroutine own: it no longer
		// counts in s.wg, and reads no further request.
		own.counted = false
		s.wg.Done(own.w)
	}
	// No UDP datagram is read any more: the security events of the UDP
	// socket and the logs of its refusals stop, without waiting for one in
	// progress.
	s.udpEvents.close()
	s.udpRefused.lane.Close()
	// The reports of connections that timed out before: what the lane holds
	// is reported within the bound, the rest is dropped and counted.
	s.reports.drain(ctx)
	s.reports.close()
	if n := uint64(s.wg.Wait(ctx)) + epN; n > 0 {
		s.log.Warn("shutdown abandoned application code", "goroutines", n)
		return fmt.Errorf("%w: %w: %d goroutines abandoned in application code", ethernetip.ErrClosed, context.Cause(ctx), n)
	}
	return nil
}

// Abandoned returns the number of the server's goroutines that Close and
// Shutdown stopped waiting for because they were inside application code
// past their bound, its I/O endpoint's included when the server opened it
// (Listen).
func (s *Server) Abandoned() uint64 {
	s.mu.Lock()
	ep, own := s.io, s.ownIO
	s.mu.Unlock()
	n := s.wg.Abandoned()
	if ep != nil && own {
		n += ep.Abandoned()
	}
	return n
}

// maxTCPConns returns the limit of open TCP connections: room for the
// registered sessions, as many connections again that have not registered
// (ListIdentity over TCP, a session being refused or closing) and some
// headroom for small limits.
func (s *Server) maxTCPConns() int {
	n := s.opts.maxSessions
	if n > (math.MaxInt-16)/2 {
		return math.MaxInt
	}
	return 2*n + 16
}

// Sessions returns the number of registered sessions.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// Connections returns the open CIP connections.
func (s *Server) Connections() []ethernetip.ConnectionInfo { return s.cm.list() }

// Disconnect ends the TCP connection numbered conn (Peer.Conn): its
// session is unregistered, its Class 3 connections close, the TCP
// connection closes. It ends what the Authorizer granted with
// OpConnection and OpRegisterSession. A request being handled on it is
// not answered; its handler's context is canceled. It reports whether the
// connection was open.
func (s *Server) Disconnect(conn uint64) bool {
	s.mu.Lock()
	var found *session
	for ss := range s.conns {
		if ss.id == conn {
			found = ss
			break
		}
	}
	s.mu.Unlock()
	if found == nil {
		return false
	}
	found.byApp.Store(true)
	found.close()
	return true
}

// CloseConnection closes the CIP connection whose O->T connection ID is
// otConnID (ConnectionInfo.OTConnID), as a Forward_Close would: it ends
// what the Authorizer granted with OpForwardOpen. The connection is
// reported closed with ethernetip.ErrClosed. It reports whether the
// connection was open.
func (s *Server) CloseConnection(otConnID uint32) bool { return s.cm.closeID(otConnID) }

// IOStats returns the counters of the I/O connection whose O->T
// connection ID is otConnID: what it consumed (O->T datagrams received,
// dropped as old or from another address, duplicates) and, for a
// point-to-point connection, what it produced. A multicast production
// shared by several connections is not counted here. It reports false for
// no such I/O connection.
func (s *Server) IOStats(otConnID uint32) (implicit.Stats, bool) { return s.cm.ioStats(otConnID) }

// dispatch routes an explicit request through the Message Router.
func (s *Server) dispatch(ctx context.Context, req cip.Request, remote net.Addr, connected bool) cip.Response {
	start := time.Now()
	resp := s.route(ctx, req, remote, connected)
	if resp.Service == 0 {
		// Unconnected_Send answers with the embedded service; everything
		// else with the request's.
		resp.Service = req.Service
	}
	if m := s.sm; m != nil {
		s.callCtx(ctx, "ServerMetrics.OnHandled", func() { m.OnHandled(remote, req.Service, resp.Status, time.Since(start)) })
	}
	return resp
}

// statusHandlerFailed is the general status of the answer to a request
// whose handler did not return normally: device state conflict (0x10), as
// for a service the server cannot carry out in its present state.
const statusHandlerFailed = cip.StatusDeviceStateConflict

// call runs the application's code named name: when it does not return
// normally, the failure is logged with its stack and call returns false.
func (s *Server) call(name string, f func()) bool { return callback.Do(s.log, name, f) }

// callIn is call on the goroutine of the worker w, which accounts for the
// application's code (internal/workers): it also returns false when
// Shutdown abandoned the call past its bound, whose result is then not
// used.
func (s *Server) callIn(w *workers.Worker, name string, f func()) bool {
	ok := false
	return w.App(func() { ok = s.call(name, f) }) && ok
}

// callCtx is callIn with the worker of ctx, if any.
func (s *Server) callCtx(ctx context.Context, name string, f func()) bool {
	return s.callIn(workers.From(ctx), name, f)
}

// accept accepts the next connection of l on the goroutine of w; app is
// set for the application's listener, whose Accept is application code.
func (s *Server) accept(w *workers.Worker, l net.Listener, app bool) (net.Conn, error) {
	if !app {
		return l.Accept()
	}
	var c net.Conn
	var err error
	if !w.App(func() { c, err = l.Accept() }) {
		// Not called after Shutdown, or returned past its bound: what it
		// accepted is not served.
		if c != nil {
			_ = c.Close()
		}
		return nil, net.ErrClosed
	}
	return c, err
}

func (s *Server) route(ctx context.Context, req cip.Request, remote net.Addr, connected bool) cip.Response {
	r := &Request{Request: req, Remote: remote, Connected: connected}
	if e := exchangeOf(ctx); e != nil {
		if connected {
			r.MaxReply = e.maxReply
		}
		if e.sess != nil {
			r.Peer = e.sess.peer()
		}
	}
	if req.Path.Symbolic() {
		s.mu.Lock()
		h := s.symbols
		s.mu.Unlock()
		if h == nil {
			return cip.Response{Status: cip.StatusPathDestinationUnknown}
		}
		if resp, refused := s.decideRequest(ctx, r); refused {
			return resp
		}
		var resp cip.Response
		if !s.callCtx(ctx, "SymbolHandler.ServeSymbol", func() { resp = h.ServeSymbol(ctx, r) }) {
			return cip.Response{Status: statusHandlerFailed}
		}
		return resp
	}
	var class uint32
	i := 0
	var ok bool
	if class, ok = logicalAt(req.Path, &i, cip.LogicalClass); !ok {
		return cip.Response{Status: cip.StatusPathSegmentError}
	}
	if v, ok := logicalAt(req.Path, &i, cip.LogicalInstance); ok {
		r.Instance = v
	}
	if v, ok := logicalAt(req.Path, &i, cip.LogicalAttribute); ok {
		if v > 0xFFFF {
			return cip.Response{Status: cip.StatusPathSegmentError}
		}
		r.Attribute, r.HasAttribute = uint16(v), true
	}
	if class > math.MaxUint16 {
		// Class codes are 16-bit: a 32-bit class segment beyond them
		// addresses no object (truncated, it would address another one).
		return cip.Response{Status: cip.StatusPathDestinationUnknown}
	}
	r.Rest = req.Path[i:]
	s.mu.Lock()
	o := s.objects[cip.Class(class)]
	s.mu.Unlock()
	if o == nil {
		return cip.Response{Status: cip.StatusPathDestinationUnknown}
	}
	// Forward_Open, Large_Forward_Open and Forward_Close of the server's
	// Connection Manager are decided by the Connection Manager, with what
	// it made of the connection (OpForwardOpen, OpForwardClose), unless
	// the application replaced them (HandleService).
	if o != Object(s.cm) || r.Instance != 1 || !s.cm.decides(req.Service) {
		if resp, refused := s.decideRequest(ctx, r); refused {
			return resp
		}
	}
	// The object's services and attribute functions run within ServeCIP.
	var resp cip.Response
	if !s.callCtx(ctx, "Object.ServeCIP", func() { resp = o.ServeCIP(ctx, r) }) {
		return cip.Response{Status: statusHandlerFailed}
	}
	return resp
}

// logicalAt returns the value of the logical segment of type t at p[*i]
// and advances *i past it.
func logicalAt(p cip.Path, i *int, t cip.LogicalType) (uint32, bool) {
	if *i >= len(p) {
		return 0, false
	}
	l, ok := p[*i].(cip.LogicalSegment)
	if !ok || l.Type != t {
		return 0, false
	}
	*i++
	return l.Value, true
}

// localIP returns the address the server reports for itself.
func (s *Server) localIP(fallback net.Addr) netip.Addr {
	if s.opts.iface.IP.IsValid() {
		return s.opts.iface.IP
	}
	if ta, ok := fallback.(*net.TCPAddr); ok {
		if a, ok := netip.AddrFromSlice(ta.IP); ok && !a.Unmap().IsUnspecified() {
			return a.Unmap()
		}
	}
	if ua, ok := fallback.(*net.UDPAddr); ok {
		if a, ok := netip.AddrFromSlice(ua.IP); ok && !a.Unmap().IsUnspecified() {
			return a.Unmap()
		}
	}
	return netip.IPv4Unspecified()
}
