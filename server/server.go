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
	"syscall"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/appframe"
	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/closewait"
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
	// log writes the server's entries on logs, a goroutine of s.wg: no
	// goroutine of the server calls the application's logger otherwise.
	log  *logx.Logger
	logs *logx.Lane
	sm   ethernetip.ServerMetrics

	jitterState atomic.Uint64 // see jitter
	connSeq     atomic.Uint64 // numbers the TCP connections (Peer.Conn)

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	objects  map[cip.Class]Object
	symbols  SymbolHandler
	sessions map[uint32]*session
	conns    map[*session]bool // every TCP connection, registered or not

	// bySource counts the TCP connections and registered sessions of each
	// source (sourceOf) that has any; shares are their shares.
	bySource map[netip.Prefix]*sourceCount
	shares   shares

	tcp       net.Listener
	tcpAddr   net.Addr // tcp's address, taken when it was given (serveOn)
	udp       *net.UDPConn
	io        *implicit.Endpoint
	ownIO     bool
	listening bool
	closed    bool
	// closeDone is closed when the first Shutdown returns.
	closeDone chan struct{}
	// wg counts the server's goroutines and the application code they
	// run: Shutdown joins them within its bound (internal/workers).
	wg workers.Group
	// lateAbandoned counts the application code that runs after Shutdown
	// stopped waiting (goApp); lateRunning those still running.
	lateAbandoned atomic.Uint64
	lateRunning   atomic.Int64

	identity   *identityObject
	assemblies *assemblyObject
	cm         *connectionManager
	tcpip      *StandardObject
	ttl        uint8
	inactivity time.Duration

	// pendingDiscovery counts the delayed UDP replies waiting in timers.
	pendingDiscovery atomic.Int32
	// limitRefused counts the TCP connections refused at
	// LimitTCPConnections and LimitTCPConnectionsPerSource (tcpLimitOf) and
	// not reported yet; limitReporting is held by the one goroutine
	// reporting them (refuseOverLimit), and limitRemote is the address of
	// the latest of each.
	limitRefused   [tcpLimits]atomic.Uint64
	limitReporting atomic.Bool
	limitRemote    [tcpLimits]atomic.Pointer[net.Addr]
	// udpDecisions counts the Authorizer's decisions on UDP discovery
	// requests in progress, each on a goroutine of its own in s.wg, at
	// most maxUDPDecisions, and udpPlaces their senders' shares; udpEvents
	// reports the security events of the UDP socket and udpRefused logs
	// its refusals, both off its goroutine, on goroutines of s.wg.
	udpDecisions atomic.Int32
	udpPlaces    udpDecisionPlaces
	udpEvents    *eventLane
	connEvents   *eventLane // security events of connection ends (reportLane)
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
	sessionShare, tcpShare, cipShare, err := o.shares()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var seed [8]byte
	_, _ = rand.Read(seed[:])
	s := &Server{
		opts:       o,
		ctx:        ctx,
		cancel:     cancel,
		objects:    map[cip.Class]Object{},
		sessions:   map[uint32]*session{},
		conns:      map[*session]bool{},
		bySource:   map[netip.Prefix]*sourceCount{},
		shares:     shares{sessions: sessionShare, tcp: tcpShare, cip: cipShare},
		ttl:        1,
		inactivity: o.inactivity,
		closeDone:  make(chan struct{}),
	}
	s.logs = logx.NewLane(&s.wg)
	s.log = logx.New(o.logger, "server").OnLane(s.logs)
	s.sm, _ = o.metrics.(ethernetip.ServerMetrics)
	s.udpEvents = &eventLane{s: s, wake: make(chan struct{}, 1)}
	s.connEvents = &eventLane{s: s, wake: make(chan struct{}, 1)}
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
		return fmt.Errorf("server: %w", err) // listen tcp4 <addr>: ...
	}
	if s.opts.tls != nil {
		cfg := s.opts.tls.Clone()
		cfg.Rand = nil // crypto/rand (WithTLS)
		l = tls.NewListener(l, cfg)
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
		return fmt.Errorf("server: I/O endpoint: %w", err)
	}
	return s.serveOn(l, udp, ep, true)
}

// UseListeners makes the server serve sockets the application opened: a
// TCP (or TLS) listener, an optional UDP socket for ListIdentity, and the
// I/O endpoint, which the server shares with others (it is not closed by
// the server). Call Serve next. The server calls the listener's methods
// without holding its own lock: they may call the server.
//
// The listener and the connections it accepts are the application's code.
// UseListeners asks the listener's address once, on its caller (Addr
// returns that address). Accept runs on Serve's goroutine, and each
// connection's methods (RemoteAddr and LocalAddr once, then Read, Write,
// the deadlines) on that connection's goroutine, inside the server's
// accounting: Close and Shutdown wait for a call in progress within their
// bound and count it as abandoned past it (Abandoned, AbandonedRunning);
// a method that does not return normally ends the connection. The
// listener's and the connections' Close run on goroutines of the server's,
// never on the caller of Shutdown or Disconnect: Shutdown waits for them
// within its bound and counts those it abandons. A connection whose Close
// is due after Shutdown stopped waiting is still closed, on a goroutine of
// its own, and counted as abandoned at once. An address that is not a
// *net.TCPAddr is kept as its network and text, taken inside the
// accounting.
func (s *Server) UseListeners(l net.Listener, udp *net.UDPConn, io *implicit.Endpoint) error {
	if l == nil || io == nil {
		return invalidOption("nil listener or I/O endpoint")
	}
	return s.serveOn(l, udp, io, false)
}

func (s *Server) serveOn(l net.Listener, udp *net.UDPConn, ep *implicit.Endpoint, ownIO bool) error {
	// Before locking: l may be the application's listener (UseListeners),
	// whose Addr is application code, on the application's goroutine.
	addr := ownAddr(l.Addr())
	s.mu.Lock()
	if !s.closed && !s.listening {
		s.tcp, s.tcpAddr, s.udp, s.io, s.ownIO, s.listening = l, addr, udp, ep, ownIO, true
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
// and returns ethernetip.ErrClosed. When the listener fails, it returns the
// listener's error; an error that says that descriptors or memory are
// short, or a timeout, is no such failure: Serve accepts again, after a
// delay of up to a second.
func (s *Server) Serve() error {
	s.mu.Lock()
	l, addr, udp := s.tcp, s.tcpAddr, s.udp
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
	s.log.Info("serving", "tcp", addr.String(), "io", s.io.LocalAddr().String())
	var delay time.Duration
	for {
		c, err := s.accept(w, l, app)
		if err != nil {
			if s.ctx.Err() != nil {
				return ethernetip.ErrClosed
			}
			var ne net.Error
			if (errors.As(err, &ne) && ne.Timeout()) || outOfResources(err) {
				if delay == 0 {
					s.log.Warn("accept failed, trying again", "error", err)
				}
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				s.pause(delay)
				continue
			}
			return err
		}
		delay = 0
		cw := s.wg.Add()
		go s.serveConn(c, cw, app)
	}
}

// pause waits for d, or until the server closes.
func (s *Server) pause(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-s.ctx.Done():
	}
}

// outOfResources reports whether err, of an accept, says that the process
// or the system is short of descriptors or memory for now: the listener is
// intact, and connections that end free what is missing.
func outOfResources(err error) bool {
	const (
		wsaEMFILE  = syscall.Errno(10024)
		wsaENOBUFS = syscall.Errno(10055)
	)
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, wsaEMFILE, wsaENOBUFS} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// Addr returns the TCP address the server listens on, or nil before
// Listen: the listener's address when it was given (Listen,
// UseListeners).
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tcpAddr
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

// Close stops the server: it is Shutdown(context.Background()), bounded
// by WithCloseTimeout (5 s by default), except that goroutines abandoned
// inside application code are no error of Close: Abandoned counts them.
func (s *Server) Close() error {
	_, _, err := s.shutdownAll(context.Background())
	return err
}

// Shutdown stops the server: listeners close, sessions end, every
// connection is closed. It waits for the server's goroutines to end, the
// application code in progress on them included, until ctx ends or
// WithCloseTimeout elapses, whichever comes first: context.Background()
// waits for WithCloseTimeout. Past that bound it still waits for the
// library's own work, which ends once the sockets are closed, but no
// longer for the goroutines inside application code (a request handler,
// Object.ServeCIP, the Authorizer, also for UDP discovery, a TLS handshake
// and its callbacks, an application listener's Accept and Close, the
// methods of the connections it accepted (UseListeners), a security event,
// a metrics hook, an I/O Assembly.OnWrite, a report of LimitTCPConnections,
// the application's logger): they are counted (Abandoned,
// AbandonedRunning), what they return is not used (no reply is sent, a
// decision refuses, a handshake fails), and no application code starts on
// the server's goroutines once Shutdown returned, apart from the Close of
// an application's connection that is due then (see UseListeners). It
// then returns an error that matches ethernetip.ErrClosed, and ctx's
// error when the bound was reached, with the number abandoned. Shutdown
// calls no application code on its caller (the close_notify of a TLS
// connection reads crypto/rand: WithTLS refuses a tls.Config.Rand);
// nothing is logged about the abandoned goroutines.
//
// Shutdown called from application code that the library runs (a
// handler, a callback, a hook, the logger, of this server or of another
// component) does not wait for one goroutine of the server's inside
// application code once it is the only one left: it may be the caller's
// own. That goroutine is counted as abandoned (Abandoned), and Shutdown's
// error reports it.
//
// The reports of the connections Shutdown ends, and of those that timed
// out before (security events, then ServerMetrics and logging), are made
// on goroutines of the server's own, never on Shutdown's caller, within
// the bound; those still waiting then are dropped and counted
// (DroppedEvents, DroppedReports). Called from application code, Shutdown does not wait
// for a report in progress, which may be its caller. The log entries of
// the server are written on a goroutine of the server's own as well:
// Shutdown waits within the bound for those made before it closes that
// goroutine, after the reports; those made later, or still waiting then,
// are dropped and counted (DroppedLogEntries).
//
// Close is safe to call more than once and from multiple goroutines, and
// so is Shutdown. A later call waits for the first to return, within its
// own bound (ctx and WithCloseTimeout), and then returns nil: when it
// returns, the server's resources are released as the first call left
// them. Past its bound it returns an error that matches
// ethernetip.ErrClosed and ctx's error. Called from application code that
// the library runs, a later call returns nil at once: the first may be
// waiting for its goroutine.
func (s *Server) Shutdown(ctx context.Context) error {
	n, cause, err := s.shutdownAll(ctx)
	if n == 0 {
		return err
	}
	if cause != nil {
		return fmt.Errorf("%w: %w: %d goroutines abandoned in application code", ethernetip.ErrClosed, cause, n)
	}
	return fmt.Errorf("%w: %d goroutines abandoned in application code", ethernetip.ErrClosed, n)
}

// shutdownAll is Shutdown: it returns the number of goroutines abandoned, the
// error of the bound that ended (nil when none did), and for a later call the
// error of its own wait.
func (s *Server) shutdownAll(ctx context.Context) (n uint64, cause, err error) {
	ctx, cancel := context.WithTimeout(ctx, s.opts.closeTimeout)
	defer cancel()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if err := closewait.Wait(ctx, s.closeDone, appframe.Inside()); err != nil {
			return 0, nil, fmt.Errorf("%w: the first Shutdown has not returned: %w", ethernetip.ErrClosed, err)
		}
		return 0, nil, nil
	}
	s.closed = true
	defer close(s.closeDone)
	s.cancel()
	s.cm.shutdown.Store(true)
	l, udp, ep, ownIO := s.tcp, s.udp, s.io, s.ownIO
	// Every TCP connection, not only the registered ones: one that never
	// registers would otherwise hold Close until its inactivity timeout.
	sessions := make([]*session, 0, len(s.conns))
	for ss := range s.conns {
		sessions = append(sessions, ss)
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
		s.closeListener(l, !ownIO)
	}
	if udp != nil {
		_ = udp.Close()
	}
	for _, ss := range sessions {
		ss.close()
	}
	var before, epN uint64
	if ep != nil && ownIO {
		before = ep.Abandoned()
	}
	s.cm.closeAll(ctx, ethernetip.ErrClosed)
	if ep != nil && ownIO {
		_ = ep.Shutdown(ctx)
		epN = ep.Abandoned() - before
	}
	// No I/O connection writes an assembly any more: the deliveries to
	// OnWrite stop; s.wg waits for one in progress.
	s.assemblies.closeLanes()
	// No UDP datagram is read any more: the security events of the UDP
	// socket that wait are reported within the bound, the rest is dropped
	// and counted; the logs of its refusals stop; s.wg waits for one in
	// progress.
	s.udpEvents.drain(ctx)
	s.udpEvents.close()
	s.udpRefused.lane.Close()
	// The security events of connections that ended before, then their
	// other reports: what each lane holds is reported within the bound,
	// the rest is dropped and counted.
	s.connEvents.drain(ctx)
	s.connEvents.close()
	s.reports.drain(ctx)
	s.reports.close()
	// Then the log entries made so far, those of the reports included.
	s.logs.Drain(ctx)
	s.logs.Close()
	n = uint64(s.wg.Wait(ctx)) + epN
	return n, context.Cause(ctx), nil
}

// Abandoned returns the number of the server's goroutines that Close and
// Shutdown stopped waiting for because they were inside application code
// (see Shutdown), and the Closes of an application's connections that ran
// after Shutdown returned (see UseListeners), its I/O endpoint's included
// when the server opened it (Listen). It is cumulative: a goroutine stays
// counted once its application code returned.
func (s *Server) Abandoned() uint64 {
	s.mu.Lock()
	ep, own := s.io, s.ownIO
	s.mu.Unlock()
	n := s.wg.Abandoned() + s.lateAbandoned.Load()
	if ep != nil && own {
		n += ep.Abandoned()
	}
	return n
}

// AbandonedRunning returns the number of the goroutines counted by
// Abandoned whose application code has not returned yet, its I/O
// endpoint's included when the server opened it (Listen).
func (s *Server) AbandonedRunning() uint64 {
	s.mu.Lock()
	ep, own := s.io, s.ownIO
	s.mu.Unlock()
	n := s.wg.AbandonedRunning() + uint64(s.lateRunning.Load())
	if ep != nil && own {
		n += ep.AbandonedRunning()
	}
	return n
}

// DroppedLogEntries returns the number of the server's log entries that
// were not written: 256 entries waited for the application's logger, or
// the server had closed its logging goroutine (Shutdown).
func (s *Server) DroppedLogEntries() uint64 { return s.logs.Dropped() }

// maxTCPConns returns the limit of open TCP connections: room for the
// registered sessions, as many connections again that have not registered
// (ListIdentity over TCP, a session being refused or closing) and some
// headroom for small limits.
func (s *Server) maxTCPConns() int { return maxTCPConns(s.opts.maxSessions) }

// maxTCPConns returns the limit of open TCP connections for maxSessions
// registered sessions (Server.maxTCPConns).
func maxTCPConns(maxSessions int) int {
	if maxSessions > (math.MaxInt-16)/2 {
		return math.MaxInt
	}
	return 2*maxSessions + 16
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
