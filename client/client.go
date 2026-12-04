// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/goid"
	"github.com/otfabric/go-ethernetip/internal/logx"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// Client is an EtherNet/IP originator of explicit messages: one TCP
// connection and one encapsulation session with a target. Create it with
// [New] or [Dial].
//
// A Client is safe for concurrent use. Unconnected requests of several
// goroutines are sent one after the other, or up to WithMaxPending at a
// time, and their replies are matched by sender context. Connected requests
// of a [Conn] are matched by connection ID and sequence count.
type Client struct {
	addr string
	opts options
	log  *logx.Logger
	rm   ethernetip.RequestMetrics
	// drops counts and reports the packets the session's reader drops.
	drops *dropReports
	// packets reports the packets the session's reader reads to
	// Metrics.OnPacketReceived.
	packets *packetReports
	// wg accounts for the goroutines that report the end of a session and
	// Close's own reports (internal/workers); reporters maps the goroutine
	// identifiers (internal/goid) of those running to their workers, so
	// that Shutdown called from their application code does not wait for
	// itself.
	wg        workers.Group
	reporters map[uint64]*workers.Worker

	// turn admits WithMaxPending unconnected requests at a time.
	turn   chan struct{}
	ctxSeq atomic.Uint64
	serial atomic.Uint32

	mu      sync.Mutex
	sess    *session
	state   ethernetip.State
	closed  bool
	lastErr error
	// attempt is the connection attempt in progress, if any: Connect is
	// single-flight, and its other callers wait for it within their own
	// context.
	attempt *connectAttempt
	// queued holds the state changes to report to the state handler, in
	// the order they happened; announcing is set while a goroutine reports
	// them (report). Another goroutine's state change is queued, never
	// reported concurrently or out of order.
	announcing bool
	queued     []stateReport
}

// connectAttempt is a connection attempt; done is closed when it ended,
// with err.
type connectAttempt struct {
	done chan struct{}
	err  error
}

// stateReport is a state change to report to the state handler.
type stateReport struct {
	state ethernetip.State
	err   error
}

// session is one TCP connection with its registered session handle and the
// reader goroutine that serves it.
type session struct {
	c      *Client
	conn   net.Conn
	handle uint32
	remote net.Addr
	// tls is the state of the TLS connection (WithTLS), nil without TLS.
	tls *tls.ConnectionState

	wmu sync.Mutex // serialises writes

	mu      sync.Mutex
	pending map[uint64]chan reply // by sender context
	conns   map[uint32]*Conn      // connected messaging, by both connection IDs
	err     error                 // set when the session ended
	done    chan struct{}

	// closing is set by Client.Close before UnRegisterSession: the target
	// then closes the connection, which is not a lost connection.
	closing atomic.Bool
}

type reply struct {
	pkt encap.Packet
	err error
}

// New returns a client for the target at addr ("host:port"; the port
// defaults to 44818, or 2221 with WithTLS). The client is not connected
// until Connect.
func New(addr string, opts ...Option) (*Client, error) {
	o := defaultOptions()
	for _, opt := range opts {
		if err := opt(&o); err != nil {
			return nil, err
		}
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		port := encap.TCPPort
		if o.tls != nil {
			port = encap.SecurePort
		}
		addr = net.JoinHostPort(addr, strconv.Itoa(port))
	}
	if o.origSerial == 0 {
		var b [4]byte
		_, _ = rand.Read(b[:])
		o.origSerial = binary.LittleEndian.Uint32(b[:]) | 1
	}
	c := &Client{
		addr: addr,
		opts: o,
		log:  logx.New(o.logger, "client", "remote", addr),
		turn: make(chan struct{}, o.maxPending),
	}
	c.rm, _ = o.metrics.(ethernetip.RequestMetrics)
	c.drops = newDropReports(c)
	c.packets = newPacketReports(c)
	c.reporters = map[uint64]*workers.Worker{}
	var b [2]byte
	_, _ = rand.Read(b[:])
	c.serial.Store(uint32(binary.LittleEndian.Uint16(b[:])))
	return c, nil
}

// Dial creates a client and connects it: [New] followed by
// [Client.Connect].
func Dial(ctx context.Context, addr string, opts ...Option) (*Client, error) {
	c, err := New(addr, opts...)
	if err != nil {
		return nil, err
	}
	if err := c.Connect(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// Addr returns the address of the target.
func (c *Client) Addr() string { return c.addr }

// State returns the state of the session.
func (c *Client) State() ethernetip.State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// Session returns the session handle the target assigned, and 0 when not
// connected.
func (c *Client) Session() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil {
		return 0
	}
	return c.sess.handle
}

// TLS returns the state of the session's TLS connection (WithTLS): nil
// without TLS or when not connected. The target's certificate was verified
// cryptographically against the configuration's roots and server name
// when VerifiedChains is not empty; with InsecureSkipVerify and no
// VerifyConnection or VerifyPeerCertificate of the application's, the
// PeerCertificates are claimed by the target, not verified. The client
// never sends a request on a connection whose handshake failed. The
// result is a copy: changing it changes nothing.
func (c *Client) TLS() *tls.ConnectionState {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil || c.sess.tls == nil {
		return nil
	}
	st := *c.sess.tls
	return &st
}

func (c *Client) setState(s ethernetip.State, err error) {
	c.mu.Lock()
	announce := c.state != s && c.queueLocked(stateReport{s, err})
	c.state = s
	c.mu.Unlock()
	if announce {
		c.announce(nil)
	}
}

// queueLocked queues state changes for the state handler; c.mu is held,
// by the code that makes these changes: the reports are queued in the
// order of the changes. It reports whether the caller is to report the
// queue (announce), with no lock held: otherwise the goroutine reporting
// it reports these changes too, after the ones queued before them.
func (c *Client) queueLocked(rs ...stateReport) bool {
	if c.opts.stateChange == nil {
		return false
	}
	c.queued = append(c.queued, rs...)
	if c.announcing {
		return false
	}
	c.announcing = true
	return true
}

// announce reports the queued state changes until the queue is empty, on
// the goroutine of w (nil: the application's goroutine that changed the
// state). When the state handler ends the goroutine (runtime.Goexit), the
// rest is reported before it ends. Once Shutdown stopped waiting for the
// client's goroutines, nothing more is reported on them.
func (c *Client) announce(w *workers.Worker) {
	f := c.opts.stateChange
	done := false
	defer func() {
		if !done {
			c.announce(w)
		}
	}()
	for {
		c.mu.Lock()
		if len(c.queued) == 0 || (w != nil && c.wg.Stopped()) {
			c.announcing = false
			c.queued = nil
			c.mu.Unlock()
			done = true
			return
		}
		r := c.queued[0]
		c.queued = c.queued[1:]
		c.mu.Unlock()
		w.App(func() { c.call("state handler", func() { f(r.state, r.err) }) })
	}
}

// report runs f on a goroutine of the client's, accounted in c.wg: f runs
// the application's code through its worker (Worker.App), so that Shutdown
// waits for it within its bound and counts it past that bound.
func (c *Client) report(f func(w *workers.Worker)) {
	w := c.wg.Add()
	go func() {
		id := goid.ID()
		c.mu.Lock()
		c.reporters[id] = w
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			delete(c.reporters, id)
			c.mu.Unlock()
			c.wg.Done(w)
		}()
		f(w)
	}()
}

// call runs the application's code named name: when it does not return
// normally, the failure is logged with its stack and the client goes on.
func (c *Client) call(name string, f func()) { callback.Do(c.log, name, f) }

// Connect dials the target and registers a session. It does nothing when
// the client is connected. It fails with an error that matches
// ErrConnectFailed and wraps the cause.
//
// Connect is single-flight: while one attempt is in progress, other calls
// wait for it, each within its own context bounded by WithTimeout, and
// return its result. No lock is held while the attempt calls the
// application's code (the Dialer, TLS callbacks, metrics, security events,
// the logger), and the state handler is called after the attempt ended, on
// the goroutine that made it: StateConnecting, then StateConnected or
// StateDisconnected. The session's reader runs before StateConnected is
// reported, so the state handler may send requests; a session lost at once
// is reported after StateConnected.
func (c *Client) Connect(ctx context.Context) error {
	wctx, cancel := c.deadline(ctx)
	defer cancel()
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return ethernetip.ErrClosed
		}
		if c.sess != nil {
			c.mu.Unlock()
			return nil
		}
		a := c.attempt
		if a == nil {
			break
		}
		c.mu.Unlock()
		select {
		case <-a.done:
			if a.err != nil {
				return a.err
			}
		case <-wctx.Done():
			return fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, wctx.Err())
		}
	}
	if e := c.commandRefused(encap.CommandRegisterSession); e != nil {
		c.mu.Unlock()
		// Nothing is dialed: the state stays.
		return fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, c.refuse(e, 0, 0))
	}
	a := &connectAttempt{done: make(chan struct{})}
	c.attempt = a
	c.state = ethernetip.StateConnecting
	c.mu.Unlock()
	return c.connect(ctx, a)
}

// connect makes the attempt a, which Connect registered.
func (c *Client) connect(ctx context.Context, a *connectAttempt) error {
	s, err := c.dial(ctx)
	c.mu.Lock()
	c.attempt = nil
	reports := []stateReport{{ethernetip.StateConnecting, nil}}
	switch {
	case c.closed:
		// Close ran meanwhile and left the report to the attempt.
		if err == nil {
			err = ethernetip.ErrClosed
		}
		c.state = ethernetip.StateDisconnected
		reports = append(reports, stateReport{ethernetip.StateDisconnected, nil})
	case err != nil:
		c.state = ethernetip.StateDisconnected
		reports = append(reports, stateReport{ethernetip.StateDisconnected, err})
	default:
		c.sess, c.lastErr = s, nil
		c.state = ethernetip.StateConnected
		reports = append(reports, stateReport{ethernetip.StateConnected, nil})
	}
	// Queued with the change, before the reader starts: a loss it sees at
	// once is reported after them.
	announce := c.queueLocked(reports...)
	a.err = err
	close(a.done)
	c.mu.Unlock()
	if announce {
		// Reported last, also when application code called meanwhile ends
		// the goroutine (runtime.Goexit).
		defer c.announce(nil)
	}
	if err != nil {
		if s != nil {
			s.close(ethernetip.ErrClosed)
		}
		return err
	}
	go c.readLoop(s)
	c.log.Info("session registered", "session", s.handle)
	return nil
}

func (c *Client) dial(ctx context.Context) (*session, error) {
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	conn, err := c.opts.dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, err)
	}
	if conn == nil {
		return nil, fmt.Errorf("%w: dialer returned no connection", ethernetip.ErrConnectFailed)
	}
	// The connection is closed on every failure, and when application code
	// called here (Metrics) ends the goroutine with runtime.Goexit.
	registered := false
	defer func() {
		if !registered {
			_ = conn.Close()
		}
	}()
	var tlsState *tls.ConnectionState
	if c.opts.tls != nil {
		cfg := c.opts.tls
		if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
			// As tls.Dial does: verify the certificate against the host
			// dialed.
			cfg = cfg.Clone()
			cfg.ServerName, _, _ = net.SplitHostPort(c.addr)
		}
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			c.observe(SecurityEvent{Kind: EventHandshakeFailed, Err: err})
			return nil, fmt.Errorf("%w: TLS handshake: %w", ethernetip.ErrConnectFailed, err)
		}
		st := tc.ConnectionState()
		tlsState = &st
		conn = tc
	}
	if m := c.opts.metrics; m != nil {
		c.call("Metrics.OnConnect", func() { m.OnConnect(conn.RemoteAddr()) })
	}
	s := &session{
		c:       c,
		conn:    conn,
		remote:  conn.RemoteAddr(),
		tls:     tlsState,
		pending: make(map[uint64]chan reply),
		conns:   make(map[uint32]*Conn),
		done:    make(chan struct{}),
	}
	// RegisterSession is answered before the reader runs: read it here,
	// bounded by the context's deadline.
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	reg := encap.Packet{Header: encap.Header{Command: encap.CommandRegisterSession},
		Data: encap.Register{ProtocolVersion: encap.ProtocolVersion}.Encode()}
	if err := s.write(reg); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: RegisterSession: %w", ethernetip.ErrConnectFailed, err)
	}
	pkt, _, err := encap.ReadPacket(conn, nil, c.opts.maxPacket)
	if err != nil {
		_ = conn.Close()
		// The read deadline is the context's: it may expire before the
		// context reports it.
		var ne net.Error
		if ctx.Err() != nil {
			err = fmt.Errorf("%w: %w", ethernetip.ErrTimeout, ctx.Err())
		} else if errors.As(err, &ne) && ne.Timeout() {
			err = fmt.Errorf("%w: %w", ethernetip.ErrTimeout, err)
		}
		return nil, fmt.Errorf("%w: RegisterSession reply: %w", ethernetip.ErrConnectFailed, err)
	}
	if m := c.opts.metrics; m != nil {
		// On the goroutine that connects, the application's, as
		// Metrics.OnConnect: no reader runs yet.
		c.call("Metrics.OnPacketReceived", func() { m.OnPacketReceived(s.remote, pkt.Command, encap.HeaderSize+len(pkt.Data)) })
	}
	switch {
	case pkt.Command != encap.CommandRegisterSession:
		err = fmt.Errorf("%w: %s in reply to RegisterSession", ethernetip.ErrProtocol, pkt.Command)
	case pkt.Status != encap.StatusSuccess:
		err = &ethernetip.EncapError{Command: pkt.Command, Status: pkt.Status}
	case pkt.Session == 0:
		err = fmt.Errorf("%w: RegisterSession reply without a session handle", ethernetip.ErrProtocol)
	}
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, err)
	}
	s.handle = pkt.Session
	_ = conn.SetDeadline(time.Time{})
	registered = true
	return s, nil
}

// deadline bounds ctx by the client's timeout.
func (c *Client) deadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= c.opts.timeout {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, c.opts.timeout)
}

// onReceived reports a packet read to Metrics.OnPacketReceived, off the
// goroutine that read it.
func (c *Client) onReceived(remote net.Addr, pkt encap.Packet) {
	if c.opts.metrics != nil {
		c.packets.add(remote, pkt.Command, encap.HeaderSize+len(pkt.Data))
	}
}

// Close closes the client: Shutdown bounded by WithCloseTimeout (5 s by
// default). It returns nil; Abandoned counts the goroutines it stopped
// waiting for.
func (c *Client) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), c.opts.closeTimeout)
	defer cancel()
	_ = c.Shutdown(ctx)
	return nil
}

// Shutdown unregisters the session and closes the connection. Pending
// requests fail with ErrClosed. Shutdown first waits for a write in
// progress, which ends within the client's timeout (WithTimeout), and for
// the session's reader, which runs no application code and ends once the
// connection is closed. The client's reports then run on goroutines of the
// client's, never on Shutdown's caller: the packets read before
// (Metrics.OnPacketReceived), the end of a session lost before (the state
// handler, Metrics.OnDisconnect, the log entry), StateDisconnected, and,
// when WithAllowedCommands does not allow UnRegisterSession, the refusal
// (WithSecurityEvents; the connection is then only closed). Shutdown waits
// for them until ctx ends. Past that bound, the goroutines inside
// application code are counted (Abandoned) and not waited for, and no
// state change or session end is reported once Shutdown returned; a
// packet report in progress is not waited for either, and the packets not
// reported yet are counted (DropStats.ReportsDropped). Shutdown then
// returns an error that matches ethernetip.ErrClosed and ctx's error, with
// the number abandoned. Shutdown called from the state handler or a
// metrics hook does not wait for its own goroutine. Shutdown and Close are
// idempotent: a second call returns nil at once.
func (c *Client) Shutdown(ctx context.Context) error {
	caller := goid.ID()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	s := c.sess
	c.sess = nil
	// A connection attempt in progress reports its states when it ends,
	// StateDisconnected last.
	connecting := c.attempt != nil
	if connecting {
		c.state = ethernetip.StateDisconnected
	}
	var own *workers.Worker
	if caller != 0 {
		own = c.reporters[caller]
	}
	c.mu.Unlock()
	var refused *RefusedError
	if s != nil {
		s.closing.Store(true)
		if refused = c.commandRefused(encap.CommandUnRegisterSession); refused == nil {
			_, _ = s.writeBy(encap.Packet{Header: encap.Header{Command: encap.CommandUnRegisterSession, Session: s.handle}}, time.Now().Add(time.Second))
		}
		// The client let go of s above: closing it reports nothing.
		s.close(ethernetip.ErrClosed)
		<-s.done
	}
	c.drops.lane.Close()
	c.mu.Lock()
	announce := !connecting && c.state != ethernetip.StateDisconnected && c.queueLocked(stateReport{ethernetip.StateDisconnected, nil})
	c.state = ethernetip.StateDisconnected
	c.mu.Unlock()
	if announce || refused != nil {
		c.report(func(w *workers.Worker) {
			if refused != nil {
				// Reported last: the client is closed whatever the
				// application's code does.
				defer w.App(func() { _ = c.refuse(refused, s.handle, 0) })
			}
			if announce {
				c.announce(w)
			}
		})
	}
	c.packets.drain(ctx)
	c.packets.close()
	if own != nil {
		// Called from the application's code on own: Shutdown does not
		// wait for its own goroutine.
		c.wg.Done(own)
	}
	if n := c.wg.Wait(ctx); n > 0 {
		c.log.Warn("shutdown abandoned application code", "goroutines", n)
		return fmt.Errorf("%w: %w: %d goroutines abandoned in application code", ethernetip.ErrClosed, context.Cause(ctx), n)
	}
	return nil
}

// Abandoned returns the number of the client's goroutines that Close and
// Shutdown stopped waiting for because they were inside application code
// (the state handler, a metrics hook, a security event, the logger) past
// their bound.
func (c *Client) Abandoned() uint64 { return c.wg.Abandoned() }

// current returns the session, connecting first with auto-reconnect.
func (c *Client) current(ctx context.Context) (*session, error) {
	c.mu.Lock()
	s, closed, err := c.sess, c.closed, c.lastErr
	c.mu.Unlock()
	if closed {
		return nil, ethernetip.ErrClosed
	}
	if s != nil {
		return s, nil
	}
	if !c.opts.reconnect {
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ethernetip.ErrNotConnected, err)
		}
		return nil, ethernetip.ErrNotConnected
	}
	if err := c.Connect(ctx); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil {
		return nil, ethernetip.ErrNotConnected
	}
	return c.sess, nil
}

// readLoop reads the session's packets. It runs no application code: the
// packets it reads, those it drops and the end of the session are reported
// on other goroutines (packetReports, dropReports, endSession).
func (c *Client) readLoop(s *session) {
	var buf []byte
	var err error
	for {
		var pkt encap.Packet
		pkt, buf, err = encap.ReadPacket(s.conn, buf, c.opts.maxPacket)
		if err != nil {
			break
		}
		c.onReceived(s.remote, pkt)
		if pkt.Session != s.handle && pkt.Command != encap.CommandListIdentity &&
			pkt.Command != encap.CommandListServices && pkt.Command != encap.CommandListInterfaces {
			c.drops.add(dropForeignSession, s.remote, nil)
			continue
		}
		switch pkt.Command {
		case encap.CommandSendUnitData:
			s.dispatchConnected(pkt)
		case encap.CommandNOP:
		default:
			s.dispatch(pkt)
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = fmt.Errorf("%w: peer closed the connection", ethernetip.ErrConnectionLost)
	} else if errors.Is(err, encap.ErrTooLarge) {
		err = fmt.Errorf("%w: %w", ethernetip.ErrProtocol, err)
	} else {
		err = fmt.Errorf("%w: %w", ethernetip.ErrConnectionLost, err)
	}
	if s.closing.Load() {
		err = ethernetip.ErrClosed
	}
	c.endSession(s, err)
}

// endSession ends s after its reader stopped with err: the session closes
// and done is closed, and its end is reported on a goroutine of the
// client's (report): the log entry and the state handler when the session
// was lost, then Metrics.OnDisconnect.
func (c *Client) endSession(s *session, err error) {
	lost, announce := s.end(err)
	close(s.done)
	m := c.opts.metrics
	if !lost && !announce && m == nil {
		return
	}
	s.mu.Lock()
	cause := s.err
	s.mu.Unlock()
	c.report(func(w *workers.Worker) {
		// Deferred: each runs also when the code before it ends the
		// goroutine (runtime.Goexit).
		if m != nil {
			if errors.Is(cause, ethernetip.ErrClosed) {
				cause = nil
			}
			defer w.App(func() { c.call("Metrics.OnDisconnect", func() { m.OnDisconnect(s.remote, cause) }) })
		}
		if announce {
			defer c.announce(w)
		}
		if lost {
			w.App(func() { c.log.Warn("session lost", "error", err) })
		}
	})
}

// detach removes the lost session s from the client. The state changes with
// the session, so that a client never reports Connected without one, and
// its report is queued with the change. It reports whether s was the
// client's session, and whether the caller is to report the queue
// (announce) once it released the session.
func (c *Client) detach(s *session, err error) (lost, announce bool) {
	c.mu.Lock()
	if c.sess != s {
		c.mu.Unlock()
		return false, false
	}
	c.sess = nil
	c.lastErr = err
	announce = c.state != ethernetip.StateDisconnected && c.queueLocked(stateReport{ethernetip.StateDisconnected, err})
	c.state = ethernetip.StateDisconnected
	c.mu.Unlock()
	return true, announce
}

// dispatch delivers a reply to the request with its sender context.
func (s *session) dispatch(pkt encap.Packet) {
	id := binary.LittleEndian.Uint64(pkt.Context[:])
	s.mu.Lock()
	ch := s.pending[id]
	delete(s.pending, id)
	s.mu.Unlock()
	if ch == nil {
		s.c.drops.add(dropUnmatched, s.remote, nil)
		return
	}
	pkt.Data = append([]byte(nil), pkt.Data...)
	ch <- reply{pkt: pkt}
}

// close ends the session (end) on the application's goroutine that saw err,
// and reports a lost session there: the log entry, then the state handler.
func (s *session) close(err error) {
	lost, announce := s.end(err)
	if lost {
		s.c.log.Warn("session lost", "error", err)
	}
	if announce {
		s.c.announce(nil)
	}
}

// end ends the session without running application code: the connection
// is closed and every pending request fails with err. The client lets go of
// the session first: whoever sees err and tries again must not get this
// session back, or a retry fails with the old error instead of
// reconnecting. It returns detach's results.
func (s *session) end(err error) (lost, announce bool) {
	if s.closing.Load() {
		// Client.Close is ending the session: what fails with it, a
		// write it waited for included, fails with ErrClosed.
		err = ethernetip.ErrClosed
	}
	lost, announce = s.c.detach(s, err)
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return
	}
	s.err = err
	pending := s.pending
	s.pending = map[uint64]chan reply{}
	conns := s.conns
	s.conns = map[uint32]*Conn{}
	s.mu.Unlock()
	_ = s.conn.Close()
	for _, ch := range pending {
		ch <- reply{err: err}
	}
	seen := map[*Conn]bool{}
	for _, cn := range conns {
		if !seen[cn] {
			seen[cn] = true
			cn.lost(err)
		}
	}
	return
}

// write writes pkt. The write deadline is the client's timeout, never a
// request's deadline: the stream is shared, and a write that cannot
// complete within the timeout means the peer stopped reading, which ends
// the session.
func (s *session) write(pkt encap.Packet) error {
	_, err := s.writeBy(pkt, time.Now().Add(s.c.opts.timeout))
	return err
}

// writeBy writes pkt with the write deadline dl (none when zero), set in
// the same critical section as the write. It returns the number of octets
// written. Metrics.OnPacketSent runs after the write lock is released, as
// on the server: a hook that writes (Close's UnRegisterSession, a request)
// or that takes time holds no other writer of the session.
func (s *session) writeBy(pkt encap.Packet, dl time.Time) (int, error) {
	b, err := pkt.AppendTo(make([]byte, 0, encap.HeaderSize+len(pkt.Data)))
	if err != nil {
		return 0, err
	}
	s.wmu.Lock()
	if !dl.IsZero() {
		_ = s.conn.SetWriteDeadline(dl)
	}
	n, err := s.conn.Write(b)
	s.wmu.Unlock()
	if err != nil {
		return n, err
	}
	if m := s.c.opts.metrics; m != nil {
		s.c.call("Metrics.OnPacketSent", func() { m.OnPacketSent(s.remote, pkt.Command, len(b)) })
	}
	return n, nil
}

// roundTrip sends an encapsulation packet with a fresh sender context and
// waits for the reply with that context.
func (c *Client) roundTrip(ctx context.Context, cmd encap.Command, data []byte) (encap.Packet, error) {
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	s, err := c.current(ctx)
	if err != nil {
		return encap.Packet{}, err
	}
	select {
	case c.turn <- struct{}{}:
	case <-ctx.Done():
		return encap.Packet{}, ctxErr(ctx)
	}
	defer func() { <-c.turn }()

	if ctx.Err() != nil {
		// Expired while waiting for a turn: nothing was sent.
		return encap.Packet{}, ctxErr(ctx)
	}
	id := c.ctxSeq.Add(1)
	ch := make(chan reply, 1)
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return encap.Packet{}, err
	}
	s.pending[id] = ch
	s.mu.Unlock()

	h := encap.Header{Command: cmd, Session: s.handle}
	binary.LittleEndian.PutUint64(h.Context[:], id)
	if err := s.write(encap.Packet{Header: h, Data: data}); err != nil {
		s.close(fmt.Errorf("%w: write: %w", ethernetip.ErrConnectionLost, err))
		r := <-ch
		return encap.Packet{}, r.err
	}
	select {
	case r := <-ch:
		if r.err != nil {
			return encap.Packet{}, r.err
		}
		if r.pkt.Status != encap.StatusSuccess {
			return r.pkt, &ethernetip.EncapError{Command: r.pkt.Command, Status: r.pkt.Status}
		}
		if r.pkt.Command != cmd {
			return r.pkt, fmt.Errorf("%w: %s in reply to %s", ethernetip.ErrProtocol, r.pkt.Command, cmd)
		}
		return r.pkt, nil
	case <-ctx.Done():
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return encap.Packet{}, ctxErr(ctx)
	}
}

// ctxErr maps the end of a request's context: a deadline is a timeout.
func ctxErr(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", ethernetip.ErrTimeout, ctx.Err())
	}
	return ctx.Err()
}

// nextSerial returns the next connection serial number; the 32-bit
// counter wraps into the 16-bit field on purpose.
func (c *Client) nextSerial() uint16 { return uint16(c.serial.Add(1) & 0xFFFF) }

// RemoteAddr returns the address of the target's end of the session's TCP
// connection, or nil when not connected.
func (c *Client) RemoteAddr() net.Addr { return c.remote() }

// LocalAddr returns the local end of the session's TCP connection, or nil
// when not connected.
func (c *Client) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil {
		return nil
	}
	return c.sess.conn.LocalAddr()
}
