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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/appframe"
	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/closewait"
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
	// puts hands the TLS sessions to the ClientSessionCache of WithTLS.
	puts *sessionPuts
	// wg accounts for the client's goroutines that run application code
	// (internal/workers): the session's reader, the report lanes, the
	// reports of state changes and of the end of a session, the dial, the
	// calls of a WithDialer connection's methods. Shutdown waits for them
	// within its bound and counts those it abandons inside application
	// code; a goroutine that calls Shutdown from application code is one
	// of them (appframe.Inside, Group.Wait).
	wg workers.Group
	// lateAbandoned counts the application code that runs after Shutdown
	// stopped waiting (goApp); lateRunning those still running.
	lateAbandoned atomic.Uint64
	lateRunning   atomic.Int64
	// dialing is set from the start of a connection attempt's transport
	// until it returned, also past the bound Connect waits for it: one
	// attempt's application code runs at a time (dial).
	dialing atomic.Bool

	// turn admits WithMaxPending unconnected requests at a time.
	turn   chan struct{}
	ctxSeq atomic.Uint64
	serial atomic.Uint32

	mu      sync.Mutex
	sess    *session
	state   ethernetip.State
	closed  bool
	lastErr error
	// closeDone is closed when the first Shutdown returns.
	closeDone chan struct{}
	// attempt is the connection attempt in progress, if any: Connect is
	// single-flight, and its other callers wait for it within their own
	// context.
	attempt *connectAttempt
	// ended is the last session over a WithDialer connection that was
	// lost, until its reader ended: a new attempt waits for that reader
	// within its context, and fails while it is abandoned inside the
	// connection's Read (Connect).
	ended *session
	// graces are the timers of boundReader that have not fired, by
	// session: the session's end (endSession) and Shutdown stop them.
	graces map[*session]*time.Timer
	// queued holds the state changes to report to the state handler, in
	// the order they happened; announcing is set while a goroutine reports
	// them (report). Another goroutine's state change is queued, never
	// reported concurrently or out of order.
	announcing bool
	queued     []stateReport
}

// connectAttempt is a connection attempt; done is closed when it ended,
// with err. cancel cancels its context (Shutdown).
type connectAttempt struct {
	done chan struct{}
	err  error
	// caller is the context of the Connect that makes the attempt; left is
	// set when the attempt failed after that context ended.
	caller context.Context
	left   bool
	cancel context.CancelFunc
}

// stateReport is a state change to report to the state handler.
type stateReport struct {
	state ethernetip.State
	err   error
	// after, when set, is application code to run in the report's place,
	// after the state changes queued before it: the Metrics.OnDisconnect
	// of a session whose loss another goroutine reports (endSession).
	after func()
}

// session is one TCP connection with its registered session handle and the
// reader goroutine that serves it.
type session struct {
	c      *Client
	conn   net.Conn
	handle uint32
	remote net.Addr
	local  net.Addr
	// tls is the state of the TLS connection (WithTLS), nil without TLS.
	tls *tls.ConnectionState
	// ext is set when conn is the application's code: a WithDialer
	// connection that is not a *net.TCPConn, with or without TLS over it.
	// Its methods then run within bounds the client owns (appconn.go).
	ext bool
	// rd is what the reader reads: conn, or an appReader of it.
	rd io.Reader
	// rw is the reader's worker; readerAbandoned is closed when the
	// reader was abandoned inside a WithDialer connection's Read after
	// the session ended (boundReader).
	rw              *workers.Worker
	readerAbandoned chan struct{}

	// wmu is the write lock, a slot of one (lock): a writer waits for it
	// within its context.
	wmu chan struct{}

	mu      sync.Mutex
	pending map[uint64]chan reply // by sender context
	conns   map[uint32]*Conn      // connected messaging, by both connection IDs
	err     error                 // set when the session ended
	// ended is closed when err is set; done when the reader ended.
	ended chan struct{}
	done  chan struct{}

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
	port := encap.TCPPort
	if o.tls != nil {
		port = encap.SecurePort
	}
	addr = withPort(addr, port)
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

		closeDone: make(chan struct{}),
	}
	c.rm, _ = o.metrics.(ethernetip.RequestMetrics)
	c.drops = newDropReports(c)
	c.packets = newPacketReports(c)
	c.puts = &sessionPuts{c: c, wake: make(chan struct{}, 1)}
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

// Done returns a channel that is closed when the client has ended: when
// its first Close or Shutdown returned, its sessions' readers and its
// other goroutines having ended (or been abandoned inside application
// code, see Abandoned). A lost session does not end the client: Connect,
// or a request with WithAutoReconnect, opens another; State and
// WithStateHandler report the loss.
func (c *Client) Done() <-chan struct{} { return c.closeDone }

// Err returns why the client ended: nil until Done is closed, then an
// error that matches ethernetip.ErrClosed.
func (c *Client) Err() error {
	select {
	case <-c.closeDone:
		return fmt.Errorf("client: %w", ethernetip.ErrClosed)
	default:
		return nil
	}
}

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

// withPort returns addr with port when it names none. An IPv6 address
// without a port may have its brackets.
func withPort(addr string, port int) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	if h, ok := strings.CutPrefix(addr, "["); ok {
		if h, ok = strings.CutSuffix(h, "]"); ok {
			addr = h
		}
	}
	return net.JoinHostPort(addr, strconv.Itoa(port))
}

// queueLocked queues state changes for the state handler; c.mu is held,
// by the code that makes these changes: the reports are queued in the
// order of the changes. It reports whether the caller is to start the
// report of the queue (announce on a goroutine of the client's, report),
// with no lock held: otherwise the goroutine reporting it reports these
// changes too, after the ones queued before them.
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
// the goroutine of w, a report goroutine of the client's (report): the
// state handler never runs on a goroutine of the application's, which
// would report the changes other goroutines queued. When the state handler
// ends the goroutine (runtime.Goexit), the rest is reported before it
// ends. Once Shutdown stopped waiting for the client's goroutines, nothing
// more is reported.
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
		if len(c.queued) == 0 || c.wg.Stopped() {
			c.announcing = false
			c.queued = nil
			c.mu.Unlock()
			done = true
			return
		}
		r := c.queued[0]
		c.queued = c.queued[1:]
		c.mu.Unlock()
		if r.after != nil {
			w.App(r.after)
			continue
		}
		w.App(func() { c.call("state handler", func() { f(r.state, r.err) }) })
	}
}

// report runs f on a goroutine of the client's, accounted in c.wg: f runs
// the application's code through its worker (Worker.App), so that Shutdown
// waits for it within its bound and counts it past that bound.
func (c *Client) report(f func(w *workers.Worker)) {
	w := c.wg.Add()
	go func() {
		defer c.wg.Done(w)
		f(w)
	}()
}

// announceOn starts the report of the queued state changes (announce) on a
// goroutine of the client's.
func (c *Client) announceOn() { c.report(c.announce) }

// call runs the application's code named name, and reports whether it
// returned normally: when it does not, the failure is logged with its
// stack and the client goes on.
func (c *Client) call(name string, f func()) bool { return callback.Do(c.log, name, f) }

// Connect dials the target and registers a session. It does nothing when
// the client is connected. It fails with an error that matches
// ErrConnectFailed and wraps the cause.
//
// Connect is single-flight: while one attempt is in progress, other calls
// wait for it, each within its own context bounded by WithTimeout, and
// return its result; when it failed because the context of the call that
// made it ended, one of them makes the next attempt. The attempt's transport runs on a goroutine of the
// client's: the Dialer, the methods of the connection it returns, the TLS
// handshake with the configuration's callbacks, and the RegisterSession
// exchange. Connect waits for it until its context, bounded by
// WithTimeout, ends, and 100 ms more; past that the attempt fails with an
// error that also matches ErrTimeout and wraps the context's error (also
// context.Canceled: the transport overran), its goroutine is abandoned and
// counted (Abandoned, AbandonedRunning until it returns), and a
// connection it returns later is closed there. Shutdown waits for that
// goroutine within its bound. Then, on Connect's caller and with no lock
// held, the client reports a failed TLS handshake (WithSecurityEvents) and
// calls Metrics.OnConnect and, for RegisterSession,
// Metrics.OnPacketSent and OnPacketReceived. The state handler is called
// on a goroutine of the client's, never on Connect's caller, which may
// return before: StateConnecting, then StateConnected or
// StateDisconnected. The session's reader runs before StateConnected is
// reported, so the state handler may send requests; a session lost at
// once is reported after StateConnected.
//
// The application code of one connection attempt runs at a time: while
// the transport of an abandoned attempt has not returned, Connect, and a
// reconnect (WithAutoReconnect), fail at once with an error that matches
// ErrConnectFailed and ErrBusy, and dial nothing. Likewise, when a
// session over a WithDialer connection ended, Connect waits within its
// context for that session's reader to leave the connection's Read; a
// reader still inside Read 100 ms after the connection's Close started is
// abandoned and counted (Abandoned, AbandonedRunning until Read returns),
// and Connect fails with the same error until that Read returns.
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
			if e := c.ended; e != nil {
				c.mu.Unlock()
				if err := c.awaitReader(wctx, e); err != nil {
					return err
				}
				continue
			}
			break
		}
		c.mu.Unlock()
		select {
		case <-a.done:
			if a.err != nil && !a.left {
				return a.err
			}
			if wctx.Err() != nil {
				return fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, ctxErr(wctx))
			}
		case <-wctx.Done():
			return fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, ctxErr(wctx))
		}
	}
	if e := c.commandRefused(encap.CommandRegisterSession); e != nil {
		c.mu.Unlock()
		// Nothing is dialed: the state stays.
		return fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, c.refuse(e, 0, 0))
	}
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	a := &connectAttempt{done: make(chan struct{}), caller: ctx, cancel: cancel}
	c.attempt = a
	c.state = ethernetip.StateConnecting
	announce := c.queueLocked(stateReport{state: ethernetip.StateConnecting, err: nil})
	c.mu.Unlock()
	if announce {
		c.announceOn()
	}
	return c.connect(actx, a)
}

// errDialBusy is the error of a connection attempt while the transport of
// an abandoned one has not returned; errReaderBusy while the reader of an
// ended session is abandoned inside a WithDialer connection's Read.
var (
	errDialBusy   = fmt.Errorf("%w: %w: an abandoned connection attempt has not returned", ethernetip.ErrConnectFailed, ethernetip.ErrBusy)
	errReaderBusy = fmt.Errorf("%w: %w: the reader of the previous session is abandoned inside the WithDialer connection's Read", ethernetip.ErrConnectFailed, ethernetip.ErrBusy)
)

// awaitReader waits within ctx for the reader of e, an ended session over
// a WithDialer connection, to end; it fails at once while that reader is
// abandoned inside the connection's Read (boundReader).
func (c *Client) awaitReader(ctx context.Context, e *session) error {
	select {
	case <-e.done:
	case <-e.readerAbandoned:
		select {
		case <-e.done:
		default:
			return errReaderBusy
		}
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, ctxErr(ctx))
	}
	c.mu.Lock()
	if c.ended == e {
		c.ended = nil
	}
	c.mu.Unlock()
	return nil
}

// connect makes the attempt a, which Connect registered.
func (c *Client) connect(ctx context.Context, a *connectAttempt) error {
	s, err := c.dial(ctx)
	c.mu.Lock()
	c.attempt = nil
	var reports []stateReport
	var rw *workers.Worker
	switch {
	case c.closed:
		// Close ran meanwhile, and canceled the attempt's context; it
		// reports StateDisconnected.
		if err == nil {
			err = ethernetip.ErrClosed
		} else {
			err = fmt.Errorf("%w: %w", ethernetip.ErrClosed, err)
		}
	case err != nil:
		c.state = ethernetip.StateDisconnected
		reports = append(reports, stateReport{state: ethernetip.StateDisconnected, err: err})
	default:
		c.sess, c.lastErr = s, nil
		c.state = ethernetip.StateConnected
		reports = append(reports, stateReport{state: ethernetip.StateConnected, err: nil})
		// The reader is a worker of the client's from now: Shutdown, which
		// takes the session under c.mu, waits for it.
		rw = c.wg.Add()
		s.rw = rw
	}
	// Queued with the change, before the reader starts: a loss it sees at
	// once is reported after them.
	announce := c.queueLocked(reports...)
	a.err, a.left = err, err != nil && !c.closed && a.caller.Err() != nil
	close(a.done)
	c.mu.Unlock()
	if announce {
		c.announceOn()
	}
	if err != nil {
		if s != nil {
			s.close(ethernetip.ErrClosed)
		}
		return err
	}
	s.rd = s.conn
	if s.ext {
		s.rd = appReader{s: s, w: rw}
	}
	go c.readLoop(s, rw)
	c.log.Info("session registered", "session", s.handle)
	return nil
}

// dialResult is what the transport of a connection attempt (dialTransport)
// did.
type dialResult struct {
	// conn is the registered connection, nil on failure (it is closed).
	conn net.Conn
	ext  bool
	// connected: the connection was established, TLS included
	// (Metrics.OnConnect).
	connected     bool
	remote, local net.Addr
	tls           *tls.ConnectionState
	// sent is the size of the RegisterSession written; reply the reply
	// read, when replied.
	sent         int
	reply        encap.Packet
	replied      bool
	handshakeErr error
	err          error
}

// errDialFailed is the error of a dial whose application code (the
// Dialer, the connection's methods, a TLS callback) did not return
// normally (a panic, logged with its stack).
var errDialFailed = fmt.Errorf("%w: the dial did not return normally", ethernetip.ErrConnectFailed)

// dial makes a connection attempt: the transport on a goroutine of the
// client's, bounded by ctx and the client's timeout (callBounded), then
// the reports of the attempt on the caller. It fails at once while the
// transport of an earlier attempt, abandoned, has not returned (dialing).
func (c *Client) dial(ctx context.Context) (*session, error) {
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	if !c.dialing.CompareAndSwap(false, true) {
		return nil, errDialBusy
	}
	r, out := callBounded(c, ctx, nil, func() dialResult {
		defer c.dialing.Store(false)
		var r dialResult
		if !c.call("dial (Dialer, net.Conn, TLS)", func() { r = c.dialTransport(ctx) }) {
			r = dialResult{err: errDialFailed}
		}
		return r
	}, func(r dialResult) {
		if r.conn != nil {
			// Returned after Connect gave up on it.
			_ = r.conn.Close()
		}
	})
	switch out {
	case callOverran:
		// The transport overran its bound: a timeout, whatever ended ctx,
		// whose error says which (Connect).
		return nil, fmt.Errorf("%w: %w: the dial did not return within %v of its context: abandoned: %w", ethernetip.ErrConnectFailed, ethernetip.ErrTimeout, connGrace, ctx.Err())
	case callFailed:
		return nil, errDialFailed
	default: // callReturned; no stop channel, never callStopped
	}
	if r.handshakeErr != nil {
		c.observe(SecurityEvent{Kind: EventHandshakeFailed, Err: r.handshakeErr})
	}
	// The connection is closed on every failure, and when application code
	// called here (Metrics) ends the goroutine with runtime.Goexit.
	registered := false
	defer func() {
		if !registered && r.conn != nil {
			closeConn(c, r.conn, r.ext)
		}
	}()
	if m := c.opts.metrics; m != nil && r.connected {
		c.call("Metrics.OnConnect", func() { m.OnConnect(r.remote) })
		if r.sent > 0 {
			c.call("Metrics.OnPacketSent", func() { m.OnPacketSent(r.remote, encap.CommandRegisterSession, r.sent) })
		}
		if r.replied {
			// On the goroutine that connects, the application's, as
			// Metrics.OnConnect: no reader runs yet.
			c.call("Metrics.OnPacketReceived", func() {
				m.OnPacketReceived(r.remote, r.reply.Command, encap.HeaderSize+len(r.reply.Data))
			})
		}
	}
	if r.err != nil {
		return nil, r.err
	}
	registered = true
	return &session{
		c:      c,
		conn:   r.conn,
		handle: r.reply.Session,
		remote: r.remote,
		local:  r.local,
		tls:    r.tls,
		ext:    r.ext,
		wmu:    make(chan struct{}, 1),

		readerAbandoned: make(chan struct{}),
		pending:         make(map[uint64]chan reply),
		conns:           make(map[uint32]*Conn),
		ended:           make(chan struct{}),
		done:            make(chan struct{}),
	}, nil
}

// dialTransport dials the target and registers a session, on a goroutine
// of the client's (dial): it runs the Dialer, the methods of the
// connection it returns and the TLS handshake with its callbacks. A
// connection that is not a *net.TCPConn is the application's code
// (r.ext). The connection is closed on every failure, also when that code
// does not return normally.
func (c *Client) dialTransport(ctx context.Context) (r dialResult) {
	conn, err := c.opts.dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		r.err = fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, timedOut(ctx, err))
		return r
	}
	if conn == nil {
		r.err = fmt.Errorf("%w: dialer returned no connection", ethernetip.ErrConnectFailed)
		return r
	}
	_, std := conn.(*net.TCPConn)
	r.ext = !std
	defer func() {
		if r.conn == nil {
			_ = conn.Close()
		}
	}()
	if c.opts.tls != nil {
		cfg, clock := c.tlsConfig()
		tc := tls.Client(conn, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			r.handshakeErr = err
			r.err = fmt.Errorf("%w: TLS handshake: %w", ethernetip.ErrConnectFailed, timedOut(ctx, err))
			return r
		}
		clock.freeze()
		st := tc.ConnectionState()
		r.tls = &st
		conn = tc
	}
	r.connected = true
	r.remote, r.local = conn.RemoteAddr(), conn.LocalAddr()
	// RegisterSession is answered before the reader runs: exchange it
	// here, bounded by the context's deadline (c.deadline sets one).
	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)
	if !r.ext {
		// A cancellation interrupts the exchange too. A WithDialer
		// connection is bounded by dial instead: no application code
		// runs on the goroutine of the context's AfterFunc.
		stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
		defer stop()
	}
	reg := encap.Packet{Header: encap.Header{Command: encap.CommandRegisterSession},
		Data: encap.Register{ProtocolVersion: encap.ProtocolVersion}.Encode()}
	// A RegisterSession always encodes.
	b, _ := reg.AppendTo(nil)
	if _, err := conn.Write(b); err != nil {
		r.err = fmt.Errorf("%w: RegisterSession: %w", ethernetip.ErrConnectFailed, timedOut(ctx, err))
		return r
	}
	r.sent = len(b)
	pkt, _, err := encap.ReadPacket(conn, nil, c.opts.maxPacket)
	if err != nil {
		r.err = fmt.Errorf("%w: RegisterSession reply: %w", ethernetip.ErrConnectFailed, timedOut(ctx, err))
		return r
	}
	r.reply, r.replied = pkt, true
	switch {
	case pkt.Command != encap.CommandRegisterSession:
		err = fmt.Errorf("%w: %s in reply to RegisterSession", ethernetip.ErrProtocol, pkt.Command)
	case pkt.Status != encap.StatusSuccess:
		err = &ethernetip.EncapError{Command: pkt.Command, Status: pkt.Status}
	case pkt.Session == 0:
		err = fmt.Errorf("%w: RegisterSession reply without a session handle", ethernetip.ErrProtocol)
	}
	if err != nil {
		r.err = fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, err)
		return r
	}
	_ = conn.SetDeadline(time.Time{})
	r.conn = conn
	return r
}

// timedOut names what ended a dial, a TLS handshake or the RegisterSession
// exchange that failed with err and was bounded by ctx: the end of ctx, which
// a connection reports as a failure of its own, or a timeout.
func timedOut(ctx context.Context, err error) error {
	var ne net.Error
	switch {
	case expired(ctx) && errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: %w", ethernetip.ErrTimeout, err)
	case expired(ctx), ctx.Err() != nil && !errors.Is(err, ctx.Err()):
		return fmt.Errorf("%w: %w", ctxErr(ctx), err)
	case errors.As(err, &ne) && ne.Timeout():
		return fmt.Errorf("%w: %w", ethernetip.ErrTimeout, err)
	}
	return err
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

// Close closes the client: Shutdown(context.Background()), bounded by
// WithCloseTimeout (5 s by default), except that goroutines abandoned inside
// application code are no error of Close: Abandoned counts them.
func (c *Client) Close() error {
	_, _, err := c.shutdown(context.Background())
	return err
}

// Shutdown unregisters the session and closes the connection; pending
// requests fail with ErrClosed. Its bound is the earlier of ctx's end and
// WithCloseTimeout (5 s by default) from the call: no context, Background
// included, makes it wait longer.
//
// Within that bound Shutdown sends UnRegisterSession, after a write in
// progress, within half of the bound and one second at most; it then
// closes the connection, waits for the session's reader, which ends once
// the connection is closed, and waits for the client's goroutines, which
// run the application's code, never Shutdown's caller: the packets read
// before (Metrics.OnPacketReceived), a report of dropped packets in
// progress (the log entry, Metrics.OnDecodeError), the end of a session
// lost before (the state handler, Metrics.OnDisconnect, the log entry),
// Metrics.OnPacketSent of the UnRegisterSession, StateDisconnected, and,
// when WithAllowedCommands does not allow UnRegisterSession, the refusal
// (WithSecurityEvents; the connection is then only closed); also a
// connection attempt in progress, which Shutdown cancels (it fails with
// ErrClosed), the TLS sessions handed to the
// ClientSessionCache (WithTLS) and the methods of a WithDialer
// connection, including its Read on the session's reader and its Close.
// Past the bound, the goroutines inside application code are counted
// (Abandoned, AbandonedRunning) and not waited for, nothing more is
// reported, and the packets not reported yet are counted
// (DropStats.ReportsDropped). Shutdown then returns an error that matches
// ethernetip.ErrClosed and the bound's error, with the number abandoned.
//
// Called from application code that the client, or another component of
// this module, called (the state handler, a metrics hook, a WithDialer
// connection's method, ...), Shutdown does not wait for the goroutine it
// runs on, nor for a write in progress or for the packets still to be
// reported (they are counted), any of which may be its own: once one
// goroutine of the client's is left inside application code, it is
// counted as abandoned at once, and Shutdown returns an error that matches
// ethernetip.ErrClosed with that number.
//
// Close is safe to call more than once and from multiple goroutines, and
// so is Shutdown. A later call waits for the first to return, within its
// own bound (ctx and WithCloseTimeout), and then returns nil: when it
// returns, the client's resources are released as the first call left
// them, and Done is closed. Past its bound it returns an error that
// matches ethernetip.ErrClosed and ctx's error. Called from application
// code that the library runs, a later call returns nil at once: the first
// may be waiting for its goroutine.
func (c *Client) Shutdown(ctx context.Context) error {
	n, cause, err := c.shutdown(ctx)
	if n == 0 {
		return err
	}
	if cause != nil {
		return fmt.Errorf("%w: %w: %d goroutines abandoned in application code", ethernetip.ErrClosed, cause, n)
	}
	return fmt.Errorf("%w: %d goroutines abandoned in application code", ethernetip.ErrClosed, n)
}

// shutdown is Shutdown: it returns the number of goroutines abandoned, the
// error of the bound that ended (nil when none did), and for a later call the
// error of its own wait.
func (c *Client) shutdown(ctx context.Context) (n int, cause, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.opts.closeTimeout)
	defer cancel()
	inside := appframe.Inside()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		if err := closewait.Wait(ctx, c.closeDone, inside); err != nil {
			return 0, nil, fmt.Errorf("%w: the first Shutdown has not returned: %w", ethernetip.ErrClosed, err)
		}
		return 0, nil, nil
	}
	c.closed = true
	defer close(c.closeDone)
	for gs, t := range c.graces {
		// Wait below bounds the readers of ended sessions.
		t.Stop()
		delete(c.graces, gs)
	}
	s := c.sess
	c.sess = nil
	if c.attempt != nil {
		// The attempt in progress ends: Shutdown waits for its goroutine
		// within its bound.
		c.attempt.cancel()
	}
	c.mu.Unlock()
	var refused *RefusedError
	sent := 0
	if s != nil {
		s.closing.Store(true)
		if refused = c.commandRefused(encap.CommandUnRegisterSession); refused == nil {
			sent = s.unregister(ctx, !inside)
		}
		// The client let go of s above: closing it reports nothing.
		s.close(ethernetip.ErrClosed)
		if !inside {
			// Called from application code, Shutdown does not wait for
			// the reader, which may be its caller (a WithDialer
			// connection's Read): Wait below counts it.
			select {
			case <-s.done:
			case <-ctx.Done():
			}
		}
	}
	c.drops.close()
	c.puts.close()
	c.mu.Lock()
	// A connection attempt in progress leaves the report to Shutdown.
	announce := c.state != ethernetip.StateDisconnected && c.queueLocked(stateReport{state: ethernetip.StateDisconnected, err: nil})
	c.state = ethernetip.StateDisconnected
	c.mu.Unlock()
	m := c.opts.metrics
	onSent := sent > 0 && m != nil
	if announce || refused != nil || onSent {
		c.report(func(w *workers.Worker) {
			// Deferred: each runs also when the code before it ends the
			// goroutine (runtime.Goexit), the refusal last.
			if refused != nil {
				defer w.App(func() { _ = c.refuse(refused, s.handle, 0) })
			}
			if announce {
				defer c.announce(w)
			}
			if onSent {
				w.App(func() {
					c.call("Metrics.OnPacketSent", func() { m.OnPacketSent(s.remote, encap.CommandUnRegisterSession, sent) })
				})
			}
		})
	}
	if !inside {
		c.packets.drain(ctx)
	}
	c.packets.close()
	n = c.wg.Wait(ctx)
	return n, context.Cause(ctx), nil
}

// Abandoned returns the number of the client's goroutines abandoned inside
// application code, over the life of the client: those Close and Shutdown
// stopped waiting for past their bound (the state handler, a metrics hook,
// a security event, the logger, the ClientSessionCache, a connection
// attempt, a WithDialer connection's method), the goroutine of the
// application code that called them, a connection attempt or a WithDialer
// connection's Write that did not return within its bound and 100 ms more,
// the reader of an ended session still inside a WithDialer connection's
// Read 100 ms after the connection's Close started, and a WithDialer
// connection's Close that runs after Shutdown returned.
// It is cumulative; AbandonedRunning says how many still run.
func (c *Client) Abandoned() uint64 { return c.wg.Abandoned() + c.lateAbandoned.Load() }

// AbandonedRunning returns how many of the goroutines Abandoned counts are
// still inside application code: it falls back as their code returns.
func (c *Client) AbandonedRunning() uint64 {
	return c.wg.AbandonedRunning() + uint64(c.lateRunning.Load())
}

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

// readLoop reads the session's packets on the goroutine of w, a worker of
// the client's. It runs no application code but a WithDialer connection's
// Read, inside Worker.App (appReader): the packets it reads, those it
// drops and the end of the session are reported on other goroutines
// (packetReports, dropReports, endSession).
func (c *Client) readLoop(s *session, w *workers.Worker) {
	// Unless set below, the connection's Read ended the goroutine
	// (runtime.Goexit).
	err := fmt.Errorf("%w: %w", ethernetip.ErrConnectionLost, errConnMethod)
	defer func() {
		if s.closing.Load() {
			err = ethernetip.ErrClosed
		}
		c.endSession(s, err)
		c.wg.Done(w)
	}()
	var buf []byte
	for {
		var pkt encap.Packet
		var rerr error
		pkt, buf, rerr = encap.ReadPacket(s.rd, buf, c.opts.maxPacket)
		if rerr != nil {
			err = readEndErr(rerr)
			return
		}
		c.onReceived(s.remote, pkt)
		if pkt.Session != s.handle && pkt.Command != encap.CommandListIdentity &&
			pkt.Command != encap.CommandListServices && pkt.Command != encap.CommandListInterfaces {
			c.drops.add(dropForeignSession, s.remote, nil, s.handle)
			continue
		}
		if pkt.Status == encap.StatusInvalidSessionHandle && pkt.Session == s.handle {
			s.disowned(pkt)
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
}

// readEndErr maps the error that ended the session's reader.
func readEndErr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: peer closed the connection", ethernetip.ErrConnectionLost)
	}
	if errors.Is(err, encap.ErrTooLarge) {
		return fmt.Errorf("%w: %w", ethernetip.ErrProtocol, err)
	}
	return fmt.Errorf("%w: %w", ethernetip.ErrConnectionLost, err)
}

// endSession ends s after its reader stopped with err: the session closes
// and done is closed, and its end is reported on a goroutine of the
// client's (report): the log entry and the state handler when the session
// was lost, then Metrics.OnDisconnect. When another goroutine reports the
// queued state changes, OnDisconnect is queued after them, so that it
// still follows the report of the loss.
func (c *Client) endSession(s *session, err error) {
	lost, announce := s.end(err)
	close(s.done)
	// The reader ended: nothing is left to bound.
	c.stopGrace(s)
	m := c.opts.metrics
	if !lost && !announce && m == nil {
		return
	}
	s.mu.Lock()
	cause := s.err
	s.mu.Unlock()
	if errors.Is(cause, ethernetip.ErrClosed) {
		cause = nil
	}
	disconnect := func() { c.call("Metrics.OnDisconnect", func() { m.OnDisconnect(s.remote, cause) }) }
	c.report(func(w *workers.Worker) {
		here := m != nil
		if here && !announce {
			// Another goroutine reports the queued state changes, this
			// session's among them: OnDisconnect follows them there.
			c.mu.Lock()
			if c.announcing {
				c.queued = append(c.queued, stateReport{after: disconnect})
				here = false
			}
			c.mu.Unlock()
		}
		// Deferred: each runs also when the code before it ends the
		// goroutine (runtime.Goexit).
		if here {
			defer w.App(disconnect)
		}
		c.reportLoss(w, lost, announce, err)
	})
}

// reportLoss reports a lost session on w, a report goroutine of the
// client's: the log entry, then the queued state changes (announce).
func (c *Client) reportLoss(w *workers.Worker, lost, announce bool, err error) {
	if announce {
		defer c.announce(w)
	}
	if lost {
		w.App(func() { c.log.Warn("session lost", "error", err) })
	}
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
	if s.ext {
		c.ended = s
	}
	announce = c.state != ethernetip.StateDisconnected && c.queueLocked(stateReport{state: ethernetip.StateDisconnected, err: err})
	c.state = ethernetip.StateDisconnected
	c.mu.Unlock()
	return true, announce
}

// disowned ends the session because of pkt, in which the target says that
// it does not know the session's handle: nothing sent in this session can
// succeed any more. The request that pkt answers fails with its status, and
// finds the session gone, so that a retry registers a new one; every other
// pending request, and every connection, fails as with a lost session.
func (s *session) disowned(pkt encap.Packet) {
	var ch chan reply
	if pkt.Command != encap.CommandSendUnitData {
		ch = s.take(pkt)
	}
	s.close(fmt.Errorf("%w: %w", ethernetip.ErrConnectionLost, &ethernetip.EncapError{Command: pkt.Command, Status: pkt.Status}))
	if ch != nil {
		ch <- reply{pkt: pkt}
	}
}

// take returns the channel of the request with the sender context of pkt,
// which is no longer pending then, or nil.
func (s *session) take(pkt encap.Packet) chan reply {
	id := binary.LittleEndian.Uint64(pkt.Context[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	ch := s.pending[id]
	delete(s.pending, id)
	return ch
}

// dispatch delivers a reply to the request with its sender context.
func (s *session) dispatch(pkt encap.Packet) {
	ch := s.take(pkt)
	if ch == nil {
		s.c.drops.add(dropUnmatched, s.remote, nil, s.handle)
		return
	}
	pkt.Data = append([]byte(nil), pkt.Data...)
	ch <- reply{pkt: pkt}
}

// close ends the session (end) on the goroutine that saw err, and reports
// a lost session on a goroutine of the client's (reportLoss), never on the
// application's goroutine that saw err.
func (s *session) close(err error) {
	lost, announce := s.end(err)
	if lost || announce {
		s.c.report(func(w *workers.Worker) { s.c.reportLoss(w, lost, announce, err) })
	}
}

// end ends the session without running application code: the connection
// is closed (closeConn) and every pending request fails with err. The
// client lets go of the session first: whoever sees err and tries again
// must not get this session back, or a retry fails with the old error
// instead of reconnecting. It returns detach's results.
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
	close(s.ended)
	pending := s.pending
	s.pending = map[uint64]chan reply{}
	conns := s.conns
	s.conns = map[uint32]*Conn{}
	s.mu.Unlock()
	s.closeConn()
	if s.ext && !s.closing.Load() {
		s.boundReader()
	}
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

// boundReader bounds the reader of the ended session s over a WithDialer
// connection: when it has not ended connGrace after the connection's Close
// started (closeConn), it is abandoned and counted (Group.Abandon:
// Abandoned, and AbandonedRunning until Read returns), and a new
// connection attempt fails until it ended (Connect). Shutdown bounds the
// reader itself.
func (s *session) boundReader() {
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		// Shutdown bounds the reader itself.
		return
	}
	if c.graces == nil {
		c.graces = map[*session]*time.Timer{}
	}
	c.graces[s] = time.AfterFunc(connGrace, func() { c.graceExpired(s) })
}

// graceExpired abandons the reader of s when it has not ended connGrace
// after the connection's Close started. Under c.mu: a timer that fired as
// Shutdown stopped it does nothing once the client is closed.
func (c *Client) graceExpired(s *session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.graces, s)
	if c.closed {
		return
	}
	select {
	case <-s.done:
		return
	default:
	}
	if s.rw != nil && c.wg.Abandon(s.rw) {
		close(s.readerAbandoned)
	}
}

// stopGrace stops the timer of boundReader for s, if it has not fired.
func (c *Client) stopGrace(s *session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t := c.graces[s]; t != nil {
		t.Stop()
		delete(c.graces, s)
	}
}

// endErr returns the error the session ended with, nil while it runs.
func (s *session) endErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// send writes pkt for a request, with the write lock held (lock), which it
// releases, and then reports it to Metrics.OnPacketSent on the caller. The
// write deadline is the client's timeout, never a request's deadline: the
// stream is shared, and a write that cannot complete within the timeout
// means the peer stopped reading, which ends the session (the caller ends
// it on an error). A request waits for the lock only within its own
// context. The hook runs after the lock is released, as on the server: a
// hook that writes or that takes time holds no other writer of the
// session.
func (s *session) send(pkt encap.Packet) error {
	b, err := pkt.AppendTo(make([]byte, 0, encap.HeaderSize+len(pkt.Data)))
	if err != nil {
		<-s.wmu
		return err
	}
	if _, err := s.writeLocked(b, time.Now().Add(s.c.opts.timeout), s.ended); err != nil {
		return err
	}
	if m := s.c.opts.metrics; m != nil {
		s.c.call("Metrics.OnPacketSent", func() { m.OnPacketSent(s.remote, pkt.Command, len(b)) })
	}
	return nil
}

// unregister sends UnRegisterSession for Shutdown, whose bound ctx has a
// deadline: within one second at most and half of what is left of ctx, so
// that the rest of the bound remains for the session's reader and the
// client's goroutines, it waits for the write lock (with wait false, only
// when it is free) and writes. It returns the size written, 0 when nothing
// was.
func (s *session) unregister(ctx context.Context, wait bool) int {
	b, _ := encap.Packet{Header: encap.Header{Command: encap.CommandUnRegisterSession, Session: s.handle}}.AppendTo(nil)
	end, _ := ctx.Deadline()
	ctx, cancel := context.WithTimeout(ctx, min(time.Second, time.Until(end)/2))
	defer cancel()
	if s.lock(ctx, wait) != nil {
		return 0
	}
	dl, _ := ctx.Deadline()
	n, err := s.writeLocked(b, dl, ctx.Done())
	if err != nil {
		return 0
	}
	return n
}

// roundTrip sends an encapsulation packet with a fresh sender context and
// waits for the reply with that context. It returns the session it used,
// nil when nothing was sent.
func (c *Client) roundTrip(ctx context.Context, cmd encap.Command, data []byte) (encap.Packet, *session, error) {
	ctx, cancel := c.deadline(ctx)
	defer cancel()
	s, err := c.current(ctx)
	if err != nil {
		return encap.Packet{}, nil, err
	}
	select {
	case c.turn <- struct{}{}:
	case <-ctx.Done():
		return encap.Packet{}, nil, ctxErr(ctx)
	}
	defer func() { <-c.turn }()

	if ctx.Err() != nil {
		// Expired while waiting for a turn: nothing was sent.
		return encap.Packet{}, nil, ctxErr(ctx)
	}
	if s.endErr() != nil {
		// The session ended while the request waited for its turn. Nothing
		// was sent, so the request may still have a session of its own.
		if s, err = c.current(ctx); err != nil {
			return encap.Packet{}, nil, err
		}
	}
	id := c.ctxSeq.Add(1)
	ch := make(chan reply, 1)
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return encap.Packet{}, nil, err
	}
	s.pending[id] = ch
	s.mu.Unlock()

	if err := s.lock(ctx, true); err != nil {
		// Nothing was sent.
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return encap.Packet{}, nil, err
	}
	h := encap.Header{Command: cmd, Session: s.handle}
	binary.LittleEndian.PutUint64(h.Context[:], id)
	if err := s.send(encap.Packet{Header: h, Data: data}); err != nil {
		s.close(fmt.Errorf("%w: write: %w", ethernetip.ErrConnectionLost, err))
		// The end of the session fails the request, unless the target had
		// answered it before all of it was written: then that is its answer.
		pkt, err := replyTo(cmd, <-ch)
		return pkt, s, err
	}
	select {
	case r := <-ch:
		pkt, err := replyTo(cmd, r)
		return pkt, s, err
	case <-ctx.Done():
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return encap.Packet{}, s, ctxErr(ctx)
	}
}

// replyTo returns the packet of r, the reply to a cmd, and why it is not a
// successful one.
func replyTo(cmd encap.Command, r reply) (encap.Packet, error) {
	switch {
	case r.err != nil:
		return encap.Packet{}, r.err
	case r.pkt.Status != encap.StatusSuccess:
		return r.pkt, &ethernetip.EncapError{Command: r.pkt.Command, Status: r.pkt.Status}
	case r.pkt.Command != cmd:
		return r.pkt, fmt.Errorf("%w: %s in reply to %s", ethernetip.ErrProtocol, r.pkt.Command, cmd)
	}
	return r.pkt, nil
}

// ctxErr maps the end of a request's context: a deadline is a timeout.
func ctxErr(ctx context.Context) error {
	if expired(ctx) {
		return fmt.Errorf("%w: %w", ethernetip.ErrTimeout, context.DeadlineExceeded)
	}
	return ctx.Err()
}

// expired reports whether ctx ended at its deadline. A socket given the
// deadline of ctx can fail a moment before the timer of ctx runs: a deadline
// that passed counts, when ctx was not canceled before.
func expired(ctx context.Context) bool {
	if err := ctx.Err(); err != nil {
		return errors.Is(err, context.DeadlineExceeded)
	}
	dl, ok := ctx.Deadline()
	return ok && !time.Now().Before(dl)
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
	return c.sess.local
}
