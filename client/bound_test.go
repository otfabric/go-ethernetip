// SPDX-License-Identifier: MIT

package client

// Close, Shutdown, Connect and requests are bounded whatever the
// application's code does: the state handler, metrics hooks, the logger,
// the Dialer and the methods of the connection it returns.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/server"
)

// returnBound is how long a call bounded by a close timeout of 100 ms, or
// by a context of a few hundred milliseconds, may take in these tests.
const returnBound = 3 * time.Second

// holdGate blocks its callers until opened; it is opened at cleanup, so
// that nothing is left running for the leak check.
type holdGate struct {
	once    sync.Once
	ch      chan struct{}
	entered chan struct{}
	eonce   sync.Once
}

func newHoldGate(t *testing.T) *holdGate {
	g := &holdGate{ch: make(chan struct{}), entered: make(chan struct{})}
	t.Cleanup(g.open)
	return g
}

func (g *holdGate) open() { g.once.Do(func() { close(g.ch) }) }

func (g *holdGate) block() {
	g.eonce.Do(func() { close(g.entered) })
	<-g.ch
}

func (g *holdGate) waitEntered(t *testing.T, what string) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s was never called", what)
	}
}

// returnsBy runs f and reports whether it returned within returnBound; the
// goroutine is joined at cleanup, after the gates opened.
func returnsBy(t *testing.T, f func()) bool {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	t.Cleanup(func() { <-done })
	select {
	case <-done:
		return true
	case <-time.After(returnBound):
		return false
	}
}

// holdMetrics blocks OnPacketReceived once armed, and OnPacketSent of one
// command.
type holdMetrics struct {
	recv, sent *holdGate
	recvArmed  atomic.Bool
	sentCmd    encap.Command
}

func (m *holdMetrics) OnConnect(net.Addr)            {}
func (m *holdMetrics) OnDisconnect(net.Addr, error)  {}
func (m *holdMetrics) OnDecodeError(net.Addr, error) {}
func (m *holdMetrics) OnPacketReceived(net.Addr, encap.Command, int) {
	if m.recv != nil && m.recvArmed.Load() {
		m.recv.block()
	}
}

func (m *holdMetrics) OnPacketSent(_ net.Addr, cmd encap.Command, _ int) {
	if m.sent != nil && cmd == m.sentCmd {
		m.sent.block()
	}
}

// holdLogger blocks the entries whose text contains match.
type holdLogger struct {
	match string
	g     *holdGate
}

func (l *holdLogger) check(format string, args ...any) {
	if strings.Contains(fmt.Sprintf(format, args...), l.match) {
		l.g.block()
	}
}
func (l *holdLogger) Debugf(f string, a ...any) { l.check(f, a...) }
func (l *holdLogger) Infof(f string, a ...any)  { l.check(f, a...) }
func (l *holdLogger) Warnf(f string, a ...any)  { l.check(f, a...) }
func (l *holdLogger) Errorf(f string, a ...any) { l.check(f, a...) }

// TestShutdownWithoutDeadlineIsBounded: Shutdown with a context that never
// ends waits for blocked application code no longer than the client's
// close timeout, then abandons and counts it.
func TestShutdownWithoutDeadlineIsBounded(t *testing.T) {
	t.Run("state handler", func(t *testing.T) {
		f := newFakeTarget(t, nil)
		g := newHoldGate(t)
		c, err := Dial(ctxT(t), f.addr(), WithCloseTimeout(100*time.Millisecond),
			WithStateHandler(func(s ethernetip.State, _ error) {
				if s == ethernetip.StateDisconnected {
					g.block()
				}
			}))
		if err != nil {
			t.Fatal(err)
		}
		if !returnsBy(t, func() { _ = c.Shutdown(context.Background()) }) {
			g.open()
			t.Errorf("Shutdown(context.Background()) has not returned after %v while the state handler blocks (WithCloseTimeout 100ms); Abandoned=%d", returnBound, c.Abandoned())
		}
	})
	t.Run("OnPacketReceived", func(t *testing.T) {
		f := newFakeTarget(t, nil)
		m := &holdMetrics{recv: newHoldGate(t)}
		c, err := Dial(ctxT(t), f.addr(), WithCloseTimeout(100*time.Millisecond), WithMetrics(m))
		if err != nil {
			t.Fatal(err)
		}
		m.recvArmed.Store(true)
		f.mu.Lock()
		p := f.peers[0]
		f.mu.Unlock()
		p.send(t, encap.Packet{Header: encap.Header{Command: encap.CommandNOP, Session: fakeSession}})
		m.recv.waitEntered(t, "OnPacketReceived")
		if !returnsBy(t, func() { _ = c.Shutdown(context.Background()) }) {
			m.recv.open()
			t.Errorf("Shutdown(context.Background()) has not returned after %v while OnPacketReceived blocks (WithCloseTimeout 100ms)", returnBound)
		}
	})
}

// TestCloseRunsNoApplicationCodeOnItsCaller: Close runs neither
// Metrics.OnPacketSent of its UnRegisterSession nor the logger on its
// caller: both run on goroutines of the client's, within its bound.
func TestCloseRunsNoApplicationCodeOnItsCaller(t *testing.T) {
	t.Run("OnPacketSent", func(t *testing.T) {
		f := newFakeTarget(t, nil)
		m := &holdMetrics{sent: newHoldGate(t), sentCmd: encap.CommandUnRegisterSession}
		c, err := Dial(ctxT(t), f.addr(), WithCloseTimeout(100*time.Millisecond), WithMetrics(m))
		if err != nil {
			t.Fatal(err)
		}
		if !returnsBy(t, func() { _ = c.Close() }) {
			m.sent.open()
			t.Errorf("Close has not returned after %v while Metrics.OnPacketSent blocks on its UnRegisterSession (WithCloseTimeout 100ms)", returnBound)
		}
	})
	t.Run("Logger", func(t *testing.T) {
		f := newFakeTarget(t, nil)
		sh := newHoldGate(t)
		lg := &holdLogger{match: "shutdown abandoned application code", g: newHoldGate(t)}
		c, err := Dial(ctxT(t), f.addr(), WithCloseTimeout(100*time.Millisecond), WithLogger(lg),
			WithStateHandler(func(s ethernetip.State, _ error) {
				if s == ethernetip.StateDisconnected {
					sh.block()
				}
			}))
		if err != nil {
			t.Fatal(err)
		}
		if !returnsBy(t, func() { _ = c.Close() }) {
			lg.g.open()
			sh.open()
			t.Errorf("Close has not returned after %v: past its bound (WithCloseTimeout 100ms) it calls the application's logger on its caller, which blocks", returnBound)
		}
	})
}

// holdConn is a Dialer connection (a transport extension) whose Read or
// Write, once armed, waits for a gate and ignores deadlines and Close.
type holdConn struct {
	net.Conn
	readArmed, writeArmed atomic.Bool
	g                     *holdGate
	noDeadlines           bool
}

func (c *holdConn) SetDeadline(t time.Time) error {
	if c.noDeadlines {
		return nil
	}
	return c.Conn.SetDeadline(t)
}

func (c *holdConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.readArmed.Load() {
		c.g.block()
	}
	return n, err
}

func (c *holdConn) Write(b []byte) (int, error) {
	if c.writeArmed.Load() {
		c.g.block()
	}
	return c.Conn.Write(b)
}

type holdDialer struct {
	g *holdGate
	// armRead arms the Read of the connection at once, which also
	// ignores deadlines: the reply to RegisterSession is read, then Read
	// waits for the gate.
	armRead bool
	mu      sync.Mutex
	conn    *holdConn
}

func (d *holdDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	hc := &holdConn{Conn: c, g: d.g, noDeadlines: d.armRead}
	hc.readArmed.Store(d.armRead)
	d.mu.Lock()
	d.conn = hc
	d.mu.Unlock()
	return hc, nil
}

// TestDialerConnBounded: the methods of a Dialer's connection are
// application code (a transport extension): Close waits for them only
// within its bound, and a request waits for the session's write lock,
// which a Write holds, only within its own context.
func TestDialerConnBounded(t *testing.T) {
	t.Run("Read/Close", func(t *testing.T) {
		f := newFakeTarget(t, nil)
		d := &holdDialer{g: newHoldGate(t)}
		c, err := Dial(ctxT(t), f.addr(), WithCloseTimeout(100*time.Millisecond), WithDialer(d))
		if err != nil {
			t.Fatal(err)
		}
		d.conn.readArmed.Store(true)
		f.mu.Lock()
		p := f.peers[0]
		f.mu.Unlock()
		p.send(t, encap.Packet{Header: encap.Header{Command: encap.CommandNOP, Session: fakeSession}})
		d.g.waitEntered(t, "the connection's Read")
		if !returnsBy(t, func() { _ = c.Close() }) {
			d.g.open()
			t.Errorf("Close has not returned after %v while the Dialer connection's Read ignores Close (WithCloseTimeout 100ms)", returnBound)
		}
	})
	t.Run("Write/OtherRequest", func(t *testing.T) {
		f := newFakeTarget(t, nil)
		d := &holdDialer{g: newHoldGate(t)}
		c, err := Dial(ctxT(t), f.addr(), WithCloseTimeout(100*time.Millisecond), WithDialer(d), WithMaxPending(2))
		if err != nil {
			t.Fatal(err)
		}
		d.conn.writeArmed.Store(true)
		go func() { _, _ = c.ListServices(context.Background()) }()
		d.g.waitEntered(t, "the connection's Write")
		ok := returnsBy(t, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			_, _ = c.ListServices(ctx)
		})
		closed := returnsBy(t, func() { _ = c.Close() })
		if !ok {
			t.Errorf("a second request has not returned after %v although its context ended after 500ms: it waits for the session's write lock, held by the Dialer connection's Write", returnBound)
		}
		if !closed {
			t.Errorf("Close has not returned after %v while the Dialer connection's Write holds the session's write lock (WithCloseTimeout 100ms)", returnBound)
		}
		d.g.open()
	})
	t.Run("Write/Close", func(t *testing.T) {
		f := newFakeTarget(t, nil)
		d := &holdDialer{g: newHoldGate(t)}
		c, err := Dial(ctxT(t), f.addr(), WithCloseTimeout(100*time.Millisecond), WithDialer(d))
		if err != nil {
			t.Fatal(err)
		}
		d.conn.writeArmed.Store(true)
		if !returnsBy(t, func() { _ = c.Close() }) {
			d.g.open()
			t.Fatalf("Close has not returned after %v while the Dialer connection's Write of its UnRegisterSession blocks (WithCloseTimeout 100ms)", returnBound)
		}
		// The Write is abandoned. The bound ended while it held Close, so
		// the session's reader, which ends once Close closed the socket,
		// is counted too when it had not ended yet: the contract abandons
		// what still runs past the bound.
		if n := c.Abandoned(); n < 1 || n > 2 {
			t.Errorf("Abandoned = %d, want the Write (1), and the reader that had not ended yet (2)", n)
		}
	})
}

// TestDialerConnWriteOverrun: a request waits for a Dialer connection's
// Write that ignores its deadline until that deadline and the grace; the
// Write is then abandoned and counted, the session ends and the request
// fails with a timeout.
func TestDialerConnWriteOverrun(t *testing.T) {
	f := newFakeTarget(t, nil)
	d := &holdDialer{g: newHoldGate(t)}
	c := dialT(t, f.addr(), WithDialer(d), WithTimeout(200*time.Millisecond))
	d.conn.writeArmed.Store(true)
	var err error
	if !returnsBy(t, func() { _, err = c.ListServices(context.Background()) }) {
		d.g.open()
		t.Fatalf("the request has not returned after %v while the Dialer connection's Write ignores its deadline (WithTimeout 200ms)", returnBound)
	}
	if !errors.Is(err, ethernetip.ErrConnectionLost) || !errors.Is(err, ethernetip.ErrTimeout) {
		t.Errorf("request = %v, want ErrConnectionLost and ErrTimeout", err)
	}
	if n, r := c.Abandoned(), c.AbandonedRunning(); n != 1 || r != 1 {
		t.Errorf("Abandoned = %d, AbandonedRunning = %d while the Write runs; want 1, 1", n, r)
	}
	if s := c.State(); s != ethernetip.StateDisconnected {
		t.Errorf("state %v, want disconnected", s)
	}
	d.g.open()
	eventually(t, 5*time.Second, "the Write returned", func() bool { return c.AbandonedRunning() == 0 })
	if n := c.Abandoned(); n != 1 {
		t.Errorf("Abandoned = %d after the Write returned, want 1", n)
	}
}

// TestDialerConnWriteCallsClose: Close called from a Dialer connection's
// Write does not wait for the write in progress, its own, and returns.
func TestDialerConnWriteCallsClose(t *testing.T) {
	f := newFakeTarget(t, nil)
	cd := &callingDialer{}
	c := dialT(t, f.addr(), WithDialer(cd))
	closed := make(chan error, 1)
	onWrite := func() { closed <- c.Close() }
	cd.onWrite.Store(&onWrite)
	go func() { _, _ = c.ListServices(context.Background()) }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(returnBound):
		t.Fatalf("Close called from the Dialer connection's Write has not returned after %v", returnBound)
	}
	if s := c.State(); s != ethernetip.StateDisconnected {
		t.Errorf("state %v", s)
	}
}

// callingConn runs onWrite once, from its next Write.
type callingConn struct {
	net.Conn
	d *callingDialer
}

func (c callingConn) Write(b []byte) (int, error) {
	if f := c.d.onWrite.Swap(nil); f != nil {
		(*f)()
	}
	return c.Conn.Write(b)
}

type callingDialer struct {
	onWrite atomic.Pointer[func()]
}

func (d *callingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return callingConn{Conn: c, d: d}, nil
}

// TestConnectBoundedWhileDialerIgnoresContext: a Dialer or a TLS callback
// that ignores the context holds Connect no longer than its context
// (WithTimeout) and the grace: the attempt is abandoned and counted, and a
// connection the Dialer returns later is closed.
func TestConnectBoundedWhileDialerIgnoresContext(t *testing.T) {
	t.Run("Dialer", func(t *testing.T) {
		var mu sync.Mutex
		closedConns := 0
		_, addr := startServer(t, server.WithSecurityEvents(func(e server.SecurityEvent) {
			if e.Kind == server.EventConnectionClosed {
				mu.Lock()
				closedConns++
				mu.Unlock()
			}
		}))
		d := newHeldDialer()
		c, err := New(addr, WithDialer(d), WithTimeout(200*time.Millisecond), WithCloseTimeout(100*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		defer func() {
			select {
			case <-d.release:
			default:
				close(d.release)
			}
		}()
		if !returnsBy(t, func() { err = c.Connect(context.Background()) }) {
			close(d.release)
			t.Fatalf("Connect has not returned after %v while the Dialer ignores its context (WithTimeout 200ms)", returnBound)
		}
		if !errors.Is(err, ethernetip.ErrConnectFailed) || !errors.Is(err, ethernetip.ErrTimeout) {
			t.Errorf("Connect = %v, want ErrConnectFailed and ErrTimeout", err)
		}
		if n, r := c.Abandoned(), c.AbandonedRunning(); n != 1 || r != 1 {
			t.Errorf("Abandoned = %d, AbandonedRunning = %d while the Dialer runs; want 1, 1", n, r)
		}
		close(d.release)
		eventually(t, 5*time.Second, "the Dialer returned", func() bool { return c.AbandonedRunning() == 0 })
		eventually(t, 5*time.Second, "the connection it returned closed", func() bool {
			mu.Lock()
			defer mu.Unlock()
			return closedConns == 1
		})
	})
	t.Run("net.Conn.Read", func(t *testing.T) {
		var mu sync.Mutex
		closedConns := 0
		_, addr := startServer(t, server.WithSecurityEvents(func(e server.SecurityEvent) {
			if e.Kind == server.EventConnectionClosed {
				mu.Lock()
				closedConns++
				mu.Unlock()
			}
		}))
		d := &holdDialer{g: newHoldGate(t), armRead: true}
		c, err := New(addr, WithDialer(d), WithTimeout(200*time.Millisecond), WithCloseTimeout(100*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		if !returnsBy(t, func() { err = c.Connect(context.Background()) }) {
			d.g.open()
			t.Fatalf("Connect has not returned after %v while the Dialer connection's Read ignores its deadline (WithTimeout 200ms)", returnBound)
		}
		if !errors.Is(err, ethernetip.ErrConnectFailed) || !errors.Is(err, ethernetip.ErrTimeout) {
			t.Errorf("Connect = %v, want ErrConnectFailed and ErrTimeout", err)
		}
		if n := c.Abandoned(); n != 1 {
			t.Errorf("Abandoned = %d, want 1", n)
		}
		// The Read returns the reply: the attempt registered a session,
		// which nobody waits for any more, and closes it.
		d.g.open()
		eventually(t, 5*time.Second, "the Read returned", func() bool { return c.AbandonedRunning() == 0 })
		eventually(t, 5*time.Second, "the connection closed", func() bool {
			mu.Lock()
			defer mu.Unlock()
			return closedConns == 1
		})
	})
	t.Run("TLS VerifyConnection", func(t *testing.T) {
		cfg, pool := selfSigned(t)
		_, addr := startServer(t, server.WithTLS(cfg))
		g := newHoldGate(t)
		// The bound must leave the handshake time to reach VerifyConnection:
		// 200 ms did not under GOARCH=386 on an emulated runner, where the
		// key exchange alone took longer (a timeout in the handshake is
		// TestConnectTimeoutClassified's case).
		c, err := New(addr, WithTimeout(time.Second), WithCloseTimeout(100*time.Millisecond),
			WithTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, VerifyConnection: func(tls.ConnectionState) error {
				g.block()
				return nil
			}}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		if !returnsBy(t, func() { err = c.Connect(context.Background()) }) {
			g.open()
			t.Fatalf("Connect has not returned after %v while VerifyConnection ignores its context (WithTimeout 1s)", returnBound)
		}
		if !errors.Is(err, ethernetip.ErrConnectFailed) || !errors.Is(err, ethernetip.ErrTimeout) {
			t.Errorf("Connect = %v, want ErrConnectFailed and ErrTimeout", err)
		}
		if n := c.Abandoned(); n != 1 {
			t.Errorf("Abandoned = %d, want 1", n)
		}
		g.open()
		eventually(t, 5*time.Second, "VerifyConnection returned", func() bool { return c.AbandonedRunning() == 0 })
	})
}

// applicationRequest runs f on the calling goroutine with a frame the
// state handler looks for (calledFrom).
//
//go:noinline
func applicationRequest(f func()) { f() }

// calledFrom reports whether the caller runs below a frame of the function
// named fn of this package.
func calledFrom(fn string) bool {
	pcs := make([]uintptr, 128)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, "/client."+fn) {
			return true
		}
		if !more {
			return false
		}
	}
}

// TestStateChangesOffRequestGoroutine: the state handler never runs on the
// goroutine of a request that saw the loss of the session, so that such a
// goroutine never reports the state changes another goroutine queued
// meanwhile (a Connect).
func TestStateChangesOffRequestGoroutine(t *testing.T) {
	_, addr := startServer(t)
	fail := &atomic.Bool{}
	g := newHoldGate(t)
	type seen struct {
		state     ethernetip.State
		onRequest bool
	}
	var mu sync.Mutex
	var log []seen
	c := dialT(t, addr, WithDialer(failDialer{fail}), WithStateHandler(func(s ethernetip.State, _ error) {
		mu.Lock()
		log = append(log, seen{s, calledFrom("applicationRequest")})
		mu.Unlock()
		if s == ethernetip.StateDisconnected {
			g.block()
		}
	}))
	eventually(t, 5*time.Second, "StateConnected reported", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(log) == 2
	})
	fail.Store(true)
	requested := make(chan error, 1)
	go applicationRequest(func() { _, err := c.Identity(ctxT(t)); requested <- err })
	g.waitEntered(t, "the state handler at the loss")
	fail.Store(false)
	if err := c.Connect(ctxT(t)); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	g.open()
	if err := <-requested; !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Errorf("request = %v, want ErrConnectionLost", err)
	}
	eventually(t, 5*time.Second, "the new session reported", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(log) == 5
	})
	mu.Lock()
	defer mu.Unlock()
	for _, s := range log {
		if s.onRequest {
			t.Errorf("the state change %v was reported on the goroutine of the request that saw the loss; states %v", s.state, log)
		}
	}
}

// slowConn is a Dialer connection whose Write, once armed, takes until its
// write deadline and then fails with a timeout, as a peer that stopped
// reading.
type slowConn struct {
	net.Conn
	armed   *atomic.Bool
	entered chan struct{}
	dl      atomic.Int64
}

func (c *slowConn) SetWriteDeadline(t time.Time) error {
	c.dl.Store(t.UnixNano())
	return c.Conn.SetWriteDeadline(t)
}

func (c *slowConn) Write(b []byte) (int, error) {
	if c.armed.CompareAndSwap(true, false) {
		close(c.entered)
		<-time.After(time.Until(time.Unix(0, c.dl.Load())))
		return 0, os.ErrDeadlineExceeded
	}
	return c.Conn.Write(b)
}

type slowDialer struct {
	armed   *atomic.Bool
	entered chan struct{}
}

func (d slowDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &slowConn{Conn: c, armed: d.armed, entered: d.entered}, nil
}

// TestWriteLockWithinRequestDeadline: a request waits for the session's
// write lock, held by a write that takes until the client's timeout, no
// longer than its own deadline; the write that honours its deadline is not
// abandoned.
func TestWriteLockWithinRequestDeadline(t *testing.T) {
	_, addr := startServer(t)
	d := slowDialer{armed: &atomic.Bool{}, entered: make(chan struct{})}
	c := dialT(t, addr, WithDialer(d), WithTimeout(2*time.Second), WithMaxPending(2))
	d.armed.Store(true)
	first := make(chan error, 1)
	go func() { _, err := c.Identity(context.Background()); first <- err }()
	waitFor(t, d.entered, "the first write")
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := c.Identity(ctx)
	if d := time.Since(start); d > time.Second {
		t.Errorf("the second request returned after %v, its context ended after 200ms: it waited for the write lock past its deadline", d)
	}
	if !errors.Is(err, ethernetip.ErrTimeout) {
		t.Errorf("second request = %v, want ErrTimeout", err)
	}
	if err := <-first; !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Errorf("first request = %v, want ErrConnectionLost", err)
	}
	if n := c.Abandoned(); n != 0 {
		t.Errorf("Abandoned = %d: the write honoured its deadline", n)
	}
}

// TestConnWriteLockWithinRequestDeadline: the same for a request of a
// Class 3 connection.
func TestConnWriteLockWithinRequestDeadline(t *testing.T) {
	_, addr := startServer(t)
	d := slowDialer{armed: &atomic.Bool{}, entered: make(chan struct{})}
	c := dialT(t, addr, WithDialer(d), WithTimeout(2*time.Second), WithMaxPending(2))
	cn, err := c.OpenConnection(ctxT(t), ConnectionOptions{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	d.armed.Store(true)
	first := make(chan error, 1)
	go func() { _, err := c.Identity(context.Background()); first <- err }()
	waitFor(t, d.entered, "the first write")
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err = cn.Identity(ctx)
	if d := time.Since(start); d > time.Second {
		t.Errorf("the connection's request returned after %v, its context ended after 200ms: it waited for the write lock past its deadline", d)
	}
	if !errors.Is(err, ethernetip.ErrTimeout) {
		t.Errorf("connection's request = %v, want ErrTimeout", err)
	}
	if err := <-first; !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Errorf("first request = %v, want ErrConnectionLost", err)
	}
}

// hookCloses is a Metrics whose OnConnect calls f.
type hookCloses struct {
	ethernetip.NopMetrics
	f func()
}

func (m *hookCloses) OnConnect(net.Addr) { m.f() }

// TestConnectHookCallsClose: Close called from Metrics.OnConnect, on
// Connect's caller once the attempt's transport ended, returns; Connect
// then fails with ErrClosed and closes the session it registered.
func TestConnectHookCallsClose(t *testing.T) {
	_, addr := startServer(t)
	m := &hookCloses{}
	log := &stateLog{}
	c, err := New(addr, WithMetrics(m), WithStateHandler(func(s ethernetip.State, _ error) { log.add(s) }))
	if err != nil {
		t.Fatal(err)
	}
	m.f = func() { _ = c.Close() }
	if !returnsBy(t, func() { err = c.Connect(ctxT(t)) }) {
		t.Fatalf("Connect has not returned after %v while OnConnect calls Close", returnBound)
	}
	if !errors.Is(err, ethernetip.ErrClosed) {
		t.Fatalf("Connect = %v, want ErrClosed", err)
	}
	// Close called from OnConnect does not wait for the reports, which the
	// client's report goroutine makes: the last may follow Connect's return.
	eventually(t, 5*time.Second, "the state reports", func() bool { return len(log.get()) >= 2 })
	if got, want := log.get(), []ethernetip.State{ethernetip.StateConnecting, ethernetip.StateDisconnected}; !sameStates(got, want) {
		t.Errorf("states %v, want %v", got, want)
	}
}

// TestAbandonedRunningFalls: AbandonedRunning counts the abandoned code
// while it runs and falls when it returns; Abandoned keeps counting.
func TestAbandonedRunningFalls(t *testing.T) {
	f := newFakeTarget(t, nil)
	g := newHoldGate(t)
	c, err := Dial(ctxT(t), f.addr(), WithCloseTimeout(100*time.Millisecond),
		WithStateHandler(func(s ethernetip.State, _ error) {
			if s == ethernetip.StateDisconnected {
				g.block()
			}
		}))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if n, r := c.Abandoned(), c.AbandonedRunning(); n != 1 || r != 1 {
		t.Fatalf("Abandoned = %d, AbandonedRunning = %d while the state handler blocks; want 1, 1", n, r)
	}
	g.open()
	eventually(t, 5*time.Second, "AbandonedRunning back to 0", func() bool { return c.AbandonedRunning() == 0 })
	if n := c.Abandoned(); n != 1 {
		t.Fatalf("Abandoned = %d after the state handler returned, want 1", n)
	}
}
