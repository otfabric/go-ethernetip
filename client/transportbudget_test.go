// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
)

// budgetWait is how long a test waits for a call the library must bound.
const budgetWait = 3 * time.Second

// releaseGate blocks its callers until opened; it is opened at cleanup.
type releaseGate struct {
	once sync.Once
	ch   chan struct{}
}

func newReleaseGate(t *testing.T) *releaseGate {
	g := &releaseGate{ch: make(chan struct{})}
	t.Cleanup(g.open)
	return g
}

func (g *releaseGate) open() { g.once.Do(func() { close(g.ch) }) }

// boundedBy runs f and reports whether it returned within d; past d it
// opens gates, so that f can end, and joins it at cleanup.
func boundedBy(t *testing.T, d time.Duration, f func(), gates ...*releaseGate) bool {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	t.Cleanup(func() { <-done })
	select {
	case <-done:
		return true
	case <-time.After(d):
		for _, g := range gates {
			g.open()
		}
		return false
	}
}

// deafDialer is a Dialer that ignores its context: it waits for the gate,
// then fails.
type deafDialer struct {
	g  *releaseGate
	in atomic.Int32
}

func (d *deafDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.in.Add(1)
	defer d.in.Add(-1)
	<-d.g.ch
	return nil, errors.New("dial refused")
}

// TestAbandonedDialsBounded (C5, C6: a goroutine still blocked in
// application code that ignores cancellation is not replaced): repeated
// Connects against a Dialer that ignores its context leave at most one
// dial running; the attempts while it runs fail at once with ErrBusy, and
// the abandoned one is counted.
func TestAbandonedDialsBounded(t *testing.T) {
	d := &deafDialer{g: newReleaseGate(t)}
	c, err := New("127.0.0.1:1", WithDialer(d), WithTimeout(50*time.Millisecond), WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.g.open()
		_ = c.Close()
		for d.in.Load() > 0 {
			time.Sleep(time.Millisecond)
		}
	})
	const attempts = 10
	for i := range attempts {
		var err error
		if !boundedBy(t, budgetWait, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			err = c.Connect(ctx)
		}, d.g) {
			t.Fatalf("Connect %d has not returned after %v while the Dialer ignores its context (WithTimeout 50ms)", i+1, budgetWait)
		}
		if err == nil {
			t.Fatalf("Connect %d succeeded", i+1)
		}
		if i > 0 && d.in.Load() <= 1 && !errors.Is(err, ethernetip.ErrBusy) {
			t.Errorf("Connect %d while the abandoned dial runs = %v, want ErrBusy", i+1, err)
		}
	}
	if n := d.in.Load(); n > 1 {
		t.Errorf("%d calls of the application's Dialer still run after %d Connects returned, none in progress (want at most 1: a new attempt starts while the abandoned ones still hold the Dialer); Abandoned=%d",
			n, attempts, c.Abandoned())
	}
	if a, r := c.Abandoned(), c.AbandonedRunning(); a != 1 || r != 1 {
		t.Errorf("Abandoned %d, AbandonedRunning %d; want 1 and 1 (the dial still running)", a, r)
	}
	d.g.open()
	deadline := time.Now().Add(budgetWait)
	for c.AbandonedRunning() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if r := c.AbandonedRunning(); r != 0 {
		t.Errorf("AbandonedRunning %d after the Dialer returned", r)
	}
}

// deafConn is a WithDialer connection. It reads the RegisterSession reply
// (28 octets); any later Read ignores Close and waits for the gate, or
// calls onRead. With failWrites, every Write after RegisterSession fails
// at once.
type deafConn struct {
	net.Conn
	d      *deafConnDialer
	got    atomic.Int64
	writes atomic.Int32
}

func (c *deafConn) Read(b []byte) (int, error) {
	if c.got.Load() >= 28 {
		if f := c.d.onRead.Load(); f != nil {
			(*f)()
			return 0, io.EOF
		}
		c.d.inRead.Add(1)
		defer c.d.inRead.Add(-1)
		<-c.d.g.ch
		return 0, io.EOF
	}
	n, err := c.Conn.Read(b)
	c.got.Add(int64(n))
	return n, err
}

func (c *deafConn) Write(b []byte) (int, error) {
	if c.writes.Add(1) > 1 && c.d.failWrites {
		return 0, errors.New("write fails")
	}
	return c.Conn.Write(b)
}

type deafConnDialer struct {
	g          *releaseGate
	failWrites bool
	onRead     atomic.Pointer[func()]
	inRead     atomic.Int32
	dials      atomic.Int32
}

func (d *deafConnDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	d.dials.Add(1)
	return &deafConn{Conn: c, d: d}, nil
}

// TestReadersBoundedAcrossReconnects (C5, C6: a new connection generation
// never starts while the reader of the previous one is still inside the
// application's Read): a WithDialer connection whose Read ignores Close,
// and sessions that end on a failed write and are reconnected
// (WithAutoReconnect), leave at most one session reader inside the
// application's Read; it is abandoned and counted, and the reconnects
// fail with ErrBusy until it returns.
func TestReadersBoundedAcrossReconnects(t *testing.T) {
	f := newFakeTarget(t, nil)
	d := &deafConnDialer{g: newReleaseGate(t), failWrites: true}
	c, err := New(f.addr(), WithDialer(d), WithAutoReconnect(), WithTimeout(time.Second), WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.g.open()
		_ = c.Close()
		for d.inRead.Load() > 0 {
			time.Sleep(time.Millisecond)
		}
	})
	const sessions = 10
	var last error
	for i := range sessions {
		if !boundedBy(t, budgetWait, func() { _, last = c.Identity(ctxT(t)) }, d.g) {
			t.Fatalf("request %d has not returned after %v", i+1, budgetWait)
		}
		// The reader of each session made enters Read.
		deadline := time.Now().Add(budgetWait)
		for int(d.inRead.Load()) < min(int(d.dials.Load()), 2) && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
	}
	if n := d.inRead.Load(); n > 1 {
		t.Errorf("%d session readers are inside the WithDialer connection's Read, which ignores Close, after %d sessions (%d dials) ended (want at most 1); Abandoned=%d",
			n, sessions, d.dials.Load(), c.Abandoned())
	}
	if !errors.Is(last, ethernetip.ErrBusy) {
		t.Errorf("request while the previous reader is abandoned inside Read = %v, want ErrBusy", last)
	}
	if a, r := c.Abandoned(), c.AbandonedRunning(); a != 1 || r != 1 {
		t.Errorf("Abandoned %d, AbandonedRunning %d; want 1 and 1 (the reader inside Read)", a, r)
	}
	// Once that Read returns, the client reconnects. AbandonedRunning
	// drops when the Read returns, a moment before the reader ends its
	// session: until then a Connect still fails with ErrBusy, which is
	// retryable.
	d.g.open()
	deadline := time.Now().Add(budgetWait)
	for {
		err := c.Connect(ctxT(t))
		if err == nil {
			break
		}
		if !errors.Is(err, ethernetip.ErrBusy) || time.Now().After(deadline) {
			t.Fatalf("Connect after the abandoned Read returned: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	if n := c.AbandonedRunning(); n != 0 {
		t.Errorf("AbandonedRunning = %d once the client reconnected", n)
	}
}

// TestCloseFromDialerConnReadNoSelfWait (C4, L10: no self-wait): Close
// called from a WithDialer connection's Read, which runs on the session's
// reader, does not wait for that reader, its own goroutine; it counts it.
func TestCloseFromDialerConnReadNoSelfWait(t *testing.T) {
	const bound = 2 * time.Second
	f := newFakeTarget(t, nil)
	d := &deafConnDialer{g: newReleaseGate(t)}
	c, err := New(f.addr(), WithDialer(d), WithCloseTimeout(bound))
	if err != nil {
		t.Fatal(err)
	}
	took := make(chan time.Duration, 1)
	var once sync.Once
	onRead := func() {
		once.Do(func() {
			start := time.Now()
			_ = c.Close()
			took <- time.Since(start)
		})
	}
	d.onRead.Store(&onRead)
	if err := c.Connect(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	select {
	case dt := <-took:
		if dt > bound/2 {
			t.Fatalf("Close called from the WithDialer connection's Read returned after %v (WithCloseTimeout %v): it waited for the session's reader, its own goroutine",
				dt.Round(time.Millisecond), bound)
		}
	case <-time.After(bound + budgetWait):
		t.Fatalf("Close called from the WithDialer connection's Read has not returned after %v (WithCloseTimeout %v)", bound+budgetWait, bound)
	}
	if a := c.Abandoned(); a == 0 {
		t.Error("the reader that called Close is not counted (Abandoned 0)")
	}
}

// TestReconnectWaitsForReaderWithinContext: Connect waits for the reader
// of the ended session only within its own context.
func TestReconnectWaitsForReaderWithinContext(t *testing.T) {
	f := newFakeTarget(t, nil)
	d := &deafConnDialer{g: newReleaseGate(t), failWrites: true}
	c, err := New(f.addr(), WithDialer(d), WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.g.open(); _ = c.Close() })
	if err := c.Connect(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Identity(ctxT(t)); !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Fatalf("request on a failing connection = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Within the reader's grace the wait ends with ctx; past it (a slow
	// machine) the reader is abandoned and Connect fails with ErrBusy.
	err = c.Connect(ctx)
	ended := errors.Is(err, context.Canceled) || errors.Is(err, ethernetip.ErrBusy)
	if !errors.Is(err, ethernetip.ErrConnectFailed) || !ended {
		t.Fatalf("Connect with a canceled context while the reader is inside Read = %v, want ErrConnectFailed and context.Canceled", err)
	}
	if d.dials.Load() != 1 {
		t.Fatalf("%d dials, want 1", d.dials.Load())
	}
}
