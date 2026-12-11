// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// The session's reader runs no application code: the packets it reads, and
// the end of the session, are reported on other goroutines, which Close
// waits for within its bound (C1, C4, C11).

// TestBlockedPacketHookKeepsReplies (C1): while OnPacketReceived blocks,
// the session's replies are still delivered, and Close returns.
func TestBlockedPacketHookKeepsReplies(t *testing.T) {
	_, addr := startServer(t)
	m := &receivedHook{}
	c := dialT(t, addr, WithMetrics(m), WithTimeout(time.Second), WithCloseTimeout(time.Second))
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	m.f = func() { close(entered); <-release }
	m.armed.Store(true)
	for i := range 3 {
		if _, err := c.Identity(ctxT(t)); err != nil {
			t.Fatalf("request %d while OnPacketReceived blocks: %v", i, err)
		}
	}
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	if err := returnsWithin(t, 7*time.Second, "Close while OnPacketReceived blocks", closed); err != nil {
		t.Fatal(err)
	}
}

// lossHandler is a state handler that blocks on the report of a lost
// session until release is closed.
type lossHandler struct {
	once     sync.Once
	entered  chan struct{}
	release  chan struct{}
	returned atomic.Bool
	f        func() // run instead of blocking, when set
}

func newLossHandler() *lossHandler {
	return &lossHandler{entered: make(chan struct{}), release: make(chan struct{})}
}

func (h *lossHandler) handle(s ethernetip.State, err error) {
	if s != ethernetip.StateDisconnected || err == nil {
		return
	}
	h.once.Do(func() {
		close(h.entered)
		if h.f != nil {
			h.f()
		} else {
			<-h.release
		}
		h.returned.Store(true)
	})
}

// TestCloseWaitsForLossReport (C11): Close does not return while the state
// handler reports the loss of the session, within its bound.
func TestCloseWaitsForLossReport(t *testing.T) {
	f := newFakeTarget(t, nil)
	h := newLossHandler()
	c := dialT(t, f.addr(), WithStateHandler(h.handle))
	f.close()
	select {
	case <-h.entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("the loss of the session was not reported")
	}
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case err := <-closed:
		close(h.release)
		t.Fatalf("Close returned (%v) while the state handler reporting the lost session runs", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(h.release)
	if err := returnsWithin(t, testenv.LeakWait, "Close", closed); err != nil {
		t.Fatal(err)
	}
	if !h.returned.Load() {
		t.Fatal("Close returned before the state handler")
	}
}

// TestShutdownAbandonsLossReport (C11): past its bound, Shutdown stops
// waiting for the state handler reporting the lost session, counts it, and
// reports nothing after it (OnDisconnect).
func TestShutdownAbandonsLossReport(t *testing.T) {
	f := newFakeTarget(t, nil)
	h := newLossHandler()
	m := &recMetrics{}
	c := dialT(t, f.addr(), WithStateHandler(h.handle), WithMetrics(m))
	f.close()
	<-h.entered
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := c.Shutdown(ctx)
	if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown = %v, want ErrClosed and DeadlineExceeded", err)
	}
	if n := c.Abandoned(); n != 1 {
		t.Fatalf("Abandoned = %d, want 1", n)
	}
	if err := c.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown = %v", err)
	}
	testenv.Abandoned(t, "client.(*lossHandler).handle")
	close(h.release)
	testenv.NoGoroutine(t, "client.(*Client).report")
	if d := m.snapshot().disconnects; len(d) != 0 {
		t.Fatalf("OnDisconnect called after Shutdown returned: %v", d)
	}
}

// TestLossHandlerCallsClose (C4): Close called from the state handler that
// reports the lost session does not wait for itself: it counts its own
// goroutine as abandoned (appframe.Inside, workers.Group.Wait), which
// leaves AbandonedRunning once the handler returned.
func TestLossHandlerCallsClose(t *testing.T) {
	f := newFakeTarget(t, nil)
	h := newLossHandler()
	m := &recMetrics{}
	var cp atomic.Pointer[Client]
	closed := make(chan error, 1)
	h.f = func() { closed <- cp.Load().Close() }
	c := dialT(t, f.addr(), WithStateHandler(h.handle), WithMetrics(m))
	cp.Store(c)
	f.close()
	if err := returnsWithin(t, time.Second, "Close from the state handler", closed); err != nil {
		t.Fatal(err)
	}
	testenv.NoGoroutine(t, "client.(*Client).report")
	if n, r := c.Abandoned(), c.AbandonedRunning(); n != 1 || r != 0 {
		t.Fatalf("Abandoned = %d, AbandonedRunning = %d; want 1, 0", n, r)
	}
}

// countingReceived counts OnPacketReceived calls and blocks on the first
// SendRRData until release is closed.
type countingReceived struct {
	ethernetip.NopMetrics
	calls   atomic.Int64
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (m *countingReceived) OnPacketReceived(_ net.Addr, cmd encap.Command, _ int) {
	m.calls.Add(1)
	if cmd == encap.CommandSendRRData {
		m.once.Do(func() { close(m.entered); <-m.release })
	}
}

// TestPacketReportsBounded: the packets read while OnPacketReceived blocks
// wait in a ring of 1024; those beyond are counted, never queued without
// a bound, and every packet is reported or counted.
func TestPacketReportsBounded(t *testing.T) {
	_, addr := startServer(t)
	m := &countingReceived{entered: make(chan struct{}), release: make(chan struct{})}
	c := dialT(t, addr, WithMetrics(m))
	const n = 1100
	for i := range n {
		if _, err := c.Identity(ctxT(t)); err != nil {
			close(m.release)
			t.Fatalf("request %d: %v", i, err)
		}
	}
	<-m.entered
	dropped := c.Drops().ReportsDropped
	close(m.release)
	if dropped == 0 || dropped > n-maxPacketReports-1 {
		t.Fatalf("ReportsDropped = %d, want 1..%d", dropped, n-maxPacketReports-1)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	// The RegisterSession reply and the n replies.
	if got := uint64(m.calls.Load()) + c.Drops().ReportsDropped; got != n+1 {
		t.Fatalf("%d reported + %d dropped = %d, want %d", m.calls.Load(), c.Drops().ReportsDropped, got, n+1)
	}
}

// TestPacketReportAllocations: the reader puts a packet in the ring
// without allocating.
func TestPacketReportAllocations(t *testing.T) {
	c, err := New("127.0.0.1", WithMetrics(ethernetip.NopMetrics{}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 44818}
	c.packets.add(remote, encap.CommandSendRRData, 40) // starts the lane
	if a := testing.AllocsPerRun(100, func() { c.packets.add(remote, encap.CommandSendRRData, 40) }); a != 0 {
		t.Fatalf("%v allocations per packet", a)
	}
}

// TestWriteFailureReportedOffCaller: a session lost to a failed write is
// reported on a goroutine of the client's, not on the goroutine of the
// request that saw the failure, which returns while the state handler
// blocks.
func TestWriteFailureReportedOffCaller(t *testing.T) {
	_, addr := startServer(t)
	fail := &atomic.Bool{}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	c := dialT(t, addr, WithDialer(failDialer{fail}), WithStateHandler(func(s ethernetip.State, err error) {
		if s == ethernetip.StateDisconnected && errors.Is(err, ethernetip.ErrConnectionLost) {
			once.Do(func() { close(entered); <-release })
		}
	}))
	defer close(release)
	fail.Store(true)
	var err error
	if !returnsBy(t, func() { _, err = c.Identity(ctxT(t)) }) {
		t.Fatalf("the request has not returned after %v while the state handler blocks on the loss it saw", returnBound)
	}
	if !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Fatalf("request = %v, want ErrConnectionLost", err)
	}
	waitFor(t, entered, "the report of the lost session")
}

// TestWithCloseTimeout: Close waits for the state handler as long as
// WithCloseTimeout says, then abandons it and counts it; a timeout that is not positive
// is refused.
func TestWithCloseTimeout(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second} {
		if _, err := New("127.0.0.1", WithCloseTimeout(d)); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("WithCloseTimeout(%v) = %v, want ErrInvalidOption", d, err)
		}
	}
	f := newFakeTarget(t, nil)
	h := newLossHandler()
	defer close(h.release)
	c := dialT(t, f.addr(), WithStateHandler(h.handle), WithCloseTimeout(50*time.Millisecond))
	f.close()
	<-h.entered
	start := time.Now()
	if err := c.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v with a close timeout of 50ms", d)
	}
	if n := c.Abandoned(); n != 1 {
		t.Fatalf("Abandoned = %d, want 1", n)
	}
}

// TestShutdownAbandonsPacketReport (C11): past its bound, Shutdown stops
// waiting for OnPacketReceived, counts it (Abandoned), and reports no
// packet after it.
func TestShutdownAbandonsPacketReport(t *testing.T) {
	srv, addr := startServer(t)
	m := &countingReceived{entered: make(chan struct{}), release: make(chan struct{})}
	c := dialT(t, addr, WithMetrics(m))
	for i := range 3 {
		if _, err := c.Identity(ctxT(t)); err != nil {
			close(m.release)
			t.Fatalf("request %d: %v", i, err)
		}
	}
	<-m.entered
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := c.Shutdown(ctx)
	if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
		close(m.release)
		t.Fatalf("Shutdown = %v, want ErrClosed and DeadlineExceeded", err)
	}
	if n := c.Abandoned(); n != 1 {
		close(m.release)
		t.Fatalf("Abandoned = %d, want 1", n)
	}
	_ = srv.Close()
	testenv.Abandoned(t, "client.(*countingReceived).OnPacketReceived")
	calls := m.calls.Load()
	close(m.release)
	testenv.NoGoroutine(t, "latest.(*Lane)")
	if n := m.calls.Load(); n != calls {
		t.Fatalf("OnPacketReceived called %d times after Shutdown returned", n-calls)
	}
	// The RegisterSession reply and the 3 replies: reported or counted.
	if got := uint64(m.calls.Load()) + c.Drops().ReportsDropped; got != 4 {
		t.Fatalf("%d reported + %d dropped, want 4", m.calls.Load(), c.Drops().ReportsDropped)
	}
}

// reportCounter counts the calls of the hooks the client's report lanes
// make.
type reportCounter struct {
	ethernetip.NopMetrics
	calls atomic.Int64
}

func (m *reportCounter) OnDecodeError(net.Addr, error)                 { m.calls.Add(1) }
func (m *reportCounter) OnPacketReceived(net.Addr, encap.Command, int) { m.calls.Add(1) }

// TestNoReportAfterClose (C11): a report whose delivery starts after Close
// stopped the reports runs no application code.
func TestNoReportAfterClose(t *testing.T) {
	m := &reportCounter{}
	c, err := New("127.0.0.1", WithMetrics(m))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 44818}
	c.drops.add(dropMalformed, remote, errors.New("malformed"), 0)
	c.drops.deliver()
	c.packets.add(remote, encap.CommandSendRRData, 40)
	c.packets.deliver()
	if n := m.calls.Load(); n != 0 {
		t.Fatalf("%d hook calls after Close", n)
	}
}

// orderLog records the state handler's reports and Metrics.OnDisconnect in
// the order they run.
type orderLog struct {
	ethernetip.NopMetrics
	mu      sync.Mutex
	events  []string
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (o *orderLog) add(s string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, s)
}

func (o *orderLog) snapshot() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.events...)
}

func (o *orderLog) handle(s ethernetip.State, err error) {
	o.add(s.String())
	if s == ethernetip.StateConnected {
		o.once.Do(func() { close(o.entered); <-o.release })
	}
}

func (o *orderLog) OnDisconnect(net.Addr, error) { o.add("OnDisconnect") }

// TestDisconnectFollowsLossReport (C8): when the session is lost while the
// state handler still runs for an earlier change (StateConnected), the
// loss is reported on that goroutine, after it, and Metrics.OnDisconnect
// follows the report of the loss: it is not called while the handler
// still reports the earlier change.
func TestDisconnectFollowsLossReport(t *testing.T) {
	f := newFakeTarget(t, nil)
	o := &orderLog{entered: make(chan struct{}), release: make(chan struct{})}
	c := dialT(t, f.addr(), WithStateHandler(o.handle), WithMetrics(o))
	select {
	case <-o.entered:
	case <-time.After(testenv.LeakWait):
		close(o.release)
		t.Fatal("StateConnected was not reported")
	}
	f.close()
	deadline := time.Now().Add(testenv.LeakWait)
	for c.State() != ethernetip.StateDisconnected && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	// The session's end is reported meanwhile; give it the time to run.
	time.Sleep(200 * time.Millisecond)
	early := o.snapshot()
	close(o.release)
	for _, e := range early {
		if e == "OnDisconnect" {
			t.Fatalf("OnDisconnect ran while the state handler still reported StateConnected: %v", early)
		}
	}
	eventually(t, testenv.LeakWait, "OnDisconnect", func() bool {
		ev := o.snapshot()
		return len(ev) > 0 && ev[len(ev)-1] == "OnDisconnect"
	})
	ev := o.snapshot()
	lost := -1
	for i, e := range ev {
		if e == ethernetip.StateDisconnected.String() {
			lost = i
		}
	}
	if lost < 0 || lost > len(ev)-2 {
		t.Fatalf("reports %v: want the loss (StateDisconnected) before OnDisconnect", ev)
	}
}
