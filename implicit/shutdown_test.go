// SPDX-License-Identifier: MIT

package implicit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// Close and Shutdown are bounded by the library, count what they abandon
// and run no application code on their caller (TESTING.md, rows C7, C11
// and C12 of the implicit endpoint).

// gate returns a channel that blocks until free is called, which the
// test's cleanup calls too.
func gate(t testing.TB) (chan struct{}, func()) {
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	return release, free
}

// TestEndpointShutdownWithoutDeadlineIsBounded: Shutdown with a context
// that never ends is bounded by WithCloseTimeout.
func TestEndpointShutdownWithoutDeadlineIsBounded(t *testing.T) {
	e := listen(t, WithCloseTimeout(100*time.Millisecond))
	release, free := gate(t)
	entered := make(chan struct{})
	open(t, e, Config{Class: 1, ConsumedID: 0x71, ConsumeFormat: FormatModeless, ConsumeSize: 1,
		Timeout: 10 * time.Millisecond, OnTimeout: func() { close(entered); <-release }})
	select {
	case <-entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("OnTimeout not called")
	}
	done := make(chan error, 1)
	go func() { done <- e.Shutdown(context.Background()) }()
	select {
	case err := <-done:
		if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Shutdown = %v, want ErrClosed and DeadlineExceeded", err)
		}
	case <-time.After(3 * time.Second):
		free()
		t.Logf("returned once released: %v", <-done)
		t.Fatal("Endpoint.Shutdown(context.Background()) has not returned 3s after it was called while OnTimeout blocks (WithCloseTimeout 100ms)")
	}
	if n, r := e.Abandoned(), e.AbandonedRunning(); n != 1 || r != 1 {
		t.Errorf("Abandoned = %d, AbandonedRunning = %d, want 1 and 1", n, r)
	}
	free()
	waitFor(t, "AbandonedRunning 0", func() bool { return e.AbandonedRunning() == 0 })
}

// TestConnectionShutdownBounded: Connection.Shutdown waits for OnTimeout
// until its context ends, then counts it and reports it.
func TestConnectionShutdownBounded(t *testing.T) {
	e := listen(t)
	release, free := gate(t)
	entered := make(chan struct{})
	c := open(t, e, Config{Class: 1, ConsumedID: 0x71, ConsumeFormat: FormatModeless, ConsumeSize: 1,
		Timeout: 10 * time.Millisecond, OnTimeout: func() { close(entered); <-release }})
	called(t, entered)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := c.Shutdown(ctx)
	if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Shutdown = %v, want ErrClosed and DeadlineExceeded", err)
	}
	if n, r := c.Abandoned(), c.AbandonedRunning(); n != 1 || r != 1 {
		t.Errorf("Abandoned = %d, AbandonedRunning = %d, want 1 and 1", n, r)
	}
	// A second Shutdown has nothing left to wait for.
	if err := c.Shutdown(context.Background()); err != nil {
		t.Errorf("second Shutdown = %v", err)
	}
	free()
	waitFor(t, "AbandonedRunning 0", func() bool { return c.AbandonedRunning() == 0 })
	if err := c.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown after the call returned = %v", err)
	}
}

// called waits for ch, closed by a callback.
func called(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(testenv.LeakWait):
		t.Fatal("callback not called")
	}
}

// TestEndpointCloseCountsAbandonedLaneCall: a call of the application's
// code in progress on a delivery or report lane that Close stops waiting
// for is counted (Abandoned, AbandonedRunning).
func TestEndpointCloseCountsAbandonedLaneCall(t *testing.T) {
	t.Run("OnData", func(t *testing.T) {
		e := listen(t, WithCloseTimeout(100*time.Millisecond))
		p := newPeer(t, e.LocalAddr())
		release, free := gate(t)
		entered := make(chan struct{})
		var once sync.Once
		open(t, e, Config{Class: 1, ConsumedID: 0x72, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour,
			OnData: func([]byte, bool, uint64) { once.Do(func() { close(entered); <-release }) }})
		p.send(0x72, 1, []byte{1, 0, 7})
		select {
		case <-entered:
		case <-time.After(testenv.LeakWait):
			t.Fatal("OnData not called")
		}
		_ = e.Close()
		n, r := e.Abandoned(), e.AbandonedRunning()
		free()
		if n != 1 || r != 1 {
			t.Fatalf("Endpoint.Close returned while OnData ran and Abandoned = %d, AbandonedRunning = %d, want 1 and 1: the call it stopped waiting for is not counted", n, r)
		}
		waitFor(t, "AbandonedRunning 0", func() bool { return e.AbandonedRunning() == 0 })
	})
	t.Run("OnIOReceived", func(t *testing.T) {
		m := newHeldIO(false)
		e := listen(t, WithMetrics(m), WithCloseTimeout(100*time.Millisecond))
		var once sync.Once
		t.Cleanup(func() { once.Do(func() { close(m.release) }) })
		p := newPeer(t, e.LocalAddr())
		open(t, e, Config{Class: 1, ConsumedID: 0x73, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour})
		p.send(0x73, 1, []byte{1, 0, 7})
		entered(t, m.entered, "OnIOReceived")
		_ = e.Close()
		n, r := e.Abandoned(), e.AbandonedRunning()
		once.Do(func() { close(m.release) })
		if n != 1 || r != 1 {
			t.Fatalf("Endpoint.Close returned while OnIOReceived ran and Abandoned = %d, AbandonedRunning = %d, want 1 and 1: the call it stopped waiting for is not counted", n, r)
		}
		waitFor(t, "AbandonedRunning 0", func() bool { return e.AbandonedRunning() == 0 })
	})
}

// TestCloseCountsOnDataOfTimedOutConnection: an OnData call still in
// progress when its connection timed out and OnTimeout returned is waited
// for by Endpoint.Close within its bound, and counted past it.
func TestCloseCountsOnDataOfTimedOutConnection(t *testing.T) {
	e := listen(t, WithCloseTimeout(100*time.Millisecond))
	p := newPeer(t, e.LocalAddr())
	release, free := gate(t)
	entered, timedOut := make(chan struct{}), make(chan struct{})
	var once sync.Once
	c := open(t, e, Config{Class: 1, ConsumedID: 0x75, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: 50 * time.Millisecond,
		OnData:    func([]byte, bool, uint64) { once.Do(func() { close(entered); <-release }) },
		OnTimeout: func() { close(timedOut) }})
	p.send(0x75, 1, []byte{1, 0, 7})
	called(t, entered)
	called(t, timedOut)
	testenv.NoGoroutine(t, "implicit.(*Connection).run")
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if n := e.Abandoned(); n != 1 {
		t.Errorf("Abandoned = %d, want 1: the OnData call of the connection that timed out", n)
	}
	free()
	waitFor(t, "AbandonedRunning 0", func() bool { return e.AbandonedRunning() == 0 })
	if !c.TimedOut() {
		t.Error("TimedOut = false")
	}
}

// TestTimedOutConnectionLeavesAfterOnData: a connection that timed out
// while OnData ran leaves the endpoint once both returned.
func TestTimedOutConnectionLeavesAfterOnData(t *testing.T) {
	e := listen(t)
	p := newPeer(t, e.LocalAddr())
	release, free := gate(t)
	entered, timedOut := make(chan struct{}), make(chan struct{})
	var once sync.Once
	open(t, e, Config{Class: 1, ConsumedID: 0x76, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: 50 * time.Millisecond,
		OnData:    func([]byte, bool, uint64) { once.Do(func() { close(entered); <-release }) },
		OnTimeout: func() { close(timedOut) }})
	p.send(0x76, 1, []byte{1, 0, 7})
	called(t, entered)
	called(t, timedOut)
	testenv.NoGoroutine(t, "implicit.(*Connection).run")
	left := func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.all) == 0
	}
	if left() {
		t.Fatal("the connection left the endpoint while OnData runs")
	}
	free()
	waitFor(t, "the connection leaves the endpoint", left)
}

// TestNothingDeliveredAfterClose: a delivery that starts once the
// connection is closed calls no OnData.
func TestNothingDeliveredAfterClose(t *testing.T) {
	e := listen(t)
	var calls atomic.Int32
	c := open(t, e, Config{Class: 1, ConsumedID: 0x77, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour,
		OnData: func([]byte, bool, uint64) { calls.Add(1) }})
	_ = c.Close()
	c.deliver()
	if n := calls.Load(); n != 0 {
		t.Fatalf("OnData called %d times after Close", n)
	}
}

// reportsAfterClose is IOMetrics whose first two OnIOReceived calls block
// until r1 and r2; it counts the calls made once closed is set.
type reportsAfterClose struct {
	ethernetip.NopMetrics
	calls, after   atomic.Int32
	closed         atomic.Bool
	e1, r1, e2, r2 chan struct{}
}

func (*reportsAfterClose) OnIOSent(uint32, int)         {}
func (*reportsAfterClose) OnIODropped(net.Addr, string) {}
func (m *reportsAfterClose) OnIOReceived(uint32, int) {
	if m.closed.Load() {
		m.after.Add(1)
	}
	switch m.calls.Add(1) {
	case 1:
		close(m.e1)
		<-m.r1
	case 2:
		close(m.e2)
		<-m.r2
	}
}

// TestNoIOReportAfterClose: no IOMetrics hook is called once
// Endpoint.Close returned, also for the rest of the batch the call it
// abandoned belongs to; that rest is counted as not reported.
func TestNoIOReportAfterClose(t *testing.T) {
	m := &reportsAfterClose{e1: make(chan struct{}), r1: make(chan struct{}), e2: make(chan struct{}), r2: make(chan struct{})}
	var o1, o2 sync.Once
	t.Cleanup(func() { o1.Do(func() { close(m.r1) }); o2.Do(func() { close(m.r2) }) })
	e := listen(t, WithMetrics(m), WithCloseTimeout(100*time.Millisecond))
	p := newPeer(t, e.LocalAddr())
	c := open(t, e, Config{Class: 1, ConsumedID: 0x74, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour})
	p.send(0x74, 1, []byte{1, 0, 1})
	entered(t, m.e1, "OnIOReceived")
	p.send(0x74, 2, []byte{2, 0, 2})
	p.send(0x74, 3, []byte{3, 0, 3})
	waitFor(t, "two reports waiting", func() bool {
		e.io.mu.Lock()
		defer e.io.mu.Unlock()
		return c.Stats().Received == 3 && e.io.n == 2
	})
	o1.Do(func() { close(m.r1) })
	select {
	case <-m.e2:
	case <-time.After(testenv.LeakWait):
		t.Fatalf("second OnIOReceived not called: calls %d, received %d", m.calls.Load(), c.Stats().Received)
	}
	_ = e.Close()
	m.closed.Store(true)
	o2.Do(func() { close(m.r2) })
	testenv.NoGoroutine(t, "latest.(*Lane)")
	if n := m.after.Load(); n != 0 {
		t.Fatalf("OnIOReceived called %d time(s) after Endpoint.Close returned", n)
	}
	if n := e.Stats().IOReportsDropped; n != 1 {
		t.Errorf("IOReportsDropped = %d, want 1: the rest of the batch", n)
	}
}

// dropsAfterClose is IOMetrics whose first OnIODropped call blocks until
// release; it records the reasons reported once closed is set.
type dropsAfterClose struct {
	ethernetip.NopMetrics
	entered, release chan struct{}
	first            sync.Once
	closed           atomic.Bool
	mu               sync.Mutex
	after            []string
}

func (*dropsAfterClose) OnIOSent(uint32, int)     {}
func (*dropsAfterClose) OnIOReceived(uint32, int) {}
func (m *dropsAfterClose) OnIODropped(_ net.Addr, reason string) {
	if m.closed.Load() {
		m.mu.Lock()
		m.after = append(m.after, reason)
		m.mu.Unlock()
	}
	m.first.Do(func() {
		close(m.entered)
		<-m.release
	})
}

// TestNoDropReportAfterClose: no OnIODropped call starts once
// Endpoint.Close returned, also for the other reasons of the batch the
// call it abandoned belongs to, and for drops counted later; those drops
// are counted as not reported (DropReportsDropped).
func TestNoDropReportAfterClose(t *testing.T) {
	m := &dropsAfterClose{entered: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	free := func() { once.Do(func() { close(m.release) }) }
	t.Cleanup(free)
	e := listen(t, WithMetrics(m), WithCloseTimeout(100*time.Millisecond))
	from := mustAddrPort("127.0.0.1:9")
	// One batch with two reasons: the first call blocks.
	e.drops.mu.Lock()
	e.drops.pending[0], e.drops.pending[1] = 1, 2
	e.drops.last[0], e.drops.last[1] = from, from
	e.drops.mu.Unlock()
	e.drops.lane.Signal()
	entered(t, m.entered, "OnIODropped")
	_ = e.Close()
	m.closed.Store(true)
	e.drop(from, 0, DropWrongSize) // after Close
	free()
	testenv.NoGoroutine(t, "latest.(*Lane)")
	m.mu.Lock()
	after := m.after
	m.mu.Unlock()
	if len(after) != 0 {
		t.Fatalf("OnIODropped called after Endpoint.Close returned, for %v", after)
	}
	if st := e.Stats(); st.DropReportsDropped != 3 || st.DropReportsCoalesced != 0 {
		t.Errorf("DropReportsDropped = %d, DropReportsCoalesced = %d, want 3 and 0", st.DropReportsDropped, st.DropReportsCoalesced)
	}
}

// TestNoFaultEntryAfterClose: the fault lane writes no entry once
// Endpoint.Close returned, also for the other kinds of its batch.
func TestNoFaultEntryAfterClose(t *testing.T) {
	log := newBlockingLogger()
	var once sync.Once
	free := func() { once.Do(func() { close(log.release) }) }
	t.Cleanup(free)
	e := listen(t, WithLogger(log), WithCloseTimeout(100*time.Millisecond))
	e.errs.mu.Lock()
	e.errs.pending[faultReceive], e.errs.pending[faultSend] = 1, 1
	e.errs.last[faultReceive], e.errs.last[faultSend] = errRead, errRead
	e.errs.mu.Unlock()
	e.errs.lane.Signal()
	<-log.entered
	_ = e.Close()
	free()
	testenv.NoGoroutine(t, "latest.(*Lane)")
	if log.has(faultMessages[faultSend]) {
		t.Fatal("a fault entry written after Endpoint.Close returned")
	}
}

// shutdownLogger is a logger that blocks every warning until release.
type shutdownLogger struct {
	recLogger
	release chan struct{}
}

func (l *shutdownLogger) Warnf(f string, a ...any) {
	<-l.release
	l.recLogger.Warnf(f, a...)
}

// TestShutdownRunsNoApplicationCodeOnItsCaller: past its bound, Shutdown
// returns while the application's logger blocks on every warning: it
// writes no entry on its caller.
func TestShutdownRunsNoApplicationCodeOnItsCaller(t *testing.T) {
	release, free := gate(t)
	log := &shutdownLogger{release: release}
	e := listen(t, WithLogger(log), WithCloseTimeout(100*time.Millisecond))
	entered := make(chan struct{})
	open(t, e, Config{Class: 1, ConsumedID: 0x78, ConsumeFormat: FormatModeless, ConsumeSize: 1,
		Timeout: 10 * time.Millisecond, OnTimeout: func() { close(entered); <-release }})
	called(t, entered)
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		done <- e.Shutdown(ctx)
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ethernetip.ErrClosed) {
			t.Errorf("Shutdown = %v, want ErrClosed", err)
		}
	case <-time.After(3 * time.Second):
		free()
		t.Logf("returned once released: %v", <-done)
		t.Fatal("Endpoint.Shutdown has not returned 3s after it was called, past its bound (100ms), while the logger blocks")
	}
}

// failureLogger blocks the entries of application code that did not
// return normally until release.
type failureLogger struct {
	recLogger
	entered, release chan struct{}
	once             sync.Once
}

func (l *failureLogger) Errorf(f string, a ...any) {
	if strings.Contains(fmt.Sprintf(f, a...), "did not return normally") {
		l.once.Do(func() { close(l.entered) })
		<-l.release
	}
	l.recLogger.Errorf(f, a...)
}

// exitOnFirst calls runtime.Goexit on its first call.
type exitOnFirst struct {
	ethernetip.NopMetrics
	calls atomic.Int32
	again chan struct{}
}

func (*exitOnFirst) OnIOSent(uint32, int)         {}
func (*exitOnFirst) OnIODropped(net.Addr, string) {}
func (m *exitOnFirst) OnIOReceived(uint32, int) {
	switch m.calls.Add(1) {
	case 1:
		runtime.Goexit()
	case 2:
		close(m.again)
	}
}

// TestFailureLogDoesNotDelayDelivery: when OnData or an IOMetrics hook
// ends its goroutine (runtime.Goexit), the next delivery does not wait for
// the application's logger to write the failure.
func TestFailureLogDoesNotDelayDelivery(t *testing.T) {
	t.Run("OnData", func(t *testing.T) {
		release, _ := gate(t)
		log := &failureLogger{entered: make(chan struct{}), release: release}
		e := listen(t, WithLogger(log))
		p := newPeer(t, e.LocalAddr())
		var calls atomic.Int32
		again := make(chan struct{})
		open(t, e, Config{Class: 1, ConsumedID: 0x79, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour,
			OnData: func([]byte, bool, uint64) {
				switch calls.Add(1) {
				case 1:
					runtime.Goexit()
				case 2:
					close(again)
				}
			}})
		p.send(0x79, 1, []byte{1, 0, 7})
		called(t, log.entered)
		p.send(0x79, 2, []byte{2, 0, 8})
		select {
		case <-again:
		case <-time.After(3 * time.Second):
			t.Fatal("OnData not called while the logger blocks on the failure of the call that ended its goroutine")
		}
	})
	t.Run("OnIOReceived", func(t *testing.T) {
		release, _ := gate(t)
		log := &failureLogger{entered: make(chan struct{}), release: release}
		m := &exitOnFirst{again: make(chan struct{})}
		e := listen(t, WithLogger(log), WithMetrics(m))
		p := newPeer(t, e.LocalAddr())
		open(t, e, Config{Class: 1, ConsumedID: 0x7A, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour})
		p.send(0x7A, 1, []byte{1, 0, 7})
		called(t, log.entered)
		p.send(0x7A, 2, []byte{2, 0, 8})
		select {
		case <-m.again:
		case <-time.After(3 * time.Second):
			t.Fatal("OnIOReceived not called while the logger blocks on the failure of the call that ended its goroutine")
		}
	})
}

// TestOnTimeoutCallsShutdown: Endpoint.Shutdown called from OnTimeout
// counts that goroutine at once, and reports it without a bound that
// ended.
func TestOnTimeoutCallsShutdown(t *testing.T) {
	var cur atomic.Pointer[Endpoint]
	shut := make(chan error, 1)
	e := listen(t)
	cur.Store(e)
	open(t, e, Config{Class: 1, ConsumedID: 0x7B, ConsumeFormat: FormatModeless, ConsumeSize: 1,
		Timeout: 10 * time.Millisecond, OnTimeout: func() { shut <- cur.Load().Shutdown(context.Background()) }})
	select {
	case err := <-shut:
		if !errors.Is(err, ethernetip.ErrClosed) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown = %v, want ErrClosed without DeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Shutdown from OnTimeout waits for itself")
	}
	if n := e.Abandoned(); n != 1 {
		t.Fatalf("Abandoned = %d, want 1", n)
	}
}
