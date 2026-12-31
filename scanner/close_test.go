// SPDX-License-Identifier: MIT

package scanner

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// Close and Shutdown are bounded by the library, count what they abandon
// and run no application code on their caller (TESTING.md, rows C7, C11
// and C12 of the scanner).

// gate returns a channel that blocks until free is called, which the
// test's cleanup calls too.
func gate(t testing.TB) (chan struct{}, func()) {
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	return release, free
}

// TestScannerCloseBoundedWhileOnStateBlocks: IO.Close and Scanner.Close
// report StateDisconnected off their caller and return within their bound
// while OnState(StateDisconnected) blocks; the report is counted.
func TestScannerCloseBoundedWhileOnStateBlocks(t *testing.T) {
	for _, viaScanner := range []bool{false, true} {
		t.Run(map[bool]string{false: "IO.Close", true: "Scanner.Close"}[viaScanner], func(t *testing.T) {
			a := startAdapter(t, "127.0.0.1:0")
			s := newScanner(t, dial(t, a.addr), WithCloseTimeout(100*time.Millisecond))
			release, free := gate(t)
			cfg := owner(5 * time.Millisecond)
			cfg.OnState = func(st ethernetip.State, _ error) {
				if st == ethernetip.StateDisconnected {
					<-release
				}
			}
			io, err := s.Open(ctxT(t), cfg)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()
				if viaScanner {
					done <- s.Close(ctx)
				} else {
					done <- io.Close(ctx)
				}
			}()
			select {
			case err := <-done:
				t.Logf("Close returned %v within the bound", err)
			case <-time.After(3 * time.Second):
				free()
				t.Logf("returned once released: %v", <-done)
				t.Fatalf("Close (scanner %v) with a 100ms context and WithCloseTimeout 100ms has not returned after 3s while OnState(StateDisconnected) blocks", viaScanner)
			}
			if st := io.State(); st != ethernetip.StateDisconnected {
				t.Errorf("state %v after Close", st)
			}
			if n, r := s.Abandoned(), s.AbandonedRunning(); n != 1 || r != 1 {
				t.Errorf("Abandoned = %d, AbandonedRunning = %d, want 1 and 1: the OnState call", n, r)
			}
			free()
			eventually(t, 3*time.Second, "AbandonedRunning 0", func() bool { return s.AbandonedRunning() == 0 })
		})
	}
}

// TestScannerShutdownWithoutDeadlineIsBounded: Shutdown with a context
// that never ends is bounded by WithCloseTimeout while OnState blocks on
// the reopen goroutine.
func TestScannerShutdownWithoutDeadlineIsBounded(t *testing.T) {
	release, free := gate(t)
	r := newReopenState(func() { <-release })
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr), WithCloseTimeout(100*time.Millisecond))
	cfg := owner(5 * time.Millisecond)
	cfg.TimeoutMultiplier = 0
	cfg.Reconnect = &Reconnect{MinDelay: 10 * time.Millisecond, MaxDelay: 20 * time.Millisecond}
	cfg.OnState = r.onState
	if _, err := s.Open(ctxT(t), cfg); err != nil {
		t.Fatal(err)
	}
	close(r.armed)
	_ = a.srv.Close()
	select {
	case <-r.entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("no reopen attempt reported")
	}
	done := make(chan error, 1)
	go func() { done <- s.Shutdown(context.Background()) }()
	select {
	case err := <-done:
		if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Shutdown = %v, want ErrClosed and DeadlineExceeded", err)
		}
	case <-time.After(3 * time.Second):
		free()
		t.Logf("returned once released: %v", <-done)
		t.Fatal("Scanner.Shutdown(context.Background()) has not returned 3s after it was called while OnState blocks on the reopen goroutine (WithCloseTimeout 100ms)")
	}
	if n := s.Abandoned(); n != 1 {
		t.Errorf("Abandoned = %d, want 1", n)
	}
}

// TestScannerCloseCountsAbandonedOnInput: an OnInput call in progress
// that Close stops waiting for is counted.
func TestScannerCloseCountsAbandonedOnInput(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr), WithCloseTimeout(100*time.Millisecond))
	release, free := gate(t)
	entered := make(chan struct{})
	var calls atomic.Int32
	cfg := owner(5 * time.Millisecond)
	cfg.OnInput = func([]byte, bool, uint64) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	}
	if _, err := s.Open(ctxT(t), cfg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("OnInput not called")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.Close(ctx)
	n := s.Abandoned()
	free()
	if n == 0 {
		t.Fatal("Scanner.Close returned while OnInput ran and Abandoned = 0, want 1: the call it stopped waiting for is not counted")
	}
}

// warnLogger is a logger that, once armed, blocks every warning until
// release.
type warnLogger struct {
	recLogger
	armed   atomic.Bool
	release chan struct{}
}

func (l *warnLogger) Warnf(f string, a ...any) {
	if l.armed.Load() {
		<-l.release
	}
	l.recLogger.Warnf(f, a...)
}

// TestShutdownRunsNoApplicationCodeOnItsCaller: past its bound, Shutdown
// returns while the application's logger blocks on every warning: it
// writes no entry on its caller.
func TestShutdownRunsNoApplicationCodeOnItsCaller(t *testing.T) {
	release, free := gate(t)
	log := &warnLogger{release: release}
	r := newReopenState(func() { <-release })
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr), WithLogger(log))
	cfg := owner(5 * time.Millisecond)
	cfg.TimeoutMultiplier = 0
	cfg.Reconnect = &Reconnect{MinDelay: 10 * time.Millisecond, MaxDelay: 20 * time.Millisecond}
	cfg.OnState = r.onState
	if _, err := s.Open(ctxT(t), cfg); err != nil {
		t.Fatal(err)
	}
	close(r.armed)
	_ = a.srv.Close()
	select {
	case <-r.entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("no reopen attempt reported")
	}
	log.armed.Store(true)
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		done <- s.Shutdown(ctx)
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ethernetip.ErrClosed) {
			t.Errorf("Shutdown = %v, want ErrClosed", err)
		}
	case <-time.After(3 * time.Second):
		free()
		t.Logf("returned once released: %v", <-done)
		t.Fatal("Scanner.Shutdown has not returned 3s after it was called, past its bound (100ms), while the logger blocks")
	}
}

// TestReopenOnStateCallsShutdown: Shutdown called from OnState on the
// reopen goroutine counts that goroutine at once, and reports it without a
// bound that ended.
func TestReopenOnStateCallsShutdown(t *testing.T) {
	var s *Scanner
	ready := make(chan struct{})
	shut := make(chan error, 1)
	r := newReopenState(func() { <-ready; shut <- s.Shutdown(context.Background()) })
	s, _ = openReopening(t, r)
	close(ready)
	select {
	case err := <-shut:
		if !errors.Is(err, ethernetip.ErrClosed) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown = %v, want ErrClosed without DeadlineExceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Shutdown from OnState waits for itself")
	}
	if n := s.Abandoned(); n != 1 {
		t.Fatalf("Abandoned = %d, want 1", n)
	}
}

// timingOut opens n connections to a target that never produces, whose
// OnState(StateTimedOut) blocks until release; it returns once all of them
// called it.
func timingOut(t testing.TB, s *Scanner, n int, release <-chan struct{}) {
	t.Helper()
	var entered sync.WaitGroup
	entered.Add(n)
	for range n {
		var once sync.Once
		cfg := owner(5 * time.Millisecond)
		cfg.TimeoutMultiplier = 0
		cfg.OnState = func(st ethernetip.State, _ error) {
			if st == ethernetip.StateTimedOut {
				once.Do(entered.Done)
				<-release
			}
		}
		if _, err := s.Open(ctxT(t), cfg); err != nil {
			t.Fatal(err)
		}
	}
	all := make(chan struct{})
	go func() { entered.Wait(); close(all) }()
	select {
	case <-all:
	case <-time.After(testenv.LeakWait):
		t.Fatal("the connections did not time out")
	}
}

// TestShutdownClosesConnectionsWithinOneBound: Close and Shutdown of a
// scanner whose connections each block in OnState(StateTimedOut) wait for
// all of them within one bound, not one bound per connection.
func TestShutdownClosesConnectionsWithinOneBound(t *testing.T) {
	const n, bound = 10, 100 * time.Millisecond
	for _, shutdown := range []bool{false, true} {
		t.Run(map[bool]string{false: "Close", true: "Shutdown"}[shutdown], func(t *testing.T) {
			testenv.Undisturbed(t, bound, func(t *testenv.Attempt) {
				f := newFakeTarget(t, func(fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item) { return okReply(fo), nil })
				s := newScanner(t, dial(t, f.ln.Addr().String()), WithCloseTimeout(bound))
				release, free := gate(t)
				timingOut(t, s, n, release)
				name := map[bool]string{false: "Close", true: "Shutdown"}[shutdown]
				took := t.Timed()
				start := time.Now()
				done := make(chan error, 1)
				go func() {
					if shutdown {
						done <- s.Shutdown(context.Background())
					} else {
						done <- s.Close(context.Background())
					}
				}()
				var err error
				select {
				case err = <-done:
				case <-time.After(3 * time.Second):
					free()
					t.Logf("returned once released: %v", <-done)
					t.Fatalf("%s has not returned 3s after it was called while %d OnState calls block (WithCloseTimeout %v)", name, n, bound)
				}
				el := time.Since(start)
				took.End()
				if shutdown && (!errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded)) {
					t.Errorf("Shutdown = %v, want ErrClosed and DeadlineExceeded", err)
				} else if !shutdown && err != nil {
					t.Errorf("Close = %v", err)
				}
				if el > 6*bound {
					took.Errorf("%s took %v to close %d connections whose OnState blocks, want one bound (WithCloseTimeout %v)", name, el, n, bound)
				}
				if a := s.Abandoned(); a != n {
					t.Errorf("Abandoned = %d, want %d", a, n)
				}
				free()
			})
		})
	}
}

// TestSharedEndpointAbandonsCountInScanner: with WithEndpoint, the
// application code of the scanner's connections that its Close abandons
// on the shared endpoint's goroutines is counted in Scanner.Abandoned.
func TestSharedEndpointAbandonsCountInScanner(t *testing.T) {
	f := newFakeTarget(t, func(fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item) { return okReply(fo), nil })
	ep, err := implicit.Listen("127.0.0.1:0", implicit.WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ep.Close() })
	s := newScanner(t, dial(t, f.ln.Addr().String()), WithEndpoint(ep), WithCloseTimeout(100*time.Millisecond))
	release, free := gate(t)
	timingOut(t, s, 1, release)
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n, r := s.Abandoned(), s.AbandonedRunning(); n != 1 || r != 1 {
		t.Errorf("Scanner.Abandoned = %d, AbandonedRunning = %d, want 1 and 1: the OnState call of its connection on the shared endpoint", n, r)
	}
	free()
	eventually(t, 3*time.Second, "AbandonedRunning 0", func() bool { return s.AbandonedRunning() == 0 })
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

// TestFailureLogDoesNotDelayOnInput: when OnInput ends its goroutine
// (runtime.Goexit), the next input reaches OnInput without waiting for
// the application's logger to write the failure.
func TestFailureLogDoesNotDelayOnInput(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	release, _ := gate(t)
	log := &failureLogger{entered: make(chan struct{}), release: release}
	s := newScanner(t, dial(t, a.addr), WithLogger(log))
	var calls atomic.Int32
	again := make(chan struct{})
	cfg := owner(5 * time.Millisecond)
	cfg.OnInput = func([]byte, bool, uint64) {
		switch calls.Add(1) {
		case 1:
			_ = a.in.SetData([]byte{1, 0, 0, 0, 0, 0, 0, 0})
			runtime.Goexit()
		case 2:
			close(again)
		}
	}
	if _, err := s.Open(ctxT(t), cfg); err != nil {
		t.Fatal(err)
	}
	select {
	case <-log.entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("the failure not logged")
	}
	select {
	case <-again:
	case <-time.After(3 * time.Second):
		t.Fatal("OnInput not called while the logger blocks on the failure of the call that ended its goroutine")
	}
}

// TestCloseCountsOnInputOfTimedOutConnection: an OnInput call still in
// progress when its connection ended by a timeout is waited for by
// Scanner.Close within its bound, and counted past it; a second Close has
// nothing left to wait for.
func TestCloseCountsOnInputOfTimedOutConnection(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr), WithCloseTimeout(100*time.Millisecond))
	release, free := gate(t)
	entered := make(chan struct{})
	var once sync.Once
	// The timeout of owner: the first input must come before it, also when a
	// loaded machine stops the process right after the open.
	cfg := owner(5 * time.Millisecond)
	cfg.OnInput = func([]byte, bool, uint64) { once.Do(func() { close(entered); <-release }) }
	io, err := s.Open(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("OnInput not called")
	}
	for _, cn := range a.srv.Connections() {
		a.srv.CloseConnection(cn.OTConnID)
	}
	select {
	case <-io.Done():
	case <-time.After(testenv.LeakWait):
		t.Fatal("the connection did not time out")
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := s.Abandoned(); n != 1 {
		t.Errorf("Abandoned = %d, want 1: the OnInput call of the connection that timed out", n)
	}
	if err := io.Close(context.Background()); err != nil {
		t.Errorf("second Close = %v", err)
	}
	free()
	eventually(t, 3*time.Second, "AbandonedRunning 0", func() bool { return s.AbandonedRunning() == 0 })
}

// TestNothingDeliveredAfterIOClose: a delivery that starts once the
// connection is closed calls no OnInput.
func TestNothingDeliveredAfterIOClose(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr))
	var calls atomic.Int32
	cfg := owner(time.Second)
	cfg.OnInput = func([]byte, bool, uint64) { calls.Add(1) }
	ctx := ctxT(t)
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := io.Close(ctx); err != nil {
		t.Fatal(err)
	}
	n := calls.Load()
	io.deliver()
	if m := calls.Load(); m != n {
		t.Fatalf("OnInput called %d times after Close", m-n)
	}
}
