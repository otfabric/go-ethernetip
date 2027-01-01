// SPDX-License-Identifier: MIT

package implicit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// Contract tests of Endpoint and Connection (TESTING.md, "Lifecycle
// contracts"): rows L2 (concurrent Close), L9 (a callback calls a method)
// and L10 (a callback calls Close).

// closeAll calls f from several goroutines at once and waits for them.
func closeAll(f func()) {
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(f)
	}
	wg.Wait()
}

// TestConcurrentClose (L2): Connection.Close and Endpoint.Close called by
// several goroutines at once all return, and the objects are closed.
func TestConcurrentClose(t *testing.T) {
	e, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sink := listen(t)
	cfg := Config{Class: 1, ProducedID: 0x10, Destination: sink.LocalAddr(), ProduceRPI: time.Millisecond, ProduceSize: 2,
		ConsumedID: 0x20, ConsumeSize: 2, Timeout: time.Hour}
	c, err := e.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ProducedID, cfg.ConsumedID = 0x11, 0x21
	other, err := e.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	closeAll(func() { _ = c.Close() })
	select {
	case <-c.Done():
	default:
		t.Fatal("Done not closed")
	}
	if n := e.Connections(); n != 1 {
		t.Errorf("%d connections after closing one of two", n)
	}
	errs := make(chan error, 8)
	closeAll(func() { errs <- e.Close() })
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent Endpoint.Close = %v", err)
		}
	}
	<-other.Done()
	if n := e.Connections(); n != 0 {
		t.Errorf("%d connections after Endpoint.Close", n)
	}
}

// TestCallbacksCallConnection (L9, L10): OnData and OnTimeout may call the
// connection's methods, Close included; the calls return and the
// connection is closed.
func TestCallbacksCallConnection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout bool // close from OnTimeout instead of OnData
	}{
		{"OnData", false},
		{"OnTimeout", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := listen(t)
			p := newPeer(t, e.LocalAddr())
			returned := make(chan struct{})
			var c *Connection
			ready := make(chan struct{})
			call := func() {
				<-ready
				_, _ = c.Stats(), c.TimedOut()
				c.Trigger()
				_ = c.Close()
				close(returned)
			}
			cfg := Config{Class: 1, ProducedID: 0x30, Destination: p.addr(), ProduceRPI: time.Hour, ProduceSize: 1,
				ConsumedID: 0x31, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour}
			if tc.timeout {
				cfg.Timeout = 20 * time.Millisecond
				cfg.OnTimeout = call
			} else {
				cfg.OnData = func([]byte, bool, uint64) { call() }
			}
			var err error
			c, err = e.Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			close(ready)
			if !tc.timeout {
				p.send(0x31, 1, []byte{1, 0, 7})
			}
			select {
			case <-returned:
			case <-time.After(5 * time.Second):
				t.Fatalf("Close called from %s has not returned", tc.name)
			}
			select {
			case <-c.Done():
			default:
				t.Fatal("Done not closed")
			}
			if n := e.Connections(); n != 0 {
				t.Errorf("%d connections left", n)
			}
		})
	}
}

// TestCloseFromOnData (L10): OnData may call Connection.Close or
// Endpoint.Close, which do not wait for the OnData call they are called
// from; the call returns, the objects are closed, nothing is delivered
// after it, and no goroutine is left.
func TestCloseFromOnData(t *testing.T) {
	for _, endpoint := range []bool{false, true} {
		e := listen(t)
		p := newPeer(t, e.LocalAddr())
		ready := make(chan struct{})
		returned := make(chan error, 1)
		var c *Connection
		var calls atomic.Int32
		c = open(t, e, Config{Class: 1, ConsumedID: 0x41, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour,
			OnData: func([]byte, bool, uint64) {
				if calls.Add(1) > 1 {
					return
				}
				<-ready
				if endpoint {
					returned <- e.Close()
					return
				}
				_ = c.Close()
				returned <- nil
			}})
		close(ready)
		p.send(0x41, 1, []byte{1, 0, 7})
		select {
		case err := <-returned:
			if err != nil {
				t.Fatalf("Close = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Close (endpoint %v) from OnData has not returned", endpoint)
		}
		select {
		case <-c.Done():
		default:
			t.Fatal("Done not closed")
		}
		if n := e.Connections(); n != 0 {
			t.Errorf("%d connections left", n)
		}
		p.send(0x41, 2, []byte{2, 0, 8})
		testenv.NoGoroutine(t, "implicit.(*Connection).run")
		testenv.NoGoroutine(t, "latest.(*Lane)")
		if n := calls.Load(); n != 1 {
			t.Errorf("OnData called %d times, want 1: nothing after Close", n)
		}
	}
}

// TestCloseWaitsForOnDataWithinBound (C1, C11): Connection.Close and
// Endpoint.Close wait for an OnData call in progress within their bound
// (WithCloseTimeout): one that returns in time is not abandoned; past the
// bound they return, the blocked call is counted (Abandoned,
// AbandonedRunning) and is the only goroutine left until it returns, and
// nothing is delivered after it. The data that waits behind the call is
// delivered within the bound, and counted (Stats.Discarded) past it.
func TestCloseWaitsForOnDataWithinBound(t *testing.T) {
	const bound = 200 * time.Millisecond
	for _, endpoint := range []bool{false, true} {
		for _, inTime := range []bool{false, true} {
			t.Run(fmt.Sprintf("endpoint %v, returns in time %v", endpoint, inTime), func(t *testing.T) {
				testenv.Undisturbed(t, bound/4, func(t *testenv.Attempt) {
					e := listen(t, WithCloseTimeout(bound))
					p := newPeer(t, e.LocalAddr())
					entered, release := make(chan struct{}), make(chan struct{})
					var once sync.Once
					unblock := func() { once.Do(func() { close(release) }) }
					t.Cleanup(unblock)
					var calls atomic.Int32
					c := open(t, e, Config{Class: 1, ConsumedID: 0x41, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour,
						OnData: func([]byte, bool, uint64) {
							if calls.Add(1) == 1 {
								close(entered)
								<-release
							}
						}})
					p.send(0x41, 1, []byte{1, 0, 7})
					<-entered
					// Data that arrives meanwhile waits in the mailbox.
					p.send(0x41, 2, []byte{2, 0, 8})
					waitFor(t, "the second datagram", func() bool { return c.Stats().Received == 2 })
					// Whether OnData returns within the bound depends on time; what
					// happens past the bound does not.
					took := t.Timed()
					inBound := testing.TB(t)
					if inTime {
						inBound = took
						time.AfterFunc(bound/4, unblock)
					}
					start := time.Now()
					if endpoint {
						if err := e.Close(); err != nil {
							t.Fatal(err)
						}
					} else {
						_ = c.Close()
					}
					el := time.Since(start)
					took.End()
					want := uint64(1)
					if inTime {
						want = 0
					} else if el < bound || el > bound+testenv.LeakWait/2 {
						t.Errorf("Close returned after %v, bound %v", el, bound)
					}
					if n, r := e.Abandoned(), e.AbandonedRunning(); n != want || r != want {
						inBound.Errorf("Abandoned = %d, AbandonedRunning = %d, want %d", n, r, want)
					}
					if n := c.Abandoned(); n != want {
						inBound.Errorf("Connection.Abandoned = %d, want %d", n, want)
					}
					_ = e.Close() // the receiving goroutine ends
					if !inTime {
						testenv.Abandoned(t, "implicit.TestCloseWaitsForOnDataWithinBound")
					}
					unblock()
					testenv.NoGoroutine(t, "latest.(*Lane)")
					waitFor(t, "AbandonedRunning 0", func() bool { return e.AbandonedRunning() == 0 && c.AbandonedRunning() == 0 })
					// Within the bound, Close delivers the data that waited;
					// past it, that data is counted, never delivered.
					wantCalls, wantDiscarded := int32(1), uint64(1)
					if inTime {
						wantCalls, wantDiscarded = 2, 0
					}
					if n, d := calls.Load(), c.Stats().Discarded; n != wantCalls || d != wantDiscarded {
						inBound.Errorf("OnData called %d times, %d discarded; want %d and %d", n, d, wantCalls, wantDiscarded)
					}
				})
			})
		}
	}
}

// TestCloseAbandonsCallback (C11, C7): past WithCloseTimeout, or the
// context of Shutdown, a Close returns while OnTimeout blocks: its
// goroutine is the only one left, it is counted (Endpoint.Abandoned), and
// once it returns no goroutine is left.
func TestCloseAbandonsCallback(t *testing.T) {
	const consumed, bound = 0x41, 200 * time.Millisecond
	for _, tc := range []struct {
		name  string
		close func(e *Endpoint, c *Connection) error
	}{
		{"Connection.Close abandons OnTimeout", func(_ *Endpoint, c *Connection) error { _ = c.Close(); return nil }},
		{"Endpoint.Close abandons OnTimeout", func(e *Endpoint, _ *Connection) error { return e.Close() }},
		{"Endpoint.Shutdown abandons OnTimeout", func(e *Endpoint, _ *Connection) error {
			ctx, cancel := context.WithTimeout(context.Background(), bound)
			defer cancel()
			err := e.Shutdown(ctx)
			if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
				return fmt.Errorf("Shutdown = %w, want ErrClosed and DeadlineExceeded", err)
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := listen(t, WithCloseTimeout(bound))
			entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			c := open(t, e, Config{Class: 1, ConsumedID: consumed, ConsumeFormat: FormatModeless, ConsumeSize: 1,
				Timeout: 10 * time.Millisecond, OnTimeout: func() {
					close(entered)
					<-release
					close(returned)
				}})
			<-entered
			start := time.Now()
			if err := tc.close(e, c); err != nil {
				t.Fatal(err)
			}
			if el := time.Since(start); el < bound || el > bound+testenv.LeakWait/2 {
				t.Errorf("Close returned after %v, bound %v", el, bound)
			}
			if n := e.Abandoned(); n != 1 {
				t.Errorf("Abandoned = %d, want 1", n)
			}
			_ = e.Close() // the receiving goroutine ends
			testenv.Abandoned(t, "implicit.TestCloseAbandonsCallback")
			unblock()
			<-returned
			testenv.NoGoroutine(t, "implicit.(*Connection).run")
			testenv.NoGoroutine(t, "implicit.(*Endpoint).receive")
		})
	}
}
