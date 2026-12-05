// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// connGrace is how long past its bound a caller still waits for a call of
// the application's code it bounds (a WithDialer connection's Write, the
// dial) before it abandons the call: code that honours its deadline or
// context returns first.
const connGrace = 100 * time.Millisecond

// errConnMethod is the error of a method of a WithDialer connection that
// did not return normally (a panic, logged with its stack).
var errConnMethod = errors.New("the WithDialer connection's method did not return normally")

// errReadAbandoned is the error of the session's reader when Shutdown
// abandoned the WithDialer connection's Read, or the client closed first.
var errReadAbandoned = fmt.Errorf("%w: the WithDialer connection's Read was abandoned", ethernetip.ErrClosed)

// callOutcome is how a bounded call (callBounded) ended for its caller.
type callOutcome int

const (
	// callReturned: the code returned within its bound.
	callReturned callOutcome = iota
	// callOverran: past its bound and the grace; abandoned and counted.
	callOverran
	// callStopped: the caller stopped waiting (stop); the call stays
	// accounted, and Shutdown waits for it within its bound.
	callStopped
	// callFailed: the code did not run (the client closed first) or ended
	// its goroutine (runtime.Goexit).
	callFailed
)

// States of a bounded call.
const (
	callWaiting int32 = iota
	callDelivered
	callGivenUp
	callEnded
)

// boundedCall is what a bounded call hands to its caller.
type boundedCall[T any] struct {
	state atomic.Int32
	done  chan struct{}
	val   T
}

// callBounded runs f, the application's code, on a goroutine of the
// client's: a worker of c.wg, inside Worker.App, which Shutdown waits for
// within its bound and counts past it. The caller waits until f returned,
// until stop is closed (nil: never), or until bound ends and then connGrace
// more. When the grace passes, the call is abandoned (Group.Abandon: counted
// in Abandoned, and in AbandonedRunning until it returns); when stop is
// closed, the caller only stops waiting. Either way drop, when not nil,
// gets what f returns later, on f's goroutine, inside App.
func callBounded[T any](c *Client, bound context.Context, stop <-chan struct{}, f func() T, drop func(T)) (T, callOutcome) {
	call := &boundedCall[T]{done: make(chan struct{})}
	w := c.wg.Add()
	go func() {
		defer c.wg.Done(w)
		defer func() {
			// f did not run, or ended the goroutine.
			if call.state.CompareAndSwap(callWaiting, callEnded) {
				close(call.done)
			}
		}()
		w.App(func() {
			v := f()
			call.val = v
			if call.state.CompareAndSwap(callWaiting, callDelivered) {
				close(call.done)
			} else if drop != nil {
				drop(v)
			}
		})
	}()
	out := callReturned
	select {
	case <-call.done:
	case <-stop:
		out = callStopped
	case <-bound.Done():
		t := time.NewTimer(connGrace)
		select {
		case <-call.done:
		case <-stop:
			out = callStopped
		case <-t.C:
			out = callOverran
		}
		t.Stop()
	}
	var zero T
	if out != callReturned && call.state.CompareAndSwap(callWaiting, callGivenUp) {
		if out == callOverran {
			c.wg.Abandon(w)
		}
		return zero, out
	}
	<-call.done
	if call.state.Load() == callEnded {
		return zero, callFailed
	}
	return call.val, callReturned
}

// goApp runs f, the application's code named name, on a goroutine of the
// client's that nobody waits for: a worker of c.wg, inside Worker.App,
// which Shutdown waits for within its bound and counts past it. Once
// Shutdown stopped waiting for the client's goroutines, f still runs (it
// closes a connection that a dial delivered after Close), and is counted
// as abandoned at once: Abandoned, and AbandonedRunning until it returns.
func (c *Client) goApp(name string, f func()) {
	w := c.wg.Add()
	go func() {
		defer c.wg.Done(w)
		ran := false
		w.App(func() {
			ran = true
			c.call(name, f)
		})
		if !ran {
			c.lateAbandoned.Add(1)
			c.lateRunning.Add(1)
			defer c.lateRunning.Add(-1)
			c.call(name, f)
		}
	}()
}

// appReader reads a WithDialer connection on the session's reader: Read
// runs inside Worker.App of the reader's worker, so that Shutdown waits for
// it within its bound and counts it past that bound. An abandoned Read ends
// the reader with errReadAbandoned; a Read that does not return normally
// ends the session.
type appReader struct {
	s *session
	w *workers.Worker
}

func (r appReader) Read(b []byte) (n int, err error) {
	ok := false
	if !r.w.App(func() {
		ok = r.s.c.call("net.Conn.Read (WithDialer)", func() { n, err = r.s.conn.Read(b) })
	}) {
		return 0, errReadAbandoned
	}
	if !ok {
		return 0, errConnMethod
	}
	return n, err
}

// ioResult is what a connection's Write returned.
type ioResult struct {
	n   int
	err error
}

// overrunError is the error of a WithDialer connection's method that did
// not return within its bound and the grace: the call was abandoned, and
// the session ends.
type overrunError struct{ method string }

func (e *overrunError) Error() string {
	return fmt.Sprintf("net.Conn.%s (WithDialer) did not return within %v of its deadline: abandoned", e.method, connGrace)
}

func (e *overrunError) Is(target error) bool { return target == ethernetip.ErrTimeout }

// closeConn closes the session's connection. A WithDialer connection's
// Close is the application's code: it runs on a goroutine of the client's
// (goApp), and nobody waits for it but Shutdown, within its bound.
func (s *session) closeConn() { closeConn(s.c, s.conn, s.ext) }

func closeConn(c *Client, conn net.Conn, ext bool) {
	if !ext {
		_ = conn.Close()
		return
	}
	c.goApp("net.Conn.Close (WithDialer)", func() { _ = conn.Close() })
}

// lock takes the session's write lock, a slot of one: it waits until ctx
// ends or the session ended, whichever comes first, and with wait false not
// at all.
func (s *session) lock(ctx context.Context, wait bool) error {
	if !wait {
		select {
		case s.wmu <- struct{}{}:
			return nil
		default:
			return errWriteInProgress
		}
	}
	select {
	case s.wmu <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctxErr(ctx)
	case <-s.ended:
		return s.endErr()
	}
}

// errWriteInProgress: Shutdown called from application code does not wait
// for a write in progress, which may be its own caller's.
var errWriteInProgress = errors.New("a write is in progress")

// writeLocked writes b with the write deadline dl and releases the write
// lock, which the caller holds (lock). A WithDialer connection's
// SetWriteDeadline and Write run on a goroutine of the client's
// (callBounded), which releases the lock when Write returns: the caller
// waits until dl and connGrace more, or until stop is closed. A Write past
// that is abandoned and counted, and fails with an *overrunError; the
// caller ends the session, whose stream is then in an unknown state.
func (s *session) writeLocked(b []byte, dl time.Time, stop <-chan struct{}) (int, error) {
	if !s.ext {
		_ = s.conn.SetWriteDeadline(dl)
		n, err := s.conn.Write(b)
		<-s.wmu
		return n, err
	}
	released := atomic.Bool{}
	release := func() {
		if released.CompareAndSwap(false, true) {
			<-s.wmu
		}
	}
	bound, cancel := context.WithDeadline(context.Background(), dl)
	defer cancel()
	r, out := callBounded(s.c, bound, stop, func() ioResult {
		defer release()
		var r ioResult
		if !s.c.call("net.Conn.Write (WithDialer)", func() {
			_ = s.conn.SetWriteDeadline(dl)
			r.n, r.err = s.conn.Write(b)
		}) {
			r.err = errConnMethod
		}
		return r
	}, nil)
	switch out {
	case callReturned:
		return r.n, r.err
	case callOverran:
		return 0, &overrunError{"Write"}
	case callStopped:
		if err := s.endErr(); err != nil {
			return 0, err
		}
		return 0, errWriteStopped
	default: // callFailed
		// Write did not run, or ended its goroutine: the lock is free.
		release()
		return 0, errConnMethod
	}
}

// errWriteStopped: Shutdown stopped waiting for its UnRegisterSession.
var errWriteStopped = errors.New("the write was given up on")
