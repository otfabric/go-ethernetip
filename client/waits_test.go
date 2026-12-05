// SPDX-License-Identifier: MIT

package client

import (
	"bytes"
	"context"
	"errors"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
)

// waitParked waits until a goroutine is blocked in a select of fn.
func waitParked(t *testing.T, fn string) {
	t.Helper()
	buf := make([]byte, 1<<20)
	eventually(t, 5*time.Second, "a goroutine waiting in "+fn, func() bool {
		n := runtime.Stack(buf, true)
		for _, g := range bytes.Split(buf[:n], []byte("\n\n")) {
			if bytes.Contains(g, []byte("[select")) && bytes.Contains(g, []byte(fn)) {
				return true
			}
		}
		return false
	})
}

// TestBoundedCallStoppedDuringGrace: a caller whose bound ended waits for
// the grace; when it is told to stop during the grace, it stops waiting
// without abandoning the call, which Shutdown then waits for.
func TestBoundedCallStoppedDuringGrace(t *testing.T) {
	c, err := New("127.0.0.1", WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	t.Cleanup(func() { close(gate) })
	bound, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := make(chan struct{})
	res := make(chan callOutcome, 1)
	go func() {
		_, out := callBounded(c, bound, stop, func() int { <-gate; return 1 }, nil)
		res <- out
	}()
	waitParked(t, "client.callBounded[")
	cancel() // the caller wakes for its bound and waits for the grace
	close(stop)
	select {
	case out := <-res:
		if out != callStopped {
			t.Fatalf("outcome %v, want callStopped", out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the caller did not stop waiting")
	}
	if n := c.Abandoned(); n != 0 {
		t.Fatalf("Abandoned = %d: a caller that stops waiting abandons nothing", n)
	}
	_ = c.Close() // past its bound: the error says it abandoned the call
	if n := c.Abandoned(); n != 1 {
		t.Fatalf("Abandoned = %d after Close, want 1: the call still blocked", n)
	}
}

// stuckConn is a Dialer connection whose armed Write blocks until release.
type stuckConn struct {
	net.Conn
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (c *stuckConn) Write(b []byte) (int, error) {
	if c.armed.CompareAndSwap(true, false) {
		close(c.entered)
		<-c.release
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

type stuckDialer struct{ conn chan *stuckConn }

func (d stuckDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	sc := &stuckConn{Conn: c, entered: make(chan struct{}), release: make(chan struct{})}
	d.conn <- sc
	return sc, nil
}

// TestWriteLockSessionEnded: a request that waits for the session's write
// lock returns when the session ends, with the session's error, while the
// write that holds the lock has not returned.
func TestWriteLockSessionEnded(t *testing.T) {
	_, addr := startServer(t)
	d := stuckDialer{conn: make(chan *stuckConn, 1)}
	c := dialT(t, addr, WithDialer(d), WithTimeout(5*time.Second), WithMaxPending(2),
		WithCloseTimeout(100*time.Millisecond))
	sc := <-d.conn
	released := false
	release := func() {
		if !released {
			released = true
			close(sc.release)
		}
	}
	t.Cleanup(release)
	sc.armed.Store(true)
	first := make(chan error, 1)
	go func() { _, err := c.Identity(context.Background()); first <- err }()
	waitFor(t, sc.entered, "the first write")
	second := make(chan error, 1)
	go func() { _, err := c.Identity(ctxT(t)); second <- err }()
	waitParked(t, "client.(*session).lock")
	_ = sc.Close() // the session's reader fails: the session ends
	select {
	case err := <-second:
		if err == nil || errors.Is(err, ethernetip.ErrTimeout) {
			t.Fatalf("second request = %v, want the session's end", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request waiting for the write lock did not return when the session ended")
	}
	release()
	if err := <-first; err == nil {
		t.Fatal("first request succeeded on a failed write")
	}
}

// TestSessionPutsIdleClose: the goroutine of the ClientSessionCache's Put
// waits idle after a call and ends when the client closes; nothing is
// abandoned and a Put after Close is dropped.
func TestSessionPutsIdleClose(t *testing.T) {
	c, err := New("127.0.0.1", WithCloseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	rec := &recCache{}
	sc := &sessionCache{app: rec, puts: c.puts}
	sc.Put("a", nil)
	eventually(t, 5*time.Second, "the Put", func() bool { return len(rec.get()) == 1 })
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if n := c.Abandoned(); n != 0 {
		t.Fatalf("Abandoned = %d: the idle goroutine ended at Close", n)
	}
	sc.Put("b", nil)
	if n := c.Drops().TLSSessionsDropped; n != 1 {
		t.Fatalf("TLSSessionsDropped = %d after a Put after Close, want 1", n)
	}
}
