// SPDX-License-Identifier: MIT

package implicit

import (
	"context"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// held opens a connection on e whose OnData blocks until release is
// called, and returns once OnData was entered.
func held(t *testing.T, e *Endpoint) (c *Connection, release func()) {
	t.Helper()
	p := newPeer(t, e.LocalAddr())
	entered, rel := make(chan struct{}), make(chan struct{})
	var once, relOnce sync.Once
	c, err := e.Open(Config{Class: 1, ConsumedID: 0x90, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Minute,
		OnData: func([]byte, bool, uint64) {
			once.Do(func() { close(entered) })
			<-rel
		}})
	if err != nil {
		t.Fatal(err)
	}
	release = func() { relOnce.Do(func() { close(rel) }) }
	t.Cleanup(release)
	p.send(0x90, 1, []byte{1, 0, 1})
	select {
	case <-entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("OnData not called")
	}
	return c, release
}

// TestEndpointLaterCloseWaitsForFirst (lifecycle item 1): a Close or
// Shutdown of the endpoint called while another waits for an OnData call
// returns only once that one has.
func TestEndpointLaterCloseWaitsForFirst(t *testing.T) {
	e := listen(t, WithCloseTimeout(time.Minute))
	_, release := held(t, e)
	testenv.LaterCloseWaits(t,
		func() { _ = e.Close() },
		func() { _ = e.Shutdown(context.Background()) },
		func() bool { e.mu.Lock(); defer e.mu.Unlock(); return e.closed },
		release)
}

// TestConnectionLaterCloseWaitsForFirst: the same for a connection.
func TestConnectionLaterCloseWaitsForFirst(t *testing.T) {
	e := listen(t, WithCloseTimeout(time.Minute))
	c, release := held(t, e)
	testenv.LaterCloseWaits(t,
		func() { _ = c.Close() },
		func() { _ = c.Shutdown(context.Background()) },
		func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.closed },
		release)
}

// TestCloseAfterTimeoutReturns: a timeout is the connection's first close;
// Close and Shutdown after it do not wait for a close that never returns
// (they waited out their bound, WithCloseTimeout, each).
func TestCloseAfterTimeoutReturns(t *testing.T) {
	e := listen(t, WithCloseTimeout(3*time.Second))
	timedOut := make(chan struct{})
	c := open(t, e, Config{Class: 1, ConsumedID: 1, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: 20 * time.Millisecond,
		OnTimeout: func() { close(timedOut) }})
	<-timedOut
	<-c.Done()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_ = c.Close()
	if err := c.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown after a timeout = %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close and Shutdown after a timeout took %v", d)
	}
}

// TestEndpointLaterCloseBounded (lifecycle item 4): a later Shutdown waits
// for the first only within its context.
func TestEndpointLaterCloseBounded(t *testing.T) {
	e := listen(t, WithCloseTimeout(time.Minute))
	_, release := held(t, e)
	testenv.LaterCloseBounded(t,
		func() { _ = e.Close() },
		e.Shutdown,
		func() bool { e.mu.Lock(); defer e.mu.Unlock(); return e.closed },
		release, ethernetip.ErrClosed)
}
