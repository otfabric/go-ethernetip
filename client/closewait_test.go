// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// TestClientLaterCloseWaitsForFirst (lifecycle items 1 and 5): a Close
// called while another waits for a WithDialer connection's Write (the
// UnregisterSession) returns only once that one has; Done is closed and Err
// matches ErrClosed from then on, not before.
func TestClientLaterCloseWaitsForFirst(t *testing.T) {
	_, addr := startServer(t)
	d := &holdDialer{g: newHoldGate(t)}
	c, err := New(addr, WithDialer(d), WithCloseTimeout(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Done():
		t.Fatal("Done closed before Close")
	default:
	}
	if err := c.Err(); err != nil {
		t.Fatalf("Err before Close = %v", err)
	}
	d.mu.Lock()
	d.conn.writeArmed.Store(true)
	d.mu.Unlock()
	testenv.LaterCloseWaits(t,
		func() { _ = c.Close() },
		func() { _ = c.Shutdown(context.Background()) },
		func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.closed },
		d.g.open)
	select {
	case <-c.Done():
	default:
		t.Fatal("Done not closed after Close returned")
	}
	if err := c.Err(); !errors.Is(err, ethernetip.ErrClosed) {
		t.Fatalf("Err after Close = %v, want ErrClosed", err)
	}
}

// TestLaterCloseBoundedByItsContext: a later Shutdown waits for the first
// only within its own context, and then fails with ErrClosed and the
// context's error.
func TestLaterCloseBoundedByItsContext(t *testing.T) {
	_, addr := startServer(t)
	d := &holdDialer{g: newHoldGate(t)}
	c, err := New(addr, WithDialer(d), WithCloseTimeout(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.conn.writeArmed.Store(true)
	d.mu.Unlock()
	first := make(chan struct{})
	go func() {
		_ = c.Close()
		close(first)
	}()
	eventually(t, 5*time.Second, "the first Close started", func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.closed })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = c.Shutdown(ctx)
	if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("later Shutdown = %v, want ErrClosed and the context's deadline", err)
	}
	d.g.open()
	<-first
}

// TestConnLaterCloseWaitsForFirst: a Class 3 connection's Close called
// while another waits for its Forward_Close (held in the WithDialer
// connection's Write) returns only once that one has.
func TestConnLaterCloseWaitsForFirst(t *testing.T) {
	_, addr := startServer(t)
	d := &holdDialer{g: newHoldGate(t)}
	c, err := New(addr, WithDialer(d), WithTimeout(time.Minute), WithCloseTimeout(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx := ctxT(t)
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	cn, err := c.OpenConnection(ctx, ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.conn.writeArmed.Store(true)
	d.mu.Unlock()
	testenv.LaterCloseWaits(t,
		func() { _ = cn.Close(context.Background()) },
		func() { _ = cn.Close(context.Background()) },
		func() bool { cn.mu.Lock(); defer cn.mu.Unlock(); return cn.closing },
		d.g.open)
}

// TestConnLaterCloseBounded (lifecycle item 4): a later Close of a Class 3
// connection waits for the first only within its context.
func TestConnLaterCloseBounded(t *testing.T) {
	_, addr := startServer(t)
	d := &holdDialer{g: newHoldGate(t)}
	c, err := New(addr, WithDialer(d), WithTimeout(time.Minute), WithCloseTimeout(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx := ctxT(t)
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	cn, err := c.OpenConnection(ctx, ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.conn.writeArmed.Store(true)
	d.mu.Unlock()
	testenv.LaterCloseBounded(t,
		func() { _ = cn.Close(context.Background()) },
		cn.Close,
		func() bool { cn.mu.Lock(); defer cn.mu.Unlock(); return cn.closing },
		d.g.open, ethernetip.ErrClosed)
}
