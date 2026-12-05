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
	c := dialT(t, addr, WithMetrics(m), WithTimeout(time.Second))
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
// reports the lost session does not wait for itself.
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
	if n := c.Abandoned(); n != 0 {
		t.Fatalf("Abandoned = %d", n)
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
