// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// heldDecodeErrors is a Metrics whose OnDecodeError signals entered and
// waits for release, or runs f when set.
type heldDecodeErrors struct {
	ethernetip.NopMetrics
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int64
	f       func()
}

func newHeldDecodeErrors() *heldDecodeErrors {
	return &heldDecodeErrors{entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (m *heldDecodeErrors) OnDecodeError(net.Addr, error) {
	m.calls.Add(1)
	if m.f != nil {
		m.f()
		return
	}
	select {
	case m.entered <- struct{}{}:
	default:
	}
	<-m.release
}

// droppingTarget answers each unconnected request after n malformed
// SendUnitData packets and n packets of another session.
func droppingTarget(t *testing.T, n int) *fakeTarget {
	return newFakeTarget(t, func(p *peer, pkt encap.Packet) {
		for i := 0; i < n; i++ {
			p.send(t, encap.Packet{Header: encap.Header{Command: encap.CommandSendUnitData, Session: fakeSession}, Data: []byte{1}})
			other := pkt.Header
			other.Session = 999
			p.send(t, encap.Packet{Header: other, Data: []byte{0xFF}})
		}
		req := decodeRR(t, pkt)
		rrReply(t, p, pkt, cip.Response{Service: req.Service, Data: []byte{42, 0}})
	})
}

// TestDecodeErrorHookBlocks (C1): while OnDecodeError blocks, the
// session's reader goes on: requests past dropped packets are answered,
// the drops are counted, and the reports meanwhile are coalesced.
func TestDecodeErrorHookBlocks(t *testing.T) {
	const requests, perRequest = 10, 20
	m := newHeldDecodeErrors()
	c := dialT(t, droppingTarget(t, perRequest).addr(), WithMetrics(m), WithTimeout(2*time.Second))
	defer close(m.release)
	ctx := ctxT(t)
	for i := 0; i < requests; i++ {
		if _, err := c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1); err != nil {
			t.Fatalf("request %d while OnDecodeError blocks: %v", i, err)
		}
	}
	<-m.entered
	d := c.Drops()
	if d.Malformed != requests*perRequest || d.ForeignSession != requests*perRequest {
		t.Errorf("drops %+v, want %d malformed and of another session", d, requests*perRequest)
	}
	if n := m.calls.Load(); n != 1 {
		t.Errorf("OnDecodeError called %d times while the first call blocks", n)
	}
	if d.ReportsCoalesced == 0 {
		t.Error("no report coalesced while OnDecodeError blocks")
	}
}

// TestDecodeErrorHookCallsClose (C4): Client.Close called from
// OnDecodeError returns.
func TestDecodeErrorHookCallsClose(t *testing.T) {
	m := newHeldDecodeErrors()
	closed := make(chan error, 1)
	c := dialT(t, droppingTarget(t, 1).addr(), WithMetrics(m))
	m.f = func() { closed <- c.Close() }
	_, _ = c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("Close from OnDecodeError did not return")
	}
	if c.State() != ethernetip.StateDisconnected {
		t.Errorf("state %v", c.State())
	}
	testenv.NoGoroutine(t, "latest.(*Lane)")
	testenv.NoGoroutine(t, "client.(*Client).readLoop")
}

// TestCloseWaitsForDropReport (C11): Client.Close does not return while
// OnDecodeError reports dropped packets, within its bound; it returns once
// the hook returned, and abandons nothing.
func TestCloseWaitsForDropReport(t *testing.T) {
	m := newHeldDecodeErrors()
	f := droppingTarget(t, 2)
	c := dialT(t, f.addr(), WithMetrics(m))
	if _, err := c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); err != nil {
		t.Fatal(err)
	}
	<-m.entered
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case err := <-closed:
		close(m.release)
		t.Fatalf("Close returned (%v) while OnDecodeError runs", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(m.release)
	if err := returnsWithin(t, testenv.LeakWait, "Close", closed); err != nil {
		t.Fatal(err)
	}
	if n := c.Abandoned(); n != 0 {
		t.Fatalf("Abandoned = %d", n)
	}
	testenv.NoGoroutine(t, "latest.(*Lane)")
	testenv.NoGoroutine(t, "client.(*Client).readLoop")
}

// TestShutdownAbandonsDropReport (C11): past its bound, Shutdown stops
// waiting for OnDecodeError, counts it (Abandoned), and reports nothing
// after it; the hook is the only goroutine left until it returns.
func TestShutdownAbandonsDropReport(t *testing.T) {
	m := newHeldDecodeErrors()
	f := droppingTarget(t, 2)
	c := dialT(t, f.addr(), WithMetrics(m))
	if _, err := c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); err != nil {
		t.Fatal(err)
	}
	<-m.entered
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := c.Shutdown(ctx)
	if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown = %v, want ErrClosed and DeadlineExceeded", err)
	}
	if n := c.Abandoned(); n != 1 {
		t.Fatalf("Abandoned = %d, want 1", n)
	}
	f.close()
	testenv.Abandoned(t, "client.(*heldDecodeErrors).OnDecodeError")
	close(m.release)
	testenv.NoGoroutine(t, "latest.(*Lane)")
	testenv.NoGoroutine(t, "client.(*Client).readLoop")
	if n := m.calls.Load(); n != 1 {
		t.Errorf("OnDecodeError called %d times, want 1: nothing after Shutdown", n)
	}
}
