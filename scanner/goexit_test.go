// SPDX-License-Identifier: MIT

package scanner

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/encap"
)

// Application code that ends the library goroutine it is called on with
// runtime.Goexit: the scanner goes on without the work that goroutine had
// in hand.

// TestOnInputExits: the next input reaches OnInput.
func TestOnInputExits(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr))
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
	ctx := ctxT(t)
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-again:
	case <-time.After(5 * time.Second):
		t.Fatal("OnInput not called after the call that ended its goroutine")
	}
	if st := io.State(); st != ethernetip.StateConnected {
		t.Errorf("state %v", st)
	}
	if err := io.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestOnStateExitsAtOpen: OnState ends the goroutine of Open when the
// connection is connected: the connection belongs to the scanner, whose
// Close closes it at the target.
func TestOnStateExitsAtOpen(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr))
	cfg := owner(5 * time.Millisecond)
	cfg.OnState = func(st ethernetip.State, _ error) {
		if st == ethernetip.StateConnected {
			runtime.Goexit()
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = s.Open(ctxT(t), cfg)
	}()
	<-done
	if n := len(a.srv.Connections()); n != 1 {
		t.Fatalf("%d connections at the target", n)
	}
	if err := s.Shutdown(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, "closed at the target", func() bool { return len(a.srv.Connections()) == 0 })
}

// TestOnStateExitsAtTimeout: OnState ends the goroutine that reports the
// timeout: without Reconnect the connection ends (Done), with it the
// scanner reconnects.
func TestOnStateExitsAtTimeout(t *testing.T) {
	f := newFakeTarget(t, func(fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item) {
		return okReply(fo), []encap.Item{{Type: encap.ItemSockaddrOT, Data: encap.SockaddrOf(netip.MustParseAddrPort("127.0.0.1:9")).Encode()}}
	})
	s := newScanner(t, dial(t, f.ln.Addr().String()))
	ctx := ctxT(t)
	cfg := expiring(5 * time.Millisecond)
	cfg.OnState = func(st ethernetip.State, _ error) {
		if st == ethernetip.StateTimedOut {
			runtime.Goexit()
		}
	}
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-io.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done not closed after the timeout")
	}
	if !errors.Is(io.Err(), ethernetip.ErrTimeout) {
		t.Errorf("Err = %v", io.Err())
	}
	if err := io.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestOnStateExitsWhileReconnecting: OnState ends the goroutines of the
// timeout and of a reconnect attempt: the scanner reconnects once the
// target is back.
func TestOnStateExitsWhileReconnecting(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	addr := a.addr
	s := newScanner(t, dial(t, addr))
	ctx := ctxT(t)
	st := &stateRec{}
	var exits atomic.Int32
	var armed atomic.Bool
	cfg := expiring(5 * time.Millisecond)
	cfg.Reconnect = &Reconnect{MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond}
	cfg.OnState = func(s ethernetip.State, err error) {
		st.on(s, err)
		// The timeout, then the first and the third attempt.
		if armed.Load() && (s == ethernetip.StateTimedOut || s == ethernetip.StateConnecting) {
			if n := exits.Add(1); n == 1 || n == 2 || n == 4 {
				runtime.Goexit()
			}
		}
	}
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	armed.Store(true)
	a.stop(t)
	eventually(t, 10*time.Second, "reconnect attempts", func() bool { return exits.Load() >= 5 })
	b := startAdapter(t, addr)
	eventually(t, 10*time.Second, "reconnected", func() bool { return io.State() == ethernetip.StateConnected })
	if len(b.srv.Connections()) != 1 {
		t.Errorf("target connections %d", len(b.srv.Connections()))
	}
	if err := io.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, "closed at the target", func() bool { return len(b.srv.Connections()) == 0 })
}

// TestOnStateExitsAtReconnected: OnState ends the goroutine that reports
// the reconnected connection: it stays connected and closes.
func TestOnStateExitsAtReconnected(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	addr := a.addr
	s := newScanner(t, dial(t, addr))
	ctx := ctxT(t)
	var armed, exited atomic.Bool
	cfg := expiring(5 * time.Millisecond)
	cfg.Reconnect = &Reconnect{MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond}
	cfg.OnState = func(s ethernetip.State, _ error) {
		if armed.Load() && s == ethernetip.StateConnected && exited.CompareAndSwap(false, true) {
			runtime.Goexit()
		}
	}
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	armed.Store(true)
	a.stop(t)
	eventually(t, 10*time.Second, "timed out", func() bool { return io.State() != ethernetip.StateConnected })
	b := startAdapter(t, addr)
	eventually(t, 10*time.Second, "reconnected", func() bool { return exited.Load() && io.State() == ethernetip.StateConnected })
	if err := io.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, "closed at the target", func() bool { return len(b.srv.Connections()) == 0 })
}

// blockingRequests is client RequestMetrics whose OnRequest for a
// Forward_Close, once armed, waits for release and ends its goroutine.
type blockingRequests struct {
	ethernetip.NopMetrics
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (m *blockingRequests) OnRequest(_ net.Addr, svc cip.Service) {
	if svc == cip.ServiceForwardClose && m.armed.CompareAndSwap(true, false) {
		close(m.entered)
		<-m.release
		runtime.Goexit()
	}
}
func (*blockingRequests) OnRequestDone(net.Addr, cip.Service, time.Duration, error) {}

// TestReopenExitsWhileClosing: application code called by a reconnect
// attempt ends its goroutine while the connection is closed: Close
// returns, and no attempt follows.
func TestReopenExitsWhileClosing(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	m := &blockingRequests{entered: make(chan struct{}), release: make(chan struct{})}
	dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := client.Dial(dctx, a.addr, client.WithMetrics(m))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	s := newScanner(t, c)
	ctx := ctxT(t)
	st := &stateRec{}
	cfg := expiring(5 * time.Millisecond)
	cfg.Reconnect = &Reconnect{MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond}
	cfg.OnState = st.on
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	m.armed.Store(true)
	// The adapter stops producing: the connection times out, and the
	// reconnect attempt first closes the old connection.
	for _, cn := range a.srv.Connections() {
		a.srv.CloseConnection(cn.OTConnID)
	}
	<-m.entered
	closed := make(chan error, 1)
	go func() { closed <- io.Shutdown(ctx) }()
	eventually(t, 5*time.Second, "Close started", func() bool {
		io.mu.Lock()
		defer io.mu.Unlock()
		return io.closed
	})
	close(m.release)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
	if n := st.count(ethernetip.StateConnecting); n != 1 {
		t.Errorf("%d attempts reported", n)
	}
}
