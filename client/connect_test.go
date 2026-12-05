// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/encap"
)

// heldDialer dials the target once release is closed, whatever its
// context says; fail makes the dial fail then.
type heldDialer struct {
	entered chan struct{}
	release chan struct{}
	fail    error
}

func newHeldDialer() *heldDialer {
	return &heldDialer{entered: make(chan struct{}, 16), release: make(chan struct{})}
}

func (d *heldDialer) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	d.entered <- struct{}{}
	<-d.release
	if d.fail != nil {
		return nil, d.fail
	}
	return (&net.Dialer{}).Dial(network, addr)
}

// stateLog records the states the state handler saw.
type stateLog struct {
	mu     sync.Mutex
	states []ethernetip.State
}

func (l *stateLog) add(s ethernetip.State) {
	l.mu.Lock()
	l.states = append(l.states, s)
	l.mu.Unlock()
}

func (l *stateLog) get() []ethernetip.State {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]ethernetip.State(nil), l.states...)
}

func sameStates(a, b []ethernetip.State) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestConnectWaitersBounded (C1, C3): a Dialer that ignores its context
// holds only its own attempt; another Connect, and a request reconnecting
// with WithAutoReconnect, return within their own context.
func TestConnectWaitersBounded(t *testing.T) {
	_, addr := startServer(t)
	d := newHeldDialer()
	c, err := New(addr, WithDialer(d), WithAutoReconnect(), WithTimeout(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	first := make(chan error, 1)
	go func() { first <- c.Connect(context.Background()) }()
	<-d.entered

	for name, call := range map[string]func(context.Context) error{
		"Connect": c.Connect,
		"request": func(ctx context.Context) error { _, err := c.Identity(ctx); return err },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		start := time.Now()
		err := call(ctx)
		cancel()
		if !errors.Is(err, ethernetip.ErrConnectFailed) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s while an attempt is held: %v, want ErrConnectFailed and DeadlineExceeded", name, err)
		}
		if el := time.Since(start); el > 2*time.Second {
			t.Errorf("%s returned after %v, not within its context", name, el)
		}
	}

	// A waiter with time to spare gets the attempt's result.
	waiter := make(chan error, 1)
	go func() { waiter <- c.Connect(ctxT(t)) }()
	time.Sleep(20 * time.Millisecond)
	select {
	case err := <-waiter:
		t.Fatalf("waiter returned %v before the attempt ended", err)
	default:
	}
	close(d.release)
	if err := <-first; err != nil {
		t.Fatalf("held attempt: %v", err)
	}
	if err := <-waiter; err != nil {
		t.Fatalf("waiter: %v", err)
	}
	if n := len(d.entered); n != 0 {
		t.Errorf("%d more dials: Connect is not single-flight", n)
	}
	if _, err := c.Identity(ctxT(t)); err != nil {
		t.Fatal(err)
	}
}

// TestConnectWaiterGetsFailure: a waiter returns the error of the attempt
// it waited for, without dialing itself.
func TestConnectWaiterGetsFailure(t *testing.T) {
	d := newHeldDialer()
	d.fail = errors.New("dial refused by test")
	c, err := New("127.0.0.1:1", WithDialer(d))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	first := make(chan error, 1)
	go func() { first <- c.Connect(ctxT(t)) }()
	<-d.entered
	waiter := make(chan error, 1)
	go func() { waiter <- c.Connect(ctxT(t)) }()
	time.Sleep(20 * time.Millisecond)
	close(d.release)
	for _, ch := range []chan error{first, waiter} {
		if err := <-ch; !errors.Is(err, ethernetip.ErrConnectFailed) || !errors.Is(err, d.fail) {
			t.Fatalf("Connect: %v, want the dial's error", err)
		}
	}
	if n := len(d.entered); n > 1 {
		t.Errorf("%d more dials", n)
	}
}

// TestStateHandlerCallsConnect (C2): a state handler that calls Connect, at
// every state, returns; the client ends connected.
func TestStateHandlerCallsConnect(t *testing.T) {
	_, addr := startServer(t)
	var c *Client
	errs := make(chan error, 8)
	log := &stateLog{}
	c, err := New(addr, WithTimeout(time.Minute), WithStateHandler(func(s ethernetip.State, _ error) {
		log.add(s)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.Connect(ctx); err != nil && !errors.Is(err, ethernetip.ErrClosed) {
			errs <- err
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	done := make(chan error, 1)
	go func() { done <- c.Connect(ctxT(t)) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Connect called from the state handler deadlocked")
	}
	// The state handler runs on a goroutine of the client's, maybe after
	// Connect returned.
	want := []ethernetip.State{ethernetip.StateConnecting, ethernetip.StateConnected}
	eventually(t, 5*time.Second, "the states reported", func() bool { return len(log.get()) == len(want) })
	close(errs)
	for err := range errs {
		t.Errorf("Connect from the state handler: %v", err)
	}
	if got := log.get(); !sameStates(got, want) {
		t.Errorf("states %v, want %v", got, want)
	}
	if c.State() != ethernetip.StateConnected {
		t.Errorf("state %v", c.State())
	}
}

// TestStateHandlerRequestAtConnected (C3): a request sent from the state
// handler at StateConnected is answered: the session's reader runs.
func TestStateHandlerRequestAtConnected(t *testing.T) {
	_, addr := startServer(t)
	var c *Client
	got := make(chan error, 1)
	c, err := New(addr, WithTimeout(2*time.Second), WithStateHandler(func(s ethernetip.State, _ error) {
		if s == ethernetip.StateConnected {
			_, err := c.Identity(context.Background())
			got <- err
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Connect(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Fatalf("request from the state handler: %v", err)
	}
}

// TestStateOrderAtImmediateLoss (C8): a session lost at once is reported
// after StateConnected, never before it.
func TestStateOrderAtImmediateLoss(t *testing.T) {
	f := newRawTarget(t, func(p *peer, pkt encap.Packet) {
		if pkt.Command == encap.CommandRegisterSession {
			h := pkt.Header
			h.Session = fakeSession
			p.send(t, encap.Packet{Header: h, Data: pkt.Data})
			_ = p.conn.Close()
		}
	})
	want := []ethernetip.State{ethernetip.StateConnecting, ethernetip.StateConnected, ethernetip.StateDisconnected}
	for i := 0; i < 20; i++ {
		log := &stateLog{}
		c, err := New(f.addr(), WithStateHandler(func(s ethernetip.State, _ error) {
			log.add(s)
			if s == ethernetip.StateConnected {
				// Leave the reader time to notice the loss meanwhile.
				time.Sleep(5 * time.Millisecond)
			}
		}))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Connect(ctxT(t)); err != nil {
			t.Fatal(err)
		}
		eventually(t, 5*time.Second, "the loss reported", func() bool { return len(log.get()) == len(want) })
		if got := log.get(); !sameStates(got, want) {
			t.Fatalf("states %v, want %v", got, want)
		}
		_ = c.Close()
	}
}

// TestCloseDuringConnect: Close while an attempt is in progress cancels it
// and returns within its bound; the attempt fails with ErrClosed, the
// Dialer that ignores the cancellation is abandoned and counted, and the
// state handler sees StateConnecting, then StateDisconnected.
func TestCloseDuringConnect(t *testing.T) {
	for _, fail := range []bool{false, true} {
		_, addr := startServer(t)
		d := newHeldDialer()
		if fail {
			d.fail = errors.New("dial refused by test")
		}
		log := &stateLog{}
		c, err := New(addr, WithDialer(d), WithCloseTimeout(time.Second), WithStateHandler(func(s ethernetip.State, _ error) { log.add(s) }))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- c.Connect(ctxT(t)) }()
		<-d.entered
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if s := c.State(); s != ethernetip.StateDisconnected {
			t.Errorf("state after Close: %v", s)
		}
		// Connect waits for the Dialer, which ignores the cancellation,
		// no longer than its context and the grace.
		err = <-done
		if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, ethernetip.ErrTimeout) {
			t.Errorf("Connect: %v, want ErrClosed and ErrTimeout", err)
		}
		if n := c.Abandoned(); n != 1 {
			t.Errorf("Abandoned = %d, want 1: the Dialer", n)
		}
		close(d.release)
		eventually(t, 5*time.Second, "the Dialer returned", func() bool { return c.AbandonedRunning() == 0 })
		if got, want := log.get(), []ethernetip.State{ethernetip.StateConnecting, ethernetip.StateDisconnected}; !sameStates(got, want) {
			t.Errorf("states %v, want %v", got, want)
		}
		if s := c.State(); s != ethernetip.StateDisconnected {
			t.Errorf("state: %v", s)
		}
	}
}
