// SPDX-License-Identifier: MIT

package scanner

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/server"
)

// blockingForwardClose is client RequestMetrics whose OnRequest for a
// Forward_Close, once armed, waits for release.
type blockingForwardClose struct {
	ethernetip.NopMetrics
	armed   atomic.Bool
	entered chan struct{}
	once    sync.Once
	release chan struct{}
	free    sync.Once
}

func newBlockingForwardClose(t *testing.T) *blockingForwardClose {
	m := &blockingForwardClose{entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(m.unblock)
	return m
}

func (m *blockingForwardClose) unblock() { m.free.Do(func() { close(m.release) }) }

func (m *blockingForwardClose) OnRequest(_ net.Addr, s cip.Service) {
	if m.armed.Load() && s == cip.ServiceForwardClose {
		m.once.Do(func() { close(m.entered) })
		<-m.release
	}
}
func (*blockingForwardClose) OnRequestDone(net.Addr, cip.Service, time.Duration, error) {}

// TestCloseRunsNoClientHookOnItsCaller (C7, C11): Scanner.Close and
// IO.Close send the Forward_Close on a goroutine of the connection's, not
// on their caller: while the client's RequestMetrics.OnRequest for it
// blocks, they return within WithCloseTimeout and count the call as
// abandoned until it returns.
func TestCloseRunsNoClientHookOnItsCaller(t *testing.T) {
	for _, scannerClose := range []bool{true, false} {
		t.Run(fmt.Sprintf("Scanner.Close %v", scannerClose), func(t *testing.T) {
			const bound = 100 * time.Millisecond
			a := startAdapter(t, "127.0.0.1:0")
			m := newBlockingForwardClose(t)
			c, err := client.Dial(ctxT(t), a.addr, client.WithMetrics(m))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			s := newScanner(t, c, WithCloseTimeout(bound))
			io, err := s.Open(ctxT(t), owner(5*time.Millisecond))
			if err != nil {
				t.Fatal(err)
			}
			m.armed.Store(true)
			done := make(chan error, 1)
			go func() {
				if scannerClose {
					done <- s.Close(context.Background())
				} else {
					done <- io.Close(context.Background())
				}
			}()
			select {
			case err = <-done:
			case <-time.After(3 * time.Second):
				m.unblock()
				t.Logf("returned once released: %v", <-done)
				t.Fatalf("Close has not returned after 3s while the client's OnRequest for the Forward_Close blocks (WithCloseTimeout %v)", bound)
			}
			select {
			case <-m.entered:
			default:
				t.Fatal("the Forward_Close's OnRequest was not called")
			}
			if !scannerClose && (err == nil || !strings.Contains(err.Error(), "Forward_Close")) {
				t.Errorf("IO.Close = %v, want the Forward_Close's bound", err)
			}
			if n, r := s.Abandoned(), s.AbandonedRunning(); n != 1 || r != 1 {
				t.Fatalf("Abandoned %d, AbandonedRunning %d; want 1 and 1: the blocked Forward_Close", n, r)
			}
			m.unblock()
			eventually(t, testenv.LeakWait, "AbandonedRunning 0", func() bool { return s.AbandonedRunning() == 0 })
		})
	}
}

// TestShutdownForwardClosesWithinOneBound (C11): Scanner.Shutdown with
// three connections whose target does not answer their Forward_Closes (its
// Authorizer holds the decision) returns within WithCloseTimeout in total:
// the Forward_Closes go out together, under one deadline, not one after
// the other each under the client's timeout.
func TestShutdownForwardClosesWithinOneBound(t *testing.T) {
	testenv.Undisturbed(t, 100*time.Millisecond, func(t *testenv.Attempt) {
		const bound = 100 * time.Millisecond
		var armed atomic.Bool
		release := make(chan struct{})
		var free sync.Once
		unblock := func() { free.Do(func() { close(release) }) }
		t.Cleanup(unblock)
		a := startAdapter(t, "127.0.0.1:0", server.WithAuthorizer(func(ctx context.Context, op server.Operation) error {
			if armed.Load() && op.Kind == server.OpForwardClose {
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			return nil
		}))
		c, err := client.Dial(ctxT(t), a.addr, client.WithTimeout(500*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		s := newScanner(t, c, WithCloseTimeout(bound))
		for i := range 3 {
			cfg := owner(5 * time.Millisecond)
			if i > 0 {
				cfg = IOConfig{OutputInstance: asmInputOnly, InputInstance: asmInput,
					InputSize: ioSize, RPI: 5 * time.Millisecond, TimeoutMultiplier: 4}
			}
			if _, err := s.Open(ctxT(t), cfg); err != nil {
				t.Fatalf("IO %d: %v", i, err)
			}
		}
		armed.Store(true)
		took := t.Timed()
		start := time.Now()
		err = s.Shutdown(context.Background())
		el := time.Since(start)
		took.End()
		unblock()
		if el > 400*time.Millisecond {
			took.Fatalf("Shutdown(context.Background()) with WithCloseTimeout %v and 3 unanswered Forward_Closes took %v (= %v)", bound, el, err)
		}
		eventually(t, testenv.LeakWait, "AbandonedRunning 0", func() bool { return s.AbandonedRunning() == 0 })
	})
}

// TestCloseDeliversWaitingInput (C6; Close is a bounded graceful drain and
// accounts for what it drops): an input that waits behind an OnInput call
// in progress when Close begins is delivered within the bound; past the
// bound it is counted (Discarded), never delivered.
func TestCloseDeliversWaitingInput(t *testing.T) {
	for _, inTime := range []bool{true, false} {
		t.Run(fmt.Sprintf("returns in time %v", inTime), func(t *testing.T) {
			bound := 2 * time.Second
			if !inTime {
				bound = 100 * time.Millisecond
			}
			a := startAdapter(t, "127.0.0.1:0")
			s := newScanner(t, dial(t, a.addr), WithCloseTimeout(bound))
			entered, release := make(chan struct{}), make(chan struct{})
			var free sync.Once
			unblock := func() { free.Do(func() { close(release) }) }
			t.Cleanup(unblock)
			var calls atomic.Int32
			cfg := owner(time.Second)
			cfg.OnInput = func([]byte, bool, uint64) {
				if calls.Add(1) == 1 {
					close(entered)
					<-release
				}
			}
			io, err := s.Open(ctxT(t), cfg)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-entered:
			case <-time.After(testenv.LeakWait):
				t.Fatal("OnInput not called")
			}
			io.input(make([]byte, ioSize), true) // waits behind the call
			if inTime {
				time.AfterFunc(bound/20, unblock)
			}
			_ = s.Close(context.Background())
			want, discarded := int32(2), uint64(0)
			if !inTime {
				want, discarded = 1, 1
				if n := s.Abandoned(); n != 1 {
					t.Errorf("Abandoned %d, want 1", n)
				}
				unblock()
			}
			eventually(t, testenv.LeakWait, "AbandonedRunning 0", func() bool { return s.AbandonedRunning() == 0 })
			if n, d := calls.Load(), io.Discarded(); n != want || d != discarded {
				t.Fatalf("OnInput called %d times, %d inputs discarded; want %d and %d", n, d, want, discarded)
			}
			io.input(make([]byte, ioSize), true) // after Close: counted
			if d := io.Discarded(); d != discarded+1 {
				t.Fatalf("an input after Close: %d discarded, want %d", d, discarded+1)
			}
		})
	}
}

// TestOnInputReportsMissed (C5): the inputs that a later one replaced
// before OnInput was called with them are reported to the next call
// (missed), and add up to IO.Superseded.
func TestOnInputReportsMissed(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr))
	entered, release := make(chan struct{}), make(chan struct{})
	var free sync.Once
	t.Cleanup(func() { free.Do(func() { close(release) }) })
	var mu sync.Mutex
	var missed []uint64
	second := make(chan struct{})
	cfg := owner(time.Second)
	cfg.OnInput = func(_ []byte, _ bool, m uint64) {
		mu.Lock()
		missed = append(missed, m)
		n := len(missed)
		mu.Unlock()
		switch n {
		case 1:
			close(entered)
			<-release
		case 2:
			close(second)
		}
	}
	io, err := s.Open(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("OnInput not called")
	}
	for range 3 {
		io.input(make([]byte, ioSize), true)
	}
	free.Do(func() { close(release) })
	select {
	case <-second:
	case <-time.After(testenv.LeakWait):
		t.Fatal("OnInput not called again")
	}
	if err := io.Close(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if missed[0] != 0 || missed[1] < 2 {
		t.Fatalf("missed %v: want 0 for the first call and at least 2 (3 inputs while it ran) for the second", missed)
	}
	var sum uint64
	for _, m := range missed {
		sum += m
	}
	if sup := io.Superseded(); sum != sup || io.Discarded() != 0 {
		t.Fatalf("missed %v add up to %d; Superseded %d, Discarded %d", missed, sum, sup, io.Discarded())
	}
}

// TestClosedReopenOpensNothing (C6, L7): a reopen attempt that Close
// abandoned inside the client's Forward_Open opens no I/O connection once
// it returns, and neither does one that sees Close begin before it opened
// the I/O connection: it closes the target's connection again
// (Forward_Close) and ends, inside the accounting.
func TestClosedReopenOpensNothing(t *testing.T) {
	for _, abandoned := range []bool{true, false} {
		t.Run(fmt.Sprintf("abandoned %v", abandoned), func(t *testing.T) { closedReopen(t, abandoned) })
	}
}

func closedReopen(t *testing.T, abandoned bool) {
	var armed atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	var once, free sync.Once
	unblock := func() { free.Do(func() { close(release) }) }
	f := newFakeTarget(t, func(fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item) {
		if armed.Load() {
			once.Do(func() { close(entered) })
			if abandoned {
				<-release
			}
		}
		return okReply(fo), nil
	})
	t.Cleanup(unblock)
	s := newScanner(t, dial(t, f.ln.Addr().String()), WithCloseTimeout(100*time.Millisecond))
	cfg := owner(5 * time.Millisecond)
	cfg.TimeoutMultiplier = 0
	cfg.Reconnect = &Reconnect{MinDelay: 5 * time.Millisecond, MaxDelay: 5 * time.Millisecond}
	var opened atomic.Int32
	var current atomic.Pointer[IO]
	closed := make(chan error, 1)
	saved := remoteAddr
	remoteAddr = func(c *client.Client) net.Addr {
		opened.Add(1)
		if io := current.Load(); !abandoned && armed.Load() && io != nil && !io.isClosed() {
			// Close begins between the Forward_Open reply and the I/O
			// connection.
			go func() { closed <- io.Close(context.Background()) }()
			for !io.isClosed() {
				time.Sleep(time.Millisecond)
			}
		}
		return saved(c)
	}
	t.Cleanup(func() { remoteAddr = saved })
	io, err := s.Open(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	current.Store(io)
	// The fake target sends no input: the connection times out, and the
	// reopen attempt sends a Forward_Open.
	armed.Store(true)
	select {
	case <-entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("no reopen attempt")
	}
	closes := f.closes.Load()
	if abandoned {
		before := opened.Load()
		go func() { closed <- io.Close(context.Background()) }()
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		if n := s.Abandoned(); n != 1 {
			t.Fatalf("Abandoned %d, want 1: the reopen attempt", n)
		}
		unblock()
		eventually(t, testenv.LeakWait, "AbandonedRunning 0", func() bool { return s.AbandonedRunning() == 0 })
		if n := opened.Load() - before; n != 0 {
			t.Fatalf("the abandoned attempt went on to open the I/O connection after Close (%d)", n)
		}
	} else {
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
		if n := s.Abandoned(); n != 0 {
			t.Fatalf("Abandoned %d", n)
		}
	}
	eventually(t, testenv.LeakWait, "the Forward_Close of the attempt's connection", func() bool { return f.closes.Load() > closes })
	if n := s.Endpoint().Connections(); n != 0 {
		t.Fatalf("%d connections on the endpoint after Close", n)
	}
	if st := io.State(); st != ethernetip.StateDisconnected {
		t.Fatalf("state %v after Close", st)
	}
}
