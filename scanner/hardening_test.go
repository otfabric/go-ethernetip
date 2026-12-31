// SPDX-License-Identifier: MIT

package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
)

// slowOpened holds the log entry "I/O connection opened" up until the
// connection timed out: the application's logger may take that long, and a
// process may stand still there.
type slowOpened struct{ timedOut chan struct{} }

func (slowOpened) Debugf(string, ...any) {}
func (l slowOpened) Infof(f string, a ...any) {
	if strings.Contains(fmt.Sprintf(f, a...), "connection opened") {
		<-l.timedOut
		time.Sleep(20 * time.Millisecond)
	}
}
func (slowOpened) Warnf(string, ...any)  {}
func (slowOpened) Errorf(string, ...any) {}

// A connection that ended before Open could report it is an error, and is
// never reported as connected afterwards.
func TestOpenOfAConnectionThatEnded(t *testing.T) {
	f := newFakeTarget(t, func(fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item) { return okReply(fo), nil })
	over := make(chan struct{})
	s := newScanner(t, dial(t, f.ln.Addr().String()), WithLogger(slowOpened{over}))
	st := &stateRec{}
	cfg := owner(5 * time.Millisecond)
	cfg.TimeoutMultiplier = 0
	cfg.OnState = func(state ethernetip.State, err error) {
		st.on(state, err)
		if state == ethernetip.StateTimedOut {
			close(over)
		}
	}
	io, err := s.Open(ctxT(t), cfg)
	if !errors.Is(err, ethernetip.ErrTimeout) || io != nil {
		t.Fatalf("Open = %v, %v, want the timeout", io, err)
	}
	if n := st.count(ethernetip.StateConnected); n != 0 {
		t.Errorf("reported as connected after it ended: %v", st.get())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ios) != 0 {
		t.Error("the ended connection is still listed")
	}
}

// The same between the reopening of a connection and its report: a second
// reopening follows, and the first does not report the connection.
func TestReopenedConnectionThatTimedOut(t *testing.T) {
	f := newFakeTarget(t, func(fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item) { return okReply(fo), nil })
	s := newScanner(t, dial(t, f.ln.Addr().String()))
	io, err := s.Open(ctxT(t), owner(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	io.setState(ethernetip.StateTimedOut, ethernetip.ErrTimeout)
	if open, _ := io.connected(); !open || io.State() != ethernetip.StateTimedOut || io.Err() == nil {
		t.Errorf("after a timeout: open %v, state %v, error %v", open, io.State(), io.Err())
	}
}

// An OnInput call that takes the whole bound of Close costs no other
// connection its Forward_Close.
func TestCloseSendsEveryForwardClose(t *testing.T) {
	for range 6 {
		a := startAdapter(t, "127.0.0.1:0")
		s := newScanner(t, dial(t, a.addr), WithCloseTimeout(300*time.Millisecond))
		release, in := make(chan struct{}), make(chan struct{}, 1)
		blocked := owner(10 * time.Millisecond)
		blocked.OnInput = func([]byte, bool, uint64) {
			select {
			case in <- struct{}{}:
			default:
			}
			<-release
		}
		if _, err := s.Open(ctxT(t), blocked); err != nil {
			t.Fatal(err)
		}
		other := owner(10 * time.Millisecond)
		other.OutputInstance, other.OutputSize, other.ConfigInstance = asmInputOnly, 0, 0
		if _, err := s.Open(ctxT(t), other); err != nil {
			t.Fatal(err)
		}
		<-in
		_ = s.Close(context.Background())
		if left := a.srv.Connections(); len(left) > 0 {
			t.Errorf("the target still holds %d connection(s)", len(left))
		}
		close(release)
	}
}

type dialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

// Close does not wait for a silent target that a reopening is dialing.
func TestCloseDuringAReopeningToASilentTarget(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	var dead atomic.Bool
	dialing := make(chan struct{}, 100)
	c, err := client.Dial(ctxT(t), a.addr, client.WithDialer(dialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dead.Load() {
			dialing <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	s := newScanner(t, c)
	cfg := owner(5 * time.Millisecond)
	cfg.TimeoutMultiplier = 1
	cfg.Reconnect = &Reconnect{MinDelay: time.Millisecond}
	io, err := s.Open(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	dead.Store(true)
	_ = a.srv.Close()
	<-dialing
	start := time.Now()
	_ = io.Close(context.Background())
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Errorf("Close took %v", d)
	}
}

// A closed client opens nothing any more: the reopening ends.
func TestReopenEndsOnAClosedClient(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	c := dial(t, a.addr)
	s := newScanner(t, c)
	cfg := owner(5 * time.Millisecond)
	cfg.TimeoutMultiplier = 1
	cfg.Reconnect = &Reconnect{MinDelay: time.Millisecond, MaxDelay: 5 * time.Millisecond}
	io, err := s.Open(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	_ = a.srv.Close()
	select {
	case <-io.Done():
		if !errors.Is(io.Err(), ethernetip.ErrClosed) {
			t.Errorf("Err = %v, want ErrClosed", io.Err())
		}
	case <-time.After(10 * time.Second):
		t.Error("still reopening on a closed client")
	}
}

// A connection closed from its own callback is not kept for ever.
func TestAbandonedAccountsAreLetGo(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr))
	const n = 20
	for range n {
		ready, done := make(chan struct{}), make(chan struct{})
		var io *IO
		var once atomic.Bool
		cfg := owner(2 * time.Millisecond)
		cfg.OnInput = func([]byte, bool, uint64) {
			<-ready
			if once.CompareAndSwap(false, true) {
				_ = io.Close(context.Background())
				close(done)
			}
		}
		var err error
		if io, err = s.Open(ctxT(t), cfg); err != nil {
			t.Fatal(err)
		}
		close(ready)
		<-done
		eventually(t, 5*time.Second, "the callback's end", func() bool { return io.wg.AbandonedRunning() == 0 })
	}
	s.amu.Lock()
	defer s.amu.Unlock()
	if k := len(s.accounts); k > 1 {
		t.Errorf("%d of %d closed connections kept", k, n)
	}
}

// The configuration is copied: a reopening sends what Open was called with.
func TestOpenCopiesItsConfiguration(t *testing.T) {
	cfg := owner(time.Second)
	cfg.ConfigData, cfg.Output = []byte{0xAA, 1}, []byte{2}
	cfg.Key, cfg.Reconnect = &cip.KeySegment{VendorID: 3}, &Reconnect{MaxAttempts: 4}
	format := implicit.Format(5)
	cfg.OutputFormat = &format
	got := cfg.clone()
	cfg.ConfigData[0], cfg.Output[0], cfg.Key.VendorID, cfg.Reconnect.MaxAttempts, format = 0, 0, 0, 0, 0
	if got.ConfigData[0] != 0xAA || got.Output[0] != 2 || got.Key.VendorID != 3 || got.Reconnect.MaxAttempts != 4 || *got.OutputFormat != 5 {
		t.Errorf("the copy changed with the caller's: %+v", got)
	}

	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr))
	st := &stateRec{}
	cfg = owner(5 * time.Millisecond)
	cfg.TimeoutMultiplier = 1
	cfg.ConfigData = make([]byte, configSize)
	cfg.ConfigData[0] = 0xAA
	cfg.Reconnect = &Reconnect{MinDelay: time.Millisecond, MaxDelay: 20 * time.Millisecond}
	cfg.OnState = st.on
	if _, err := s.Open(ctxT(t), cfg); err != nil {
		t.Fatal(err)
	}
	cfg.ConfigData[0] = 0x55
	a.stop(t)
	b := startAdapter(t, a.addr)
	eventually(t, 10*time.Second, "reopened", func() bool { return st.count(ethernetip.StateConnected) >= 2 })
	if d := b.config.Data(); d[0] != 0xAA {
		t.Errorf("configuration of the reopening: % X", d)
	}
}
