// SPDX-License-Identifier: MIT

package scanner

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// armedDialer dials at once until it is armed; armed, it signals entered
// and dials only once release is closed, whatever its context says.
type armedDialer struct {
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newArmedDialer() *armedDialer {
	return &armedDialer{entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (d *armedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.armed.Load() {
		select {
		case d.entered <- struct{}{}:
		default:
		}
		<-d.release
		ctx = context.Background()
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

// goroutinesIn returns the number of goroutines with every one of frames
// in their stack.
func goroutinesIn(frames ...string) int {
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]
	n := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		all := true
		for _, f := range frames {
			all = all && strings.Contains(g, f)
		}
		if all {
			n++
		}
	}
	return n
}

func (d *armedDialer) unblock() { d.once.Do(func() { close(d.release) }) }

// armedHook holds the Forward_Open of a reopening, once armed.
type armedHook struct {
	ethernetip.NopMetrics
	d *armedDialer
}

func (h armedHook) OnRequestDone(net.Addr, cip.Service, time.Duration, error) {}
func (h armedHook) OnRequest(_ net.Addr, s cip.Service) {
	if s == cip.ServiceForwardOpen && h.d.armed.Load() {
		select {
		case h.d.entered <- struct{}{}:
		default:
		}
		<-h.d.release
	}
}

// TestCloseLeavesADialerToTheClient (C11): a Dialer that ignores its
// context holds a reopening no longer than the client waits for it. The
// client counts it, and closes what it returns later.
func TestCloseLeavesADialerToTheClient(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	d := newArmedDialer()
	defer d.unblock()
	c, err := client.New(a.addr, client.WithDialer(d))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx := ctxT(t)
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	s := newScanner(t, c)
	cfg := expiring(5 * time.Millisecond)
	cfg.Reconnect = &Reconnect{MinDelay: time.Millisecond, MaxDelay: time.Millisecond}
	io, err := s.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	d.armed.Store(true)
	a.stop(t)
	<-d.entered
	start := time.Now()
	if err := io.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > implicit.DefaultCloseTimeout/2 {
		t.Errorf("Close returned after %v", el)
	}
	if s.Abandoned() != 0 || c.Abandoned() != 1 {
		t.Errorf("Abandoned: scanner %d, client %d, want 0 and 1", s.Abandoned(), c.Abandoned())
	}
	d.unblock()
	testenv.NoGoroutine(t, "scanner.(*armedDialer).DialContext")
}

// TestCloseAbandonsReopen (C11, C7): past WithCloseTimeout, Scanner.Close,
// Scanner.Shutdown and IO.Close return while a reopen attempt is held by
// a hook of the client's: the attempt is counted (Abandoned), its goroutine
// in the hook is the only one left, and once the hook returns
// what the attempt opens is closed again (Forward_Close) and no goroutine
// is left.
func TestCloseAbandonsReopen(t *testing.T) {
	const bound = 200 * time.Millisecond
	for _, tc := range []struct {
		name  string
		close func(s *Scanner, io *IO) error
	}{
		{"Scanner.Close", func(s *Scanner, _ *IO) error { return s.Close(context.Background()) }},
		{"IO.Close", func(_ *Scanner, io *IO) error { return io.Close(context.Background()) }},
		{"Scanner.Shutdown", func(s *Scanner, _ *IO) error {
			ctx, cancel := context.WithTimeout(context.Background(), bound)
			defer cancel()
			err := s.Shutdown(ctx)
			if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Shutdown = %v, want ErrClosed and DeadlineExceeded", err)
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := startAdapter(t, "127.0.0.1:0")
			addr := a.addr
			d := newArmedDialer()
			defer d.unblock()
			c, err := client.New(addr, client.WithAutoReconnect(), client.WithMetrics(armedHook{d: d}))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			ctx := ctxT(t)
			if err := c.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			// A shared endpoint stays open: what the abandoned attempt
			// opens must be closed by the attempt.
			ep, err := implicit.Listen("127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ep.Close() }()
			s := newScanner(t, c, WithEndpoint(ep), WithCloseTimeout(bound))
			cfg := expiring(5 * time.Millisecond)
			cfg.Reconnect = &Reconnect{MinDelay: time.Millisecond, MaxDelay: time.Millisecond}
			io, err := s.Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			d.armed.Store(true)
			a.stop(t)
			b := startAdapter(t, addr)
			select {
			case <-d.entered:
			case <-time.After(testenv.LeakWait):
				t.Fatal("no reopen attempt sends a Forward_Open")
			}
			start := time.Now()
			if err := tc.close(s, io); err != nil {
				t.Fatal(err)
			}
			if el := time.Since(start); el < bound || el > bound+testenv.LeakWait/2 {
				t.Errorf("Close returned after %v, bound %v", el, bound)
			}
			if n := s.Abandoned(); n != 1 {
				t.Errorf("Abandoned = %d, want 1", n)
			}
			// The attempt's goroutine is left, in the hook.
			if n := goroutinesIn("scanner.armedHook.OnRequest"); n != 1 {
				t.Errorf("%d goroutines in the hook, want 1", n)
			}
			d.unblock()
			testenv.NoGoroutine(t, "scanner.(*IO).reopen")
			// The connection the abandoned attempt opened is closed at the
			// target.
			eventually(t, 5*time.Second, "no connection at the target", func() bool { return len(b.srv.Connections()) == 0 })
			if n := ep.Connections(); n != 0 {
				t.Errorf("%d connections left on the endpoint", n)
			}
		})
	}
}

// TestCloseAbandonsOwnEndpointCallback (C11): the scanner's own endpoint
// is closed within WithCloseTimeout too: past the bound, Scanner.Close
// returns while application code of a connection the application opened
// on it (Scanner.Endpoint) blocks, which is counted (Abandoned) and the
// only goroutine left; a later Shutdown does nothing.
func TestCloseAbandonsOwnEndpointCallback(t *testing.T) {
	const bound = 200 * time.Millisecond
	c, err := client.New("127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	s := newScanner(t, c, WithCloseTimeout(bound))
	entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	if _, err := s.Endpoint().Open(implicit.Config{Class: 1, ConsumedID: 0x40, Timeout: 10 * time.Millisecond, ConsumeSize: 1,
		OnTimeout: func() {
			close(entered)
			<-release
			close(returned)
		}}); err != nil {
		t.Fatal(err)
	}
	<-entered
	start := time.Now()
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el < bound || el > bound+testenv.LeakWait/2 {
		t.Errorf("Close returned after %v, bound %v", el, bound)
	}
	if n := s.Abandoned(); n != 1 {
		t.Errorf("Abandoned = %d, want 1", n)
	}
	if err := s.Shutdown(context.Background()); err != nil {
		t.Errorf("Shutdown after Close = %v", err)
	}
	testenv.Abandoned(t, "scanner.TestCloseAbandonsOwnEndpointCallback")
	unblock()
	<-returned
	testenv.NoGoroutine(t, "implicit.(*Connection).run")
}
