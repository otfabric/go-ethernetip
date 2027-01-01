// SPDX-License-Identifier: MIT

package e2e

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/scanner"
	"github.com/otfabric/go-ethernetip/server"
)

// The contract of Close and Shutdown (ADR 0004, API.md "Lifecycle"), the same
// for every type that has them. The tests of each package hold what is special
// to its type.

// closer is what every type with a lifecycle has.
type closer interface {
	io.Closer
	Shutdown(ctx context.Context) error
}

var (
	_ closer = (*client.Client)(nil)
	_ closer = (*client.Conn)(nil)
	_ closer = (*server.Server)(nil)
	_ closer = (*scanner.Scanner)(nil)
	_ closer = (*scanner.IO)(nil)
	_ closer = (*implicit.Endpoint)(nil)
	_ closer = (*implicit.Connection)(nil)
)

// subject is an open object of one of the types.
type subject struct {
	closer
	use       func() error  // a new use
	abandoned func() uint64 // nil: no goroutines to abandon
}

// callbackBound is the close timeout of the subjects.
const callbackBound = 300 * time.Millisecond

// subjects open one object of each type. in is application code that the
// object's own goroutine runs until it returns, called once the object is made
// (nil: none is wanted); entered is closed when it runs.
var subjects = map[string]func(t *testing.T, in func()) (s subject, entered <-chan struct{}){
	"client.Client": func(t *testing.T, in func()) (subject, <-chan struct{}) {
		a := startAdapter(t)
		h := newHeld(in)
		c, err := client.New(a.addr, client.WithCloseTimeout(callbackBound), client.WithStateHandler(func(st ethernetip.State, _ error) {
			if st == ethernetip.StateConnected {
				h.run()
			}
		}))
		must(t, err)
		h.ready()
		must(t, c.Connect(ctxT(t)))
		return subject{c, func() error { _, err := c.Identity(ctxT(t)); return err }, c.Abandoned}, h.entered
	},
	"client.Conn": func(t *testing.T, _ func()) (subject, <-chan struct{}) {
		cn, err := dial(t, startAdapter(t).addr, client.WithCloseTimeout(callbackBound)).OpenConnection(ctxT(t), client.ConnectionOptions{})
		must(t, err)
		return subject{cn, func() error { _, err := cn.Identity(ctxT(t)); return err }, nil}, nil
	},
	"server.Server": func(t *testing.T, in func()) (subject, <-chan struct{}) {
		h := newHeld(in)
		a := startAdapter(t, server.WithCloseTimeout(callbackBound))
		a.out.OnWrite(func([]byte, bool) { h.run() })
		h.ready()
		if in != nil {
			c := dial(t, a.addr)
			ctx := ctxT(t)
			// Answered once OnWrite returned.
			go func() { _ = c.SetAttributeSingle(ctx, cip.ClassAssembly, asmOutput, 3, make([]byte, ioSize)) }()
		}
		return subject{a.srv, func() error { return a.srv.Listen("127.0.0.1:0") }, a.srv.Abandoned}, h.entered
	},
	"scanner.Scanner": func(t *testing.T, in func()) (subject, <-chan struct{}) {
		s, _, entered := openHeldIO(t, in)
		return subject{s, func() error { _, err := s.Open(ctxT(t), ioConfig()); return err }, s.Abandoned}, entered
	},
	"scanner.IO": func(t *testing.T, in func()) (subject, <-chan struct{}) {
		s, cn, entered := openHeldIO(t, in)
		return subject{cn, func() error { return cn.SetOutput(make([]byte, ioSize)) }, s.Abandoned}, entered
	},
	"implicit.Endpoint": func(t *testing.T, in func()) (subject, <-chan struct{}) {
		ep, _, entered := openHeldConnection(t, in)
		return subject{ep, func() error {
			_, err := ep.Open(implicit.Config{Class: 1, ConsumedID: 0x41, ConsumeSize: 1, Timeout: time.Hour})
			return err
		}, ep.Abandoned}, entered
	},
	"implicit.Connection": func(t *testing.T, in func()) (subject, <-chan struct{}) {
		_, cn, entered := openHeldConnection(t, in)
		return subject{cn, func() error { return cn.SetProduced([]byte{1}, true) }, cn.Abandoned}, entered
	},
}

// held is application code that runs once, when its object is there.
type held struct {
	in             func()
	made, entered  chan struct{}
	once, readying sync.Once
}

func newHeld(in func()) *held {
	return &held{in: in, made: make(chan struct{}), entered: make(chan struct{})}
}

func (h *held) ready() { h.readying.Do(func() { close(h.made) }) }

func (h *held) run() {
	if h.in == nil {
		return
	}
	h.once.Do(func() { <-h.made; close(h.entered); h.in() })
}

func ioConfig() scanner.IOConfig {
	return scanner.IOConfig{ConfigInstance: asmConfig, OutputInstance: asmOutput, InputInstance: asmInput,
		OutputSize: ioSize, InputSize: ioSize, RPI: 10 * time.Millisecond, TimeoutMultiplier: 7}
}

func openHeldIO(t *testing.T, in func()) (*scanner.Scanner, *scanner.IO, <-chan struct{}) {
	h := newHeld(in)
	s, err := scanner.New(dial(t, startAdapter(t).addr), scanner.WithLocalAddr("127.0.0.1:0"), scanner.WithCloseTimeout(callbackBound))
	must(t, err)
	t.Cleanup(func() { _ = s.Close() })
	cfg := ioConfig()
	cfg.OnInput = func([]byte, bool, uint64) { h.run() }
	cn, err := s.Open(ctxT(t), cfg)
	must(t, err)
	h.ready()
	return s, cn, h.entered
}

// openHeldConnection opens a connection that produces for itself.
func openHeldConnection(t *testing.T, in func()) (*implicit.Endpoint, *implicit.Connection, <-chan struct{}) {
	h := newHeld(in)
	ep, err := implicit.Listen("127.0.0.1:0", implicit.WithCloseTimeout(callbackBound))
	must(t, err)
	t.Cleanup(func() { _ = ep.Close() })
	cn, err := ep.Open(implicit.Config{Class: 1, ProducedID: 0x40, Destination: ep.LocalAddr(), ProduceRPI: 10 * time.Millisecond, ProduceSize: 1,
		ConsumedID: 0x40, ConsumeSize: 1, Timeout: time.Hour, OnData: func([]byte, bool, uint64) { h.run() }})
	must(t, err)
	h.ready()
	if in != nil {
		must(t, cn.SetProduced([]byte{1}, true))
	}
	return ep, cn, h.entered
}

func waitClosed(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(testenv.LeakWait):
		t.Fatalf("%s: not within %v", what, testenv.LeakWait)
	}
}

// each runs f for every type, at the same time.
func each(t *testing.T, callbacks bool, f func(t *testing.T, open func(t *testing.T, in func()) (subject, <-chan struct{}))) {
	t.Helper()
	for name, open := range subjects {
		if callbacks && name == "client.Conn" {
			continue // runs no application code of its own
		}
		t.Run(name, func(t *testing.T) { t.Parallel(); f(t, open) })
	}
}

// A first Close or Shutdown succeeds; then every use fails with ErrClosed, and
// another Close or Shutdown, in any order, does nothing and returns nil.
func TestCloseIsRepeatable(t *testing.T) {
	each(t, false, func(t *testing.T, open func(*testing.T, func()) (subject, <-chan struct{})) {
		for _, first := range []string{"Close", "Shutdown"} {
			s, _ := open(t, nil)
			var err error
			if first == "Close" {
				err = s.Close()
			} else {
				err = s.Shutdown(ctxT(t))
			}
			if err != nil {
				t.Fatalf("first %s: %v", first, err)
			}
			if err := s.use(); !errors.Is(err, ethernetip.ErrClosed) {
				t.Errorf("use after %s: %v, want ErrClosed", first, err)
			}
			for range 2 {
				if err := s.Close(); err != nil {
					t.Errorf("Close after %s: %v", first, err)
				}
				if err := s.Shutdown(ctxT(t)); err != nil {
					t.Errorf("Shutdown after %s: %v", first, err)
				}
			}
			if s.abandoned != nil && s.abandoned() != 0 {
				t.Errorf("%d goroutines abandoned", s.abandoned())
			}
		}
	})
}

// Calls at the same time all return nil, and none before the object is closed.
func TestCloseIsConcurrent(t *testing.T) {
	each(t, false, func(t *testing.T, open func(*testing.T, func()) (subject, <-chan struct{})) {
		s, _ := open(t, nil)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				<-start
				var err error
				if i%2 == 0 {
					err = s.Close()
				} else {
					err = s.Shutdown(ctxT(t))
				}
				if err != nil {
					t.Errorf("call %d: %v", i, err)
				}
				if err := s.use(); !errors.Is(err, ethernetip.ErrClosed) {
					t.Errorf("use after call %d: %v, want ErrClosed", i, err)
				}
			})
		}
		close(start)
		wg.Wait()
	})
}

// Called from a callback of the object, Close and Shutdown return without
// waiting for the goroutine they run on, also a second time. It counts as
// abandoned, which Shutdown reports and Close does not.
func TestCloseFromACallback(t *testing.T) {
	each(t, true, func(t *testing.T, open func(*testing.T, func()) (subject, <-chan struct{})) {
		for _, first := range []string{"Close", "Shutdown"} {
			var s subject
			set, done := make(chan struct{}), make(chan struct{})
			var err, again, third error
			var took time.Duration
			s, _ = open(t, func() {
				defer close(done)
				<-set
				began := time.Now()
				if first == "Close" {
					err = s.Close()
				} else {
					err = s.Shutdown(context.Background())
				}
				took = time.Since(began)
				again, third = s.Close(), s.Shutdown(context.Background())
			})
			close(set)
			waitClosed(t, first+" from a callback", done)
			if took >= callbackBound {
				t.Errorf("%s from a callback took %v: it waited for its own goroutine", first, took)
			}
			switch {
			case first == "Close" && err != nil:
				t.Errorf("Close from a callback: %v", err)
			case first == "Shutdown" && (!errors.Is(err, ethernetip.ErrClosed) || errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "1 goroutines")):
				t.Errorf("Shutdown from a callback: %v, want ErrClosed, no deadline, and the number", err)
			}
			if again != nil || third != nil {
				t.Errorf("later calls from the callback: %v, %v", again, third)
			}
			if n := s.abandoned(); n != 1 {
				t.Errorf("%d goroutines abandoned, want 1", n)
			}
		}
	})
}

// Application code that does not return holds Close for the close timeout and
// Shutdown for its context when that ends first. Close returns nil and counts
// it; the error of Shutdown matches ErrClosed and the bound's, and says how
// many were left.
func TestCloseIsBounded(t *testing.T) {
	each(t, true, func(t *testing.T, open func(*testing.T, func()) (subject, <-chan struct{})) {
		for _, tc := range []struct {
			name  string
			bound time.Duration
			end   func(s subject) error
			fails bool
		}{
			{"Close", callbackBound, func(s subject) error { return s.Close() }, false},
			{"Shutdown without a deadline", callbackBound, func(s subject) error { return s.Shutdown(context.Background()) }, true},
			{"Shutdown with one", callbackBound / 3, func(s subject) error {
				ctx, cancel := context.WithTimeout(context.Background(), callbackBound/3)
				defer cancel()
				return s.Shutdown(ctx)
			}, true},
		} {
			release := make(chan struct{})
			s, entered := open(t, func() { <-release })
			waitClosed(t, "the callback", entered)
			began := time.Now()
			err := tc.end(s)
			if took := time.Since(began); took < tc.bound-10*time.Millisecond || took > tc.bound+testenv.LeakWait/2 {
				t.Errorf("%s took %v, bound %v", tc.name, took, tc.bound)
			}
			if !tc.fails && err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			if tc.fails && (!errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "1 goroutines")) {
				t.Errorf("%s: %v, want ErrClosed, the deadline and the number", tc.name, err)
			}
			if n := s.abandoned(); n != 1 {
				t.Errorf("%s: %d goroutines abandoned, want 1", tc.name, n)
			}
			close(release)
		}
	})
}
