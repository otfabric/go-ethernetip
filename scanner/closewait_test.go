// SPDX-License-Identifier: MIT

package scanner

import (
	"context"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// heldIO opens a connection whose OnState blocks on StateDisconnected
// until release is called: the report that Close waits for.
func heldIO(t *testing.T, s *Scanner) (*IO, func()) {
	t.Helper()
	rel := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(rel) }) }
	t.Cleanup(release)
	cfg := owner(5 * time.Millisecond)
	cfg.OnState = func(st ethernetip.State, _ error) {
		if st == ethernetip.StateDisconnected {
			<-rel
		}
	}
	io, err := s.Open(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return io, release
}

// TestIOLaterCloseWaitsForFirst (lifecycle item 1): a Close of an I/O
// connection called while another waits for its OnState report returns
// only once that one has.
func TestIOLaterCloseWaitsForFirst(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr), WithCloseTimeout(time.Minute))
	io, release := heldIO(t, s)
	testenv.LaterCloseWaits(t,
		func() { _ = io.Close(context.Background()) },
		func() { _ = io.Close(context.Background()) },
		func() bool { io.mu.Lock(); defer io.mu.Unlock(); return io.closeCalled },
		release)
}

// TestScannerLaterCloseWaitsForFirst: the same for the scanner's Close and
// Shutdown, which close its connections.
func TestScannerLaterCloseWaitsForFirst(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr), WithCloseTimeout(time.Minute))
	_, release := heldIO(t, s)
	testenv.LaterCloseWaits(t,
		func() { _ = s.Close(context.Background()) },
		func() { _ = s.Shutdown(context.Background()) },
		func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.closed },
		release)
}

// TestLaterCloseBounded (lifecycle item 4): a later Close of an I/O
// connection, and a later Shutdown of the scanner, wait for the first only
// within their context.
func TestLaterCloseBounded(t *testing.T) {
	t.Run("IO", func(t *testing.T) {
		a := startAdapter(t, "127.0.0.1:0")
		s := newScanner(t, dial(t, a.addr), WithCloseTimeout(time.Minute))
		io, release := heldIO(t, s)
		testenv.LaterCloseBounded(t,
			func() { _ = io.Close(context.Background()) },
			io.Close,
			func() bool { io.mu.Lock(); defer io.mu.Unlock(); return io.closeCalled },
			release, ethernetip.ErrClosed)
	})
	t.Run("Scanner", func(t *testing.T) {
		a := startAdapter(t, "127.0.0.1:0")
		s := newScanner(t, dial(t, a.addr), WithCloseTimeout(time.Minute))
		_, release := heldIO(t, s)
		testenv.LaterCloseBounded(t,
			func() { _ = s.Close(context.Background()) },
			s.Shutdown,
			func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.closed },
			release, ethernetip.ErrClosed)
	})
}
