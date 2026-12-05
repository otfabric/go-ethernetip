// SPDX-License-Identifier: MIT

package scanner

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// reopenState is an OnState that runs f once, for the StateConnecting of
// the first reopen attempt after armed is closed.
type reopenState struct {
	once    sync.Once
	armed   chan struct{}
	entered chan struct{}
	f       func()
}

func newReopenState(f func()) *reopenState {
	return &reopenState{armed: make(chan struct{}), entered: make(chan struct{}), f: f}
}

func (r *reopenState) onState(st ethernetip.State, _ error) {
	select {
	case <-r.armed:
	default:
		return
	}
	if st == ethernetip.StateConnecting {
		r.once.Do(func() { close(r.entered); r.f() })
	}
}

// openReopening opens an owner connection with Reconnect whose target then
// goes away, so that the connection times out and reopens; it returns once
// OnState runs on the reopen goroutine.
func openReopening(t *testing.T, r *reopenState) (*Scanner, *IO) {
	t.Helper()
	a := startAdapter(t, "127.0.0.1:0")
	s := newScanner(t, dial(t, a.addr))
	cfg := owner(5 * time.Millisecond)
	cfg.TimeoutMultiplier = 0
	cfg.Reconnect = &Reconnect{MinDelay: 10 * time.Millisecond, MaxDelay: 20 * time.Millisecond}
	cfg.OnState = r.onState
	io, err := s.Open(ctxT(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	close(r.armed)
	_ = a.srv.Close()
	select {
	case <-r.entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("no reopen attempt reported")
	}
	return s, io
}

// TestShutdownAbandonsReopenOnState (C11): past its bound, Shutdown stops
// waiting for an OnState call on the reopen goroutine and counts it.
func TestShutdownAbandonsReopenOnState(t *testing.T) {
	release := make(chan struct{})
	r := newReopenState(func() { <-release })
	s, _ := openReopening(t, r)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := s.Shutdown(ctx)
	if n := s.Abandoned(); n != 1 {
		close(release)
		t.Fatalf("Shutdown = %v, Abandoned = %d, want 1: the OnState call in progress", err, n)
	}
	if !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
		close(release)
		t.Fatalf("Shutdown = %v, want ErrClosed and DeadlineExceeded", err)
	}
	testenv.Abandoned(t, "scanner.(*reopenState).onState")
	close(release)
	testenv.NoGoroutine(t, "scanner.(*IO).reopen")
}

// TestCloseWaitsForReopenOnState (C11): within its bound, Close waits for
// an OnState call on the reopen goroutine.
func TestCloseWaitsForReopenOnState(t *testing.T) {
	release := make(chan struct{})
	returned := make(chan struct{})
	r := newReopenState(func() { <-release; close(returned) })
	_, io := openReopening(t, r)
	closed := make(chan error, 1)
	go func() { closed <- io.Close(context.Background()) }()
	select {
	case err := <-closed:
		close(release)
		t.Fatalf("Close returned (%v) while OnState runs on the reopen goroutine", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close = %v", err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("Close did not return")
	}
	select {
	case <-returned:
	default:
		t.Fatal("Close returned before OnState")
	}
}

// TestReopenOnStateCallsClose (C4): IO.Close and Scanner.Close called
// from OnState on the reopen goroutine do not wait for themselves: they
// count that goroutine as abandoned at once.
func TestReopenOnStateCallsClose(t *testing.T) {
	for _, viaScanner := range []bool{false, true} {
		closed := make(chan error, 1)
		var s *Scanner
		var io *IO
		ready := make(chan struct{})
		r := newReopenState(func() {
			<-ready
			if viaScanner {
				closed <- s.Close(context.Background())
			} else {
				closed <- io.Close(context.Background())
			}
		})
		s, io = openReopening(t, r)
		close(ready)
		select {
		case err := <-closed:
			if err != nil {
				t.Fatalf("Close (scanner %v) = %v", viaScanner, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("Close (scanner %v) from OnState waits for itself", viaScanner)
		}
		testenv.NoGoroutine(t, "scanner.(*IO).reopen")
		if n := s.Abandoned(); n != 1 {
			t.Fatalf("Abandoned = %d, want 1: the goroutine Close was called on", n)
		}
	}
}
