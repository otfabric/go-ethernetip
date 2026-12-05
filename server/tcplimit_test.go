// SPDX-License-Identifier: MIT

package server

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// limitSink records the reports of LimitTCPConnections; its first call
// blocks until release is closed.
type limitSink struct {
	entered, release chan struct{}
	first            sync.Once
	in, most         atomic.Int32
	mu               sync.Mutex
	counts           map[SecurityEventKind][]uint64
	seen             chan struct{} // a report arrived
}

func newLimitSink() *limitSink {
	return &limitSink{entered: make(chan struct{}), release: make(chan struct{}), counts: map[SecurityEventKind][]uint64{}, seen: make(chan struct{}, 64)}
}

func (k *limitSink) observe(e SecurityEvent) {
	if e.Limit != LimitTCPConnections {
		return
	}
	n := k.in.Add(1)
	defer k.in.Add(-1)
	for m := k.most.Load(); n > m && !k.most.CompareAndSwap(m, n); m = k.most.Load() {
	}
	k.mu.Lock()
	k.counts[e.Kind] = append(k.counts[e.Kind], e.Count)
	k.mu.Unlock()
	k.first.Do(func() {
		close(k.entered)
		<-k.release
	})
	k.seen <- struct{}{}
}

func (k *limitSink) wait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(testenv.LeakWait):
		t.Fatalf("%s did not happen", what)
	}
}

// fillTCPLimit opens the connections s holds, each served.
func fillTCPLimit(t *testing.T, s *Server) {
	t.Helper()
	for range s.maxTCPConns() {
		dialPeer(t, s).roundTrip(encap.CommandListServices, 0, nil)
	}
}

// TestTCPLimitReportBounded (C5): with the security events blocked on a
// report of LimitTCPConnections, every further connection is closed at
// once and only counted; one report is in flight at a time, and the next
// carries the count.
func TestTCPLimitReportBounded(t *testing.T) {
	k := newLimitSink()
	s := startServer(t, WithMaxSessions(1), WithInactivityTimeout(0), WithSecurityEvents(k.observe))
	fillTCPLimit(t, s)
	dialPeer(t, s).expectClosed()
	k.wait(t, k.entered, "the first report")
	const more = 8
	for range more {
		dialPeer(t, s).expectClosed()
	}
	if n, busy := s.limitRefused.Load(), s.limitReporting.Load(); n != more || !busy {
		t.Fatalf("%d refusals counted, a report in flight %v; want %d, true", n, busy, more)
	}
	close(k.release)
	for range 4 { // two events of the first report, two of the next
		k.wait(t, k.seen, "a report")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, kind := range []SecurityEventKind{EventLimit, EventConnectionRefused} {
		if c := k.counts[kind]; len(c) != 2 || c[0] != 1 || c[1] != more {
			t.Errorf("%v reports %v, want [1 %d]", kind, c, more)
		}
	}
	if m := k.most.Load(); m != 1 {
		t.Errorf("%d reports at once", m)
	}
}

// TestTCPLimitReportAbandonedAtClose (C11): Close returns past its bound
// while a report of LimitTCPConnections blocks; that report's goroutine,
// in the application's function, is the only one left, it is counted as
// abandoned, and it reports nothing more once released.
func TestTCPLimitReportAbandonedAtClose(t *testing.T) {
	k := newLimitSink()
	s := startServer(t, WithMaxSessions(1), WithInactivityTimeout(0), WithSecurityEvents(k.observe), WithCloseTimeout(50*time.Millisecond))
	fillTCPLimit(t, s)
	dialPeer(t, s).expectClosed()
	k.wait(t, k.entered, "the first report")
	dialPeer(t, s).expectClosed() // counted for the next report
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("Close waits for a report")
	}
	testenv.Abandoned(t, "server.(*limitSink).observe")
	if n := s.Abandoned(); n != 1 {
		t.Fatalf("Abandoned = %d while the report blocks, want 1", n)
	}
	if !s.limitReporting.Load() {
		t.Fatal("the report in flight is not accounted")
	}
	close(k.release)
	k.wait(t, k.seen, "the blocked report's return")
	testenv.NoGoroutine(t, "server.")
	if s.limitReporting.Load() {
		t.Error("the report's reservation is not released")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if c := k.counts[EventLimit]; len(c) != 1 || len(k.counts[EventConnectionRefused]) != 0 {
		t.Errorf("reported after Close: %v", k.counts)
	}
}
