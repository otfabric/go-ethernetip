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

// limitSink records the reports of one limit of the TCP connections; its
// first call blocks until release is closed.
type limitSink struct {
	limit            Limit
	entered, release chan struct{}
	first            sync.Once
	in, most         atomic.Int32
	mu               sync.Mutex
	counts           map[SecurityEventKind][]uint64
	seen             chan struct{} // a report arrived
}

func newLimitSink(l Limit) *limitSink {
	return &limitSink{limit: l, entered: make(chan struct{}), release: make(chan struct{}), counts: map[SecurityEventKind][]uint64{}, seen: make(chan struct{}, 64)}
}

func (k *limitSink) observe(e SecurityEvent) {
	if e.Limit != k.limit {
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

// tcpLimitCase is one of the two limits of the TCP connections.
type tcpLimitCase struct {
	name  string
	limit Limit
	i     int      // its index (tcpLimitOf)
	opts  []Option // the options that reach it from loopback
	held  func(*Server) int
}

// tcpLimitCases: the server's limit, reached by connections that are
// each a source of their own, and one source's share, reached from
// loopback.
var tcpLimitCases = []tcpLimitCase{
	{"server", LimitTCPConnections, tcpLimitTotal, []Option{apart()}, (*Server).maxTCPConns},
	{"source", LimitTCPConnectionsPerSource, tcpLimitSource, nil, func(s *Server) int { return s.shares.tcp }},
}

// fill opens the connections that s holds at the limit, each served.
func (c tcpLimitCase) fill(t *testing.T, s *Server) {
	t.Helper()
	for range c.held(s) {
		dialPeer(t, s).roundTrip(encap.CommandListServices, 0, nil)
	}
	waitFor(t, "connections", func() bool { return s.tcpConns() == c.held(s) })
}

// start starts a server with one session, without the inactivity timeout,
// the options of c and opts.
func (c tcpLimitCase) start(t *testing.T, opts ...Option) *Server {
	t.Helper()
	return startServer(t, append(append([]Option{WithMaxSessions(1), WithInactivityTimeout(0)}, c.opts...), opts...)...)
}

// TestTCPLimitReportBounded (C5): with the security events blocked on a
// report of a limit of the TCP connections, every further connection is
// closed at once and only counted; one report is in flight at a time, and
// the next carries the count.
func TestTCPLimitReportBounded(t *testing.T) {
	for _, c := range tcpLimitCases {
		t.Run(c.name, func(t *testing.T) {
			k := newLimitSink(c.limit)
			s := c.start(t, WithSecurityEvents(k.observe))
			c.fill(t, s)
			dialPeer(t, s).expectClosed()
			k.wait(t, k.entered, "the first report")
			const more = 8
			for range more {
				dialPeer(t, s).expectClosed()
			}
			if n, busy := s.limitRefused[c.i].Load(), s.limitReporting.Load(); n != more || !busy {
				t.Fatalf("%d refusals counted, a report in flight %v; want %d, true", n, busy, more)
			}
			close(k.release)
			for range 4 { // two events of the first report, two of the next
				k.wait(t, k.seen, "a report")
			}
			k.mu.Lock()
			defer k.mu.Unlock()
			for _, kind := range []SecurityEventKind{EventLimit, EventConnectionRefused} {
				if n := k.counts[kind]; len(n) != 2 || n[0] != 1 || n[1] != more {
					t.Errorf("%v reports %v, want [1 %d]", kind, n, more)
				}
			}
			if m := k.most.Load(); m != 1 {
				t.Errorf("%d reports at once", m)
			}
			if n := s.tcpConns(); n != c.held(s) {
				t.Errorf("%d connections, want %d", n, c.held(s))
			}
		})
	}
}

// TestTCPLimitReportAbandonedAtClose (C11): Close returns past its bound
// while a report of a limit of the TCP connections blocks; that report's
// goroutine, in the application's function, is the only one left, it is
// counted as abandoned, and it reports nothing more once released. The
// cases run on the test's goroutine: no goroutine of the package may be
// left.
func TestTCPLimitReportAbandonedAtClose(t *testing.T) {
	for _, c := range tcpLimitCases {
		reportAbandonedAtClose(t, c)
	}
}

func reportAbandonedAtClose(t *testing.T, c tcpLimitCase) {
	t.Helper()
	k := newLimitSink(c.limit)
	s := c.start(t, WithSecurityEvents(k.observe), WithCloseTimeout(50*time.Millisecond))
	c.fill(t, s)
	dialPeer(t, s).expectClosed()
	k.wait(t, k.entered, c.name+": the first report")
	dialPeer(t, s).expectClosed() // counted for the next report
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatalf("%s: Close waits for a report", c.name)
	}
	testenv.Abandoned(t, "server.(*limitSink).observe")
	if n := s.Abandoned(); n != 1 {
		t.Fatalf("%s: Abandoned = %d while the report blocks, want 1", c.name, n)
	}
	if !s.limitReporting.Load() {
		t.Fatalf("%s: the report in flight is not accounted", c.name)
	}
	close(k.release)
	k.wait(t, k.seen, c.name+": the blocked report's return")
	testenv.NoGoroutine(t, "server.")
	if s.limitReporting.Load() {
		t.Errorf("%s: the report's reservation is not released", c.name)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if n := k.counts[EventLimit]; len(n) != 1 || len(k.counts[EventConnectionRefused]) != 0 {
		t.Errorf("%s: reported after Close: %v", c.name, k.counts)
	}
}
