// SPDX-License-Identifier: MIT

package server

import (
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// The reports of connections that end by timeout (TESTING.md, rows C1, C5
// and C8 of the server): they run on the server's report lane, never on the
// goroutine that detected the timeout.

// stalledReports is a security event consumer that blocks on the reports of
// timed-out connections until release is closed. It counts the calls in
// progress (now, and the most at once) and the calls made.
type stalledReports struct {
	release        chan struct{}
	now, most, all atomic.Int32
}

func newStalledReports() *stalledReports { return &stalledReports{release: make(chan struct{})} }

func (k *stalledReports) observe(e SecurityEvent) {
	if e.Kind != EventCIPConnectionClosed || !errors.Is(e.Err, ethernetip.ErrTimeout) {
		return
	}
	n := k.now.Add(1)
	for {
		m := k.most.Load()
		if n <= m || k.most.CompareAndSwap(m, n) {
			break
		}
	}
	k.all.Add(1)
	<-k.release
	k.now.Add(-1)
}

// timeoutAgain opens n connections one after another on p, each with fo
// (made by open), and waits for each to time out and leave the server's
// connections, so that the connection limit admits the next one.
func timeoutAgain(t *testing.T, s *Server, n int, open func(i int)) {
	t.Helper()
	for i := range n {
		open(i)
		waitFor(t, "the connection to time out", func() bool { return len(s.Connections()) == 0 })
	}
}

// TestClass3TimeoutReportsBounded (C1, C5): with a consumer of security
// events that does not return, Class 3 connections that time out one
// after another (the timeout is the originator's choice) hold one
// goroutine in that consumer, not one each, and take nothing from the
// connection limit; the reports queued behind it are made once it
// returns, in full.
func TestClass3TimeoutReportsBounded(t *testing.T) {
	k := newStalledReports()
	s := startServer(t, WithMaxConnections(1), WithSecurityEvents(k.observe), WithCloseTimeout(50*time.Millisecond))
	p := dialPeer(t, s)
	p.register()
	const n = 20
	timeoutAgain(t, s, n, func(int) {
		fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
		fo.OTRPI, fo.TimeoutMultiplier = 1000, 0 // 4 ms
		p.mustOpen(fo)
	})
	waitFor(t, "the first report", func() bool { return k.all.Load() >= 1 })
	if m := k.most.Load(); m != 1 {
		t.Fatalf("%d reports of timeouts in the consumer at once, want 1", m)
	}
	close(k.release)
	waitFor(t, "every report", func() bool { return k.all.Load() == n })
	if d, e := s.DroppedReports(), s.DroppedEvents(); d != 0 || e != 0 {
		t.Fatalf("%d reports and %d security events dropped below the lanes' capacity", d, e)
	}
	if m := k.most.Load(); m != 1 {
		t.Fatalf("%d reports in the consumer at once, want 1", m)
	}
}

// TestIOTimeoutReportsBounded (C1, C5): the same for I/O connections, whose
// timeouts are detected by the connection's watchdog.
func TestIOTimeoutReportsBounded(t *testing.T) {
	k := newStalledReports()
	s := startIOServer(t, WithMaxConnections(1), WithSecurityEvents(k.observe), WithCloseTimeout(50*time.Millisecond))
	p := dialPeer(t, s)
	p.register()
	sock := newIOSocket(t)
	const n = 20
	timeoutAgain(t, s, n, func(i int) {
		fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
		fo.OTRPI, fo.TimeoutMultiplier = 2000, 0 // 8 ms
		reply, _ := p.mustOpen(fo, sock.sockaddrTO())
		// The first datagram ends the connection's first, longer timeout.
		sock.sendIO(s, reply.OTConnID, 1, implicit.AppendPayload(nil, 1, implicit.FormatHeader32,
			implicit.Payload{SeqCount: 1, Header: implicit.RunBit, Data: make([]byte, asmSize)}))
	})
	waitFor(t, "the first report", func() bool { return k.all.Load() >= 1 })
	if m := k.most.Load(); m != 1 {
		t.Fatalf("%d reports of timeouts in the consumer at once, want 1", m)
	}
	close(k.release)
	waitFor(t, "every report", func() bool { return k.all.Load() == n })
}

// TestTimeoutReportsOverflow (C5, C8): past the capacity of the lane of
// connection-end events, those events are dropped and counted
// (DroppedEvents), and the connections still end:
// the consumer's stall changes no protocol outcome.
func TestTimeoutReportsOverflow(t *testing.T) {
	k := newStalledReports()
	s := startServer(t, WithMaxConnections(1), WithSecurityEvents(k.observe), WithCloseTimeout(50*time.Millisecond))
	p := dialPeer(t, s)
	p.register()
	const n = 1 + maxQueuedEvents + 5
	timeoutAgain(t, s, n, func(int) {
		fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
		fo.OTRPI, fo.TimeoutMultiplier = 1000, 0
		p.mustOpen(fo)
	})
	waitFor(t, "the dropped events", func() bool { return s.DroppedEvents() == 5 })
	close(k.release)
	waitFor(t, "the queued reports", func() bool { return k.all.Load() == n-5 })
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	testenv.NoGoroutine(t, "server.")
}

// TestOrphanReportsBounded (C1, C5): when the owner of a multicast
// production times out, its listen-only connections end with it; their
// reports go to the report lane too, so that owners timing out one after
// another hold one goroutine in a consumer that does not return.
func TestOrphanReportsBounded(t *testing.T) {
	k := &stalledClosed{release: make(chan struct{})}
	s := startIOServer(t, WithMaxConnections(3), WithMaxConnectionsPerOriginator(2), WithSecurityEvents(k.observe), WithCloseTimeout(50*time.Millisecond))
	p := dialPeer(t, s)
	p.register()
	sock := newIOSocket(t)
	const n = 10
	timeoutAgain(t, s, n, func(int) {
		owner := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
		owner.OTParams.Size, owner.TOParams.Type = asmSize+2+4, cip.ConnectionMulticast
		owner.OTRPI, owner.TORPI, owner.TimeoutMultiplier = 2000, 2000, 0 // 8 ms
		reply, _ := p.mustOpen(owner, sock.sockaddrTO())
		lo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmListenOnly, asmIn))
		lo.OTParams.Size, lo.TOParams.Type = 2, cip.ConnectionMulticast
		lo.OTRPI, lo.TORPI = 2000, 2000
		lo.TimeoutMultiplier = 7 // the listener outlives its owner
		p.mustOpen(lo)
		sock.sendIO(s, reply.OTConnID, 1, implicit.AppendPayload(nil, 1, implicit.FormatHeader32,
			implicit.Payload{SeqCount: 1, Header: implicit.RunBit, Data: make([]byte, asmSize)}))
	})
	waitFor(t, "the first report", func() bool { return k.all.Load() >= 1 })
	if m := k.most.Load(); m != 1 {
		t.Fatalf("%d reports of ended connections in the consumer at once, want 1", m)
	}
	close(k.release)
	waitFor(t, "every report", func() bool { return k.all.Load() == 2*n })
}

// stalledClosed is stalledReports for every EventCIPConnectionClosed.
type stalledClosed struct {
	release        chan struct{}
	now, most, all atomic.Int32
}

func (k *stalledClosed) observe(e SecurityEvent) {
	if e.Kind != EventCIPConnectionClosed {
		return
	}
	n := k.now.Add(1)
	for {
		m := k.most.Load()
		if n <= m || k.most.CompareAndSwap(m, n) {
			break
		}
	}
	k.all.Add(1)
	<-k.release
	k.now.Add(-1)
}

// TestReportLaneOutlivesGoexit: a consumer that ends the report lane's
// goroutine (runtime.Goexit) while reports wait does not lose them: a new
// goroutine reports them.
func TestReportLaneOutlivesGoexit(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	got := make(chan uint32, 4)
	var first atomic.Bool
	s, err := New(WithSecurityEvents(func(e SecurityEvent) {
		if e.Kind != EventCIPConnectionClosed {
			return
		}
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
			runtime.Goexit()
		}
		got <- e.Connection.OTConnID
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	s.reports.push(closedReport{info: ethernetip.ConnectionInfo{Class: 3, OTConnID: 1}, err: ethernetip.ErrTimeout})
	<-entered
	s.reports.push(closedReport{info: ethernetip.ConnectionInfo{Class: 3, OTConnID: 2}, err: ethernetip.ErrTimeout})
	close(release)
	select {
	case id := <-got:
		if id != 2 {
			t.Fatalf("reported connection %d, want 2", id)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("the report waiting behind a Goexit was not made")
	}
	if n, e := s.DroppedReports(), s.DroppedEvents(); n != 0 || e != 0 {
		t.Fatalf("DroppedReports = %d, DroppedEvents = %d", n, e)
	}
}
