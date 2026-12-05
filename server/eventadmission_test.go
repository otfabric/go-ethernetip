// SPDX-License-Identifier: MIT

package server

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
)

// blockingDisconnect is Metrics whose OnDisconnect blocks until release is
// closed.
type blockingDisconnect struct {
	ethernetip.NopMetrics
	in      atomic.Int64
	release chan struct{}
}

func (m *blockingDisconnect) OnDisconnect(net.Addr, error) {
	m.in.Add(1)
	<-m.release
}

// blockingClosed is ServerMetrics whose OnConnectionClosed blocks until
// release is closed.
type blockingClosed struct {
	ethernetip.NopMetrics
	in      atomic.Int64
	release chan struct{}
}

func (*blockingClosed) OnHandled(net.Addr, cip.Service, cip.GeneralStatus, time.Duration) {}
func (*blockingClosed) OnConnectionOpened(net.Addr, ethernetip.ConnectionInfo)            {}
func (m *blockingClosed) OnConnectionClosed(net.Addr, ethernetip.ConnectionInfo, error) {
	m.in.Add(1)
	<-m.release
}

// TestSecurityEventsNotHeldByServerMetrics is TestSecurityEventsNotHeldByMetrics
// for ServerMetrics.OnConnectionClosed: Class 3 connections that end with
// their TCP connection, past the report lane's capacity, while that hook
// blocks. Every EventCIPConnectionClosed is reported, in the order the
// connections ended; DroppedReports counts metrics reports only.
func TestSecurityEventsNotHeldByServerMetrics(t *testing.T) {
	m := &blockingClosed{release: make(chan struct{})}
	got := make(chan uint32, 256)
	s, _ := serving(t, WithCloseTimeout(100*time.Millisecond), WithMetrics(m),
		WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventCIPConnectionClosed {
				got <- e.Connection.OTConnID
			}
		}))
	t.Cleanup(func() { close(m.release) })
	n := maxQueuedReports + 10
	var ids []uint32
	for i := range n {
		c, err := net.Dial("tcp4", s.Addr().String())
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		p := &peer{t: t, c: c}
		p.register()
		reply, _ := p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
		ids = append(ids, reply.OTConnID)
		_ = c.Close()
		select {
		case id := <-got:
			if id != ids[i] {
				t.Fatalf("event %d is of connection %#x, want %#x (the order the connections ended)", i, id, ids[i])
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the security event of connection %d was not reported while OnConnectionClosed blocks", i)
		}
	}
	if d := s.DroppedEvents(); d != 0 {
		t.Fatalf("DroppedEvents = %d while the metrics hook blocks, want 0", d)
	}
	if got := m.in.Load(); got != 1 {
		t.Fatalf("%d calls in the blocked OnConnectionClosed, want 1", got)
	}
	waitFor(t, "the metrics reports beyond the lane counted", func() bool { return s.DroppedReports() > 0 })
}

// TestSecurityEventsNotHeldByMetrics (C1, C5, C8; security-event
// admission): while a Metrics.OnDisconnect that blocks holds the report
// lane and more connections end than that lane holds, every connection's
// security event is still reported, none is dropped, and the losses of the
// metrics reports are counted apart (DroppedReports, not DroppedEvents).
func TestSecurityEventsNotHeldByMetrics(t *testing.T) {
	m := &blockingDisconnect{release: make(chan struct{})}
	var events atomic.Int64
	s, _ := serving(t, WithMaxSessions(1), WithCloseTimeout(100*time.Millisecond), WithMetrics(m),
		WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventConnectionClosed {
				events.Add(1)
			}
		}))
	t.Cleanup(func() { close(m.release) })
	const extra = 10
	n := 1 + maxQueuedReports + extra
	for i := range n {
		c, err := net.Dial("tcp4", s.Addr().String())
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		_ = c.Close()
		waitFor(t, "the security event of the connection's end", func() bool { return events.Load() == int64(i+1) })
	}
	if got := m.in.Load(); got != 1 {
		t.Fatalf("%d calls in the blocked OnDisconnect, want 1", got)
	}
	if d := s.DroppedEvents(); d != 0 {
		t.Fatalf("DroppedEvents = %d while the metrics hook blocks, want 0", d)
	}
	waitFor(t, "the metrics reports beyond the lane counted", func() bool { return s.DroppedReports() == extra })
	closed := make(chan struct{})
	go func() { _ = s.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close has not returned after 3s (WithCloseTimeout 100ms)")
	}
	if d := s.DroppedReports(); d != extra+maxQueuedReports {
		t.Fatalf("DroppedReports = %d after Close, want %d (the queued ones too)", d, extra+maxQueuedReports)
	}
}
