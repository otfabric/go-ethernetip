// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// TestShutdownAccountsForUDPEvents (C11; Close is a bounded graceful
// drain and counts what it drops): the security events of the UDP socket
// still waiting when Shutdown begins are reported within its bound, or
// dropped and counted (DroppedEvents).
func TestShutdownAccountsForUDPEvents(t *testing.T) {
	const queued = 10
	t.Run("blocked consumer: the queued events are counted", func(t *testing.T) {
		var once sync.Once
		entered, release := make(chan struct{}), make(chan struct{})
		s := startUDPServer(t, WithCloseTimeout(100*time.Millisecond), WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventMalformed {
				once.Do(func() { close(entered); <-release })
			}
		}))
		t.Cleanup(func() { close(release) })
		p := dialUDP(t, s)
		p.send(encap.CommandNOP)
		signal(t, entered, "the first event")
		for range queued {
			p.send(encap.CommandNOP)
		}
		p.send(encap.CommandListServices)
		p.answered("discovery")
		dropped := s.DroppedEvents()
		if !returnsWithin(testenv.LeakWait, func() { _ = s.Shutdown(context.Background()) }) {
			t.Fatalf("Shutdown has not returned after %v", testenv.LeakWait)
		}
		if d := s.DroppedEvents() - dropped; d != queued {
			t.Fatalf("%d UDP security events waited past Shutdown's bound; DroppedEvents rose by %d, want %d", queued, d, queued)
		}
		if a := s.Abandoned(); a != 1 {
			t.Fatalf("Abandoned %d, want 1 (the event in progress)", a)
		}
	})
	t.Run("slow consumer: drained within the bound", func(t *testing.T) {
		var reported atomic.Int64
		var once sync.Once
		first := make(chan struct{})
		s := startUDPServer(t, WithCloseTimeout(2*time.Second), WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventMalformed {
				once.Do(func() { close(first) })
				time.Sleep(5 * time.Millisecond)
				reported.Add(1)
			}
		}))
		p := dialUDP(t, s)
		p.send(encap.CommandNOP)
		signal(t, first, "the first event")
		for range queued {
			p.send(encap.CommandNOP)
		}
		p.send(encap.CommandListServices)
		p.answered("discovery")
		if !returnsWithin(testenv.LeakWait, func() { _ = s.Shutdown(context.Background()) }) {
			t.Fatalf("Shutdown has not returned after %v", testenv.LeakWait)
		}
		if r, d := reported.Load(), s.DroppedEvents(); r != queued+1 || d != 0 {
			t.Fatalf("%d UDP security events made; after Shutdown (WithCloseTimeout 2s) %d were reported and %d counted dropped, want all reported",
				queued+1, r, d)
		}
	})
}

// TestEventsAfterCloseCounted: a UDP security event made after Shutdown
// stopped the lane is dropped and counted.
func TestEventsAfterCloseCounted(t *testing.T) {
	s := startUDPServer(t, WithSecurityEvents(func(SecurityEvent) {}))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	before := s.DroppedEvents()
	s.udpEvents.push(SecurityEvent{Kind: EventMalformed})
	if d := s.DroppedEvents() - before; d != 1 {
		t.Fatalf("DroppedEvents rose by %d, want 1", d)
	}
}

// TestShutdownEventLaneFromConsumer (C4): Shutdown called from
// WithSecurityEvents does not wait for its own event in the drain; the
// queued events behind it are counted.
func TestShutdownEventLaneFromConsumer(t *testing.T) {
	var s *Server
	var once sync.Once
	entered, done := make(chan struct{}), make(chan error, 1)
	release := make(chan struct{})
	s = startUDPServer(t, WithCloseTimeout(2*time.Second), WithSecurityEvents(func(e SecurityEvent) {
		if e.Kind == EventMalformed {
			once.Do(func() {
				close(entered)
				<-release
				done <- s.Shutdown(context.Background())
			})
		}
	}))
	p := dialUDP(t, s)
	p.send(encap.CommandNOP)
	signal(t, entered, "the first event")
	p.send(encap.CommandNOP)
	p.send(encap.CommandListServices)
	p.answered("discovery")
	close(release)
	select {
	case err := <-done:
		t.Logf("Shutdown from WithSecurityEvents: %v", err)
	case <-time.After(time.Second):
		t.Fatal("Shutdown from WithSecurityEvents waited for its own event")
	}
	if d := s.DroppedEvents(); d != 1 {
		t.Fatalf("DroppedEvents %d, want 1 (the event queued behind the caller)", d)
	}
}

// TestShutdownAccountsForPendingOnWrite (C11; Close is a bounded graceful
// drain and counts what it drops): an I/O write that waits for
// Assembly.OnWrite when Shutdown begins is delivered within the bound;
// past the bound it is counted (Discarded).
func TestShutdownAccountsForPendingOnWrite(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bound time.Duration
		hold  time.Duration // how long the first OnWrite blocks
	}{
		{"within the bound: delivered", 2 * time.Second, 100 * time.Millisecond},
		{"past the bound: counted", 100 * time.Millisecond, 400 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testenv.Undisturbed(t, 50*time.Millisecond, func(t *testenv.Attempt) {
				s, err := New(WithCloseTimeout(tc.bound))
				if err != nil {
					t.Fatal(err)
				}
				a, err := s.AddAssembly(asmOut, AssemblyOutput, 4)
				if err != nil {
					t.Fatal(err)
				}
				entered, release := make(chan struct{}), make(chan struct{})
				var once sync.Once
				var got atomic.Int64
				a.OnWrite(func(b []byte, _ bool) {
					once.Do(func() { close(entered); <-release })
					got.Store(int64(b[0]))
				})
				a.writeIO(nil, []byte{1, 0, 0, 0}, true)
				<-entered
				a.writeIO(nil, []byte{2, 0, 0, 0}, true)
				took := t.Timed() // the bound of Shutdown and the hold
				done := make(chan struct{})
				go func() { defer close(done); _ = s.Shutdown(context.Background()) }()
				time.Sleep(tc.hold)
				close(release)
				select {
				case <-done:
				case <-time.After(testenv.LeakWait):
					t.Fatal("Shutdown has not returned")
				}
				took.End()
				if tc.bound > tc.hold {
					if got.Load() != 2 || a.Discarded() != 0 || s.Abandoned() != 0 {
						took.Fatalf("the write waiting for OnWrite when Shutdown began: last delivered %d, Discarded %d, Abandoned %d; want 2, 0, 0",
							got.Load(), a.Discarded(), s.Abandoned())
					}
					return
				}
				deadline := time.Now().Add(testenv.LeakWait)
				for a.Discarded() != 1 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if a.Discarded() != 1 || s.Abandoned() != 1 || got.Load() != 1 {
					took.Fatalf("past the bound: Discarded %d, Abandoned %d, last delivered %d; want 1, 1, 1",
						a.Discarded(), s.Abandoned(), got.Load())
				}
			})
		})
	}
}

// TestIOTimeoutIsNotAbandoned (Abandoned counts the goroutines Close and
// Shutdown stopped waiting for): an I/O connection that times out while
// the server serves is an ordinary end and raises no Abandoned.
func TestIOTimeoutIsNotAbandoned(t *testing.T) {
	s := startIOServer(t)
	p := dialPeer(t, s)
	p.register()
	sock := newIOSocket(t)
	const n = 3
	for range n {
		fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
		fo.OTRPI, fo.TimeoutMultiplier = 2000, 0 // 8 ms
		reply, _ := p.mustOpen(fo, sock.sockaddrTO())
		sock.sendIO(s, reply.OTConnID, 1, implicit.AppendPayload(nil, 1, implicit.FormatHeader32,
			implicit.Payload{SeqCount: 1, Header: implicit.RunBit, Data: make([]byte, asmSize)}))
		waitFor(t, "the I/O connection timed out", func() bool { return len(s.Connections()) == 0 })
	}
	time.Sleep(50 * time.Millisecond)
	if a := s.Abandoned(); a != 0 {
		t.Fatalf("Server.Abandoned = %d (AbandonedRunning %d) after %d I/O connections timed out, no Close or Shutdown called",
			a, s.AbandonedRunning(), n)
	}
}

// TestBlockingHandlerHoldsItsSession (C1): a request handler that blocks
// holds only its own session: another connection is served meanwhile, and
// the blocked request is answered once the handler returns.
func TestBlockingHandlerHoldsItsSession(t *testing.T) {
	s := startIOServer(t)
	entered, release := make(chan struct{}), make(chan struct{})
	o := NewObject(0x65, 1)
	o.AddInstance(1)
	o.HandleService(0x4B, func(context.Context, *Request) cip.Response {
		close(entered)
		<-release
		return cip.Response{Data: []byte{7}}
	})
	s.RegisterObject(o)
	p1 := dialPeer(t, s)
	p1.register()
	p1.sendRequest(cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)})
	signal(t, entered, "the handler")
	p2 := dialPeer(t, s)
	p2.register()
	if r := p2.get(cip.ClassIdentity, 1, 1); !r.OK() {
		t.Fatalf("another connection while the handler blocks: %s", r.Status)
	}
	if s.Sessions() != 2 {
		t.Errorf("%d sessions while the handler blocks", s.Sessions())
	}
	close(release)
	if r := p1.recv(); r.Status != encap.StatusSuccess {
		t.Fatalf("the blocked request: %s", r.Status)
	}
}

// blockedDrop is Metrics whose IOMetrics.OnIODropped blocks until release
// is closed: an ordinary consumer the I/O endpoint's Shutdown waits for.
type blockedDrop struct {
	recMetrics
	entered chan struct{}
	once    sync.Once
	release chan struct{}
}

func (m *blockedDrop) OnIODropped(net.Addr, string) {
	m.once.Do(func() { close(m.entered) })
	<-m.release
}

// TestSecurityEventsNotHeldByBlockedShutdownConsumer (OBS-R03): an
// ordinary consumer that holds Shutdown (IOMetrics.OnIODropped on the I/O
// endpoint, waited for until the bound) does not hold the security events
// that wait: their lanes deliver them on goroutines of their own meanwhile,
// and none is dropped.
func TestSecurityEventsNotHeldByBlockedShutdownConsumer(t *testing.T) {
	testenv.Undisturbed(t, 100*time.Millisecond, func(t *testenv.Attempt) {
		m := &blockedDrop{entered: make(chan struct{}), release: make(chan struct{})}
		var reported atomic.Int64
		var once sync.Once
		first := make(chan struct{})
		s := startUDPServer(t, WithCloseTimeout(500*time.Millisecond), WithMetrics(m), WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventMalformed {
				once.Do(func() { close(first) })
				time.Sleep(20 * time.Millisecond)
				reported.Add(1)
			}
		}))
		t.Cleanup(func() { close(m.release) })
		io, err := net.Dial("udp4", s.IOAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = io.Close() })
		_, _ = io.Write([]byte{0xFF}) // malformed: OnIODropped blocks
		signal(t, m.entered, "the blocked OnIODropped")
		const queued = 10
		p := dialUDP(t, s)
		p.send(encap.CommandNOP)
		signal(t, first, "the first event")
		for range queued {
			p.send(encap.CommandNOP)
		}
		p.send(encap.CommandListServices)
		p.answered("discovery")
		took := t.Timed() // the events have the bound of Shutdown
		if !returnsWithin(testenv.LeakWait, func() { _ = s.Shutdown(context.Background()) }) {
			t.Fatalf("Shutdown has not returned after %v", testenv.LeakWait)
		}
		took.End()
		if r, d := reported.Load(), s.DroppedEvents(); r != queued+1 || d != 0 {
			took.Fatalf("%d security events made while OnIODropped blocks; %d reported, %d dropped, want all reported",
				queued+1, r, d)
		}
	})
}
