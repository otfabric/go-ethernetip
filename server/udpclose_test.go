// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// The UDP socket's goroutine runs no application code: Authorizer
// decisions on discovery requests run on goroutines of their own, at most
// maxUDPDecisions, and the socket's security events on an event lane.

// udpPeer is a UDP socket of a test peer.
type udpPeer struct {
	t *testing.T
	c *net.UDPConn
}

func dialUDP(t *testing.T, s *Server) *udpPeer {
	t.Helper()
	c, err := net.DialUDP("udp4", nil, s.UDPAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &udpPeer{t: t, c: c}
}

func (p *udpPeer) send(cmd encap.Command) {
	p.t.Helper()
	b, _ := encap.Packet{Header: encap.Header{Command: cmd}}.Encode()
	if _, err := p.c.Write(b); err != nil {
		p.t.Fatal(err)
	}
}

// answered waits for the reply to a request.
func (p *udpPeer) answered(what string) {
	p.t.Helper()
	_ = p.c.SetReadDeadline(time.Now().Add(testenv.LeakWait))
	if _, err := p.c.Read(make([]byte, 1500)); err != nil {
		p.t.Fatalf("%s not answered: %v", what, err)
	}
}

func signal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(testenv.LeakWait):
		t.Fatalf("%s did not happen", what)
	}
}

// noUDPWorker checks that no goroutine of the UDP side is left.
func noUDPWorker(t *testing.T) {
	t.Helper()
	testenv.NoGoroutine(t, "server.(*Server).serveUDP")
	testenv.NoGoroutine(t, "server.(*Server).decideDiscovery")
	testenv.NoGoroutine(t, "server.(*eventLane).run")
}

// TestUDPCallbackCallsClose (C4): Server.Close called from the
// Authorizer's discovery decision or from the security events of the UDP
// socket returns, and nothing of the UDP side is left once that code
// returned.
func TestUDPCallbackCallsClose(t *testing.T) {
	for _, from := range []string{"Authorizer", "SecurityEvents"} {
		t.Run(from, func(t *testing.T) {
			var cur atomic.Pointer[Server]
			closed := make(chan error, 1)
			closeOnce := func() {
				if s := cur.Load(); s != nil && cur.CompareAndSwap(s, nil) {
					closed <- s.Close()
				}
			}
			var opt Option
			cmd := encap.CommandListServices
			if from == "Authorizer" {
				opt = WithAuthorizer(func(_ context.Context, op Operation) error {
					if op.Kind == OpDiscovery {
						closeOnce()
					}
					return nil
				})
			} else {
				opt = WithSecurityEvents(func(e SecurityEvent) {
					if e.Kind == EventMalformed {
						closeOnce()
					}
				})
				cmd = encap.CommandNOP
			}
			s := startUDPServerWith(t, func(s *Server) { cur.Store(s) }, opt)
			dialUDP(t, s).send(cmd)
			select {
			case err := <-closed:
				if err != nil {
					t.Fatalf("Close = %v", err)
				}
			case <-time.After(testenv.LeakWait):
				t.Fatalf("Close from %s has not returned", from)
			}
			noUDPWorker(t)
		})
	}
}

// TestUDPDecisionExits (C10): an Authorizer that ends its goroutine
// (runtime.Goexit) on a discovery request: the request is not answered,
// the event is reported, and the next request is answered.
func TestUDPDecisionExits(t *testing.T) {
	var asked atomic.Bool
	exited := make(chan struct{})
	s := startUDPServer(t,
		WithAuthorizer(func(_ context.Context, op Operation) error {
			if op.Kind == OpDiscovery && asked.CompareAndSwap(false, true) {
				runtime.Goexit()
			}
			return nil
		}),
		WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventCallbackExited {
				close(exited)
			}
		}))
	p := dialUDP(t, s)
	p.send(encap.CommandListServices)
	signal(t, exited, "the event of the decision that ended its goroutine")
	p.send(encap.CommandListServices)
	p.answered("the next request")
	decisionsReturned(t, s)
}

// decisionsReturned waits until no decision is counted: a decision's slot
// is released after its reply is sent.
func decisionsReturned(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(testenv.LeakWait)
	for s.udpDecisions.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d decisions counted after they returned", s.udpDecisions.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

// TestUDPDecisionBlocks (C1): while the Authorizer blocks on one peer's
// discovery request, another peer's is answered.
func TestUDPDecisionBlocks(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var asked atomic.Bool
	s := startUDPServer(t, WithAuthorizer(func(_ context.Context, op Operation) error {
		if op.Kind == OpDiscovery && asked.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return nil
	}))
	a, b := dialUDP(t, s), dialUDP(t, s)
	a.send(encap.CommandListServices)
	signal(t, entered, "the decision")
	b.send(encap.CommandListServices)
	b.answered("another peer's request")
	close(release)
	a.answered("the blocked request, once allowed")
}

// TestUDPDecisionBudget (C5): with every decision slot taken, a further
// request is not asked about and is reported as LimitDiscoveryDecisions;
// once the decisions return, requests are answered again.
func TestUDPDecisionBudget(t *testing.T) {
	entered, release := make(chan struct{}, maxUDPDecisions), make(chan struct{})
	limit := make(chan struct{}, 1)
	var hold atomic.Bool
	hold.Store(true)
	s := startUDPServer(t,
		WithAuthorizer(func(_ context.Context, op Operation) error {
			if op.Kind == OpDiscovery && hold.Load() {
				entered <- struct{}{}
				<-release
			}
			return nil
		}),
		WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventLimit && e.Limit == LimitDiscoveryDecisions {
				select {
				case limit <- struct{}{}:
				default:
				}
			}
		}))
	p := dialUDP(t, s)
	for range maxUDPDecisions {
		p.send(encap.CommandListServices)
		signal(t, entered, "a decision")
	}
	p.send(encap.CommandListServices)
	signal(t, limit, "the limit event")
	if n := s.udpDecisions.Load(); n != maxUDPDecisions {
		t.Fatalf("%d decisions counted, want %d", n, maxUDPDecisions)
	}
	hold.Store(false)
	close(release)
	for range maxUDPDecisions {
		p.answered("a released request")
	}
	p.send(encap.CommandListServices)
	p.answered("a request after the release")
}

// TestUDPEventsBounded (C5, C8): while the security events block, the UDP
// socket goes on: at most maxQueuedEvents wait, the others are dropped and
// counted, and discovery is answered.
func TestUDPEventsBounded(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var first sync.Once
	s := startUDPServer(t, WithSecurityEvents(func(e SecurityEvent) {
		if e.Kind == EventMalformed {
			first.Do(func() {
				close(entered)
				<-release
			})
		}
	}))
	p := dialUDP(t, s)
	p.send(encap.CommandNOP)
	signal(t, entered, "the first event")
	const extra = 10
	for range maxQueuedEvents + extra {
		p.send(encap.CommandNOP)
	}
	// Datagrams are read in order: once this one is answered, every
	// malformed one before it was handled.
	p.send(encap.CommandListServices)
	p.answered("discovery while the events block")
	if n := s.DroppedEvents(); n != extra {
		t.Fatalf("%d events dropped, want %d", n, extra)
	}
	close(release)
}

// TestUDPDecisionAbandonedAtClose (C7, C11): Close returns while a
// discovery decision blocks; that decision's goroutine, in the
// application's function, is the only one left. Its late allow answers
// nothing: it is reported as ErrDecisionEnded, and then no goroutine is
// left.
func TestUDPDecisionAbandonedAtClose(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	decided := make(chan error, 1)
	s := startUDPServer(t,
		WithAuthorizer(func(_ context.Context, op Operation) error {
			if op.Kind == OpDiscovery {
				close(entered)
				<-release
			}
			return nil
		}),
		WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventDecision && e.Op == OpDiscovery {
				decided <- e.Err
			}
		}))
	dialUDP(t, s).send(encap.CommandListServices)
	signal(t, entered, "the decision")
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("Close waits for a discovery decision")
	}
	testenv.Abandoned(t, "server.TestUDPDecisionAbandonedAtClose")
	if n := s.udpDecisions.Load(); n != 1 {
		t.Fatalf("%d decisions counted, want the abandoned one", n)
	}
	close(release)
	select {
	case err := <-decided:
		if !errors.Is(err, ErrDecisionEnded) {
			t.Fatalf("late decision %v, want ErrDecisionEnded", err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("the late decision was not reported")
	}
	testenv.NoGoroutine(t, "server.")
	decisionsReturned(t, s)
}

// TestUDPEventsExit (C10): security events that end their goroutine
// (runtime.Goexit) while others wait: those are reported by a new
// goroutine. After Close nothing more is queued.
func TestUDPEventsExit(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var seen atomic.Int32
	reported := make(chan struct{})
	s := startUDPServer(t, WithSecurityEvents(func(e SecurityEvent) {
		if e.Kind != EventMalformed {
			return
		}
		switch seen.Add(1) {
		case 1:
			close(entered)
			<-release
			runtime.Goexit()
		case 3:
			close(reported)
		}
	}))
	p := dialUDP(t, s)
	p.send(encap.CommandNOP)
	signal(t, entered, "the first event")
	p.send(encap.CommandNOP)
	p.send(encap.CommandNOP)
	p.send(encap.CommandListServices)
	p.answered("discovery while the events block")
	close(release)
	signal(t, reported, "the events that waited")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s.udpEvents.push(SecurityEvent{Kind: EventMalformed})
	noUDPWorker(t)
	if n := seen.Load(); n != 3 {
		t.Fatalf("%d events reported, want 3", n)
	}
	if n := s.DroppedEvents(); n != 0 {
		t.Fatalf("%d events dropped", n)
	}
}
