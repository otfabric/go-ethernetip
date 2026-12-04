// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// heldDiscovery is an Authorizer that holds the UDP discovery decisions of
// senders other than loopback until release is closed, and then refuses
// them (their addresses are documentation addresses: nothing is sent
// there); loopback requests are allowed at once, unless holdLoopback. It
// records the decisions that started and the limits reported.
type heldDiscovery struct {
	release      chan struct{}
	once         sync.Once
	holdLoopback bool

	mu      sync.Mutex
	entered map[netip.Addr]int // by sender address (unmapped)
	limits  map[Limit]int
	limited []netip.Addr // the senders of the limit events, in order
}

func newHeldDiscovery() *heldDiscovery {
	return &heldDiscovery{release: make(chan struct{}), entered: map[netip.Addr]int{}, limits: map[Limit]int{}}
}

// free returns the decisions held, and those to come.
func (h *heldDiscovery) free() { h.once.Do(func() { close(h.release) }) }

func (h *heldDiscovery) options() []Option {
	return []Option{
		WithAuthorizer(func(_ context.Context, op Operation) error {
			if op.Kind != OpDiscovery {
				return nil
			}
			a := op.Peer.Remote.(*net.UDPAddr).AddrPort().Addr().Unmap()
			h.mu.Lock()
			h.entered[a]++
			h.mu.Unlock()
			if a.IsLoopback() && !h.holdLoopback {
				return nil
			}
			<-h.release
			if a.IsLoopback() {
				return nil
			}
			return errors.New("refused")
		}),
		WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind != EventLimit {
				return
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			h.limits[e.Limit]++
			h.limited = append(h.limited, e.Peer.Remote.(*net.UDPAddr).AddrPort().Addr().Unmap())
		}),
	}
}

// settled waits until n requests either started a decision or were
// reported at a limit.
func (h *heldDiscovery) settled(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(testenv.LeakWait)
	for {
		h.mu.Lock()
		got := len(h.limited)
		for _, k := range h.entered {
			got += k
		}
		h.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			h.mu.Lock()
			defer h.mu.Unlock()
			t.Fatalf("%d of %d requests decided or refused: entered %v, limits %v", got, n, h.entered, h.limits)
		}
		time.Sleep(time.Millisecond)
	}
}

func (h *heldDiscovery) counts() (map[netip.Addr]int, map[Limit]int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, l := map[netip.Addr]int{}, map[Limit]int{}
	for k, v := range h.entered {
		e[k] = v
	}
	for k, v := range h.limits {
		l[k] = v
	}
	return e, l
}

// inject serves a ListServices request from from as if it had arrived on
// the server's UDP socket: other senders than the loopback address the
// test's sockets have.
func inject(s *Server, from netip.AddrPort) {
	b, _ := encap.Packet{Header: encap.Header{Command: encap.CommandListServices}}.Encode()
	s.serveDatagram(s.udp, b, from)
}

func doc4(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}) }

// TestUDPSenderShare (C5): one sender whose discovery decisions stall
// holds at most maxUDPDecisionsPerSender of them; its further requests are
// not asked about, and are reported (LimitDiscoveryDecisionsPerSender) and
// counted. Once its decisions return, it is answered again.
func TestUDPSenderShare(t *testing.T) {
	h := newHeldDiscovery()
	h.holdLoopback = true
	s := startUDPServer(t, h.options()...)
	defer decisionsReturned(t, s)
	defer h.free()
	p := dialUDP(t, s)
	const sent = 10
	for range sent {
		p.send(encap.CommandListServices)
	}
	h.settled(t, sent)
	entered, limits := h.counts()
	loop := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if entered[loop] != maxUDPDecisionsPerSender || limits[LimitDiscoveryDecisionsPerSender] != sent-maxUDPDecisionsPerSender {
		t.Fatalf("decisions %v, limits %v: want %d decisions and %d refused at the sender's share",
			entered, limits, maxUDPDecisionsPerSender, sent-maxUDPDecisionsPerSender)
	}
	if n := s.udpDecisions.Load(); n != maxUDPDecisionsPerSender {
		t.Fatalf("%d decisions counted, want %d", n, maxUDPDecisionsPerSender)
	}
	if r := s.DiscoveryRefusals(); r.SenderShare != sent-maxUDPDecisionsPerSender || r.Decisions != 0 {
		t.Fatalf("refusals %+v", r)
	}
	h.free()
	for range maxUDPDecisionsPerSender {
		p.answered("a released request")
	}
	decisionsReturned(t, s)
	p.send(encap.CommandListServices)
	p.answered("a request after the release")
}

// TestUDPSenderShareLeavesOthers (C5): while one sender's discovery
// decisions stall and it goes on sending, another sender is answered.
func TestUDPSenderShareLeavesOthers(t *testing.T) {
	h := newHeldDiscovery()
	s := startUDPServer(t, h.options()...)
	defer decisionsReturned(t, s)
	defer h.free()
	const flood = maxUDPDecisions + 8
	for i := range flood {
		inject(s, netip.AddrPortFrom(doc4(1), uint16(40000+i)))
	}
	h.settled(t, flood)
	p := dialUDP(t, s)
	p.send(encap.CommandListServices)
	p.answered("another sender's request")
}

// TestUDPDecisionBudget (C5): eight senders with stalled decisions fill
// the maxUDPDecisions places, maxUDPDecisionsPerSender each; a ninth
// sender's request is not asked about and is reported as
// LimitDiscoveryDecisions; once the decisions return, it is answered.
func TestUDPDecisionBudget(t *testing.T) {
	h := newHeldDiscovery()
	s := startUDPServer(t, h.options()...)
	defer decisionsReturned(t, s)
	defer h.free()
	const senders, each = 8, maxUDPDecisionsPerSender + 1
	for i := 1; i <= senders; i++ {
		for j := range each {
			inject(s, netip.AddrPortFrom(doc4(i), uint16(40000+j)))
		}
	}
	h.settled(t, senders*each)
	entered, limits := h.counts()
	for i := 1; i <= senders; i++ {
		if entered[doc4(i)] != maxUDPDecisionsPerSender {
			t.Fatalf("decisions by sender %v, limits %v: want %d of each", entered, limits, maxUDPDecisionsPerSender)
		}
	}
	if limits[LimitDiscoveryDecisionsPerSender] != senders || s.udpDecisions.Load() != maxUDPDecisions {
		t.Fatalf("limits %v, %d decisions: want %d refused at a sender's share and %d decisions",
			limits, s.udpDecisions.Load(), senders, maxUDPDecisions)
	}
	p := dialUDP(t, s)
	p.send(encap.CommandListServices)
	h.settled(t, senders*each+1)
	if _, limits = h.counts(); limits[LimitDiscoveryDecisions] != 1 {
		t.Fatalf("limits %v: want the ninth sender refused at the places", limits)
	}
	if r := s.DiscoveryRefusals(); r.Decisions != 1 || r.SenderShare != senders {
		t.Fatalf("refusals %+v", r)
	}
	h.free()
	decisionsReturned(t, s)
	p.send(encap.CommandListServices)
	p.answered("a request after the release")
}

// TestUDPSenderShareIPv6Prefix: the senders of an IPv6 /64 share one
// sender's places, another /64 has its own, and an IPv4-mapped IPv6
// address counts as its IPv4 address.
func TestUDPSenderShareIPv6Prefix(t *testing.T) {
	h := newHeldDiscovery()
	s := startUDPServer(t, h.options()...)
	defer decisionsReturned(t, s)
	defer h.free()
	a1, a2 := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::ffff:2")
	b := netip.MustParseAddr("2001:db8:0:1::1")
	v4, mapped := doc4(9), netip.AddrFrom16(doc4(9).As16())
	for i := range 3 {
		for _, a := range []netip.Addr{a1, a2, b, v4, mapped} {
			inject(s, netip.AddrPortFrom(a, uint16(40000+i)))
		}
	}
	h.settled(t, 15)
	entered, limits := h.counts()
	if n := entered[a1] + entered[a2]; n != maxUDPDecisionsPerSender {
		t.Errorf("%d decisions for one /64, want %d (%v)", n, maxUDPDecisionsPerSender, entered)
	}
	if entered[b] != 3 {
		t.Errorf("%d decisions for another /64, want 3 (%v)", entered[b], entered)
	}
	if entered[v4] != maxUDPDecisionsPerSender {
		t.Errorf("%d decisions for an IPv4 address and its mapped form, want %d (%v)", entered[v4], maxUDPDecisionsPerSender, entered)
	}
	if limits[LimitDiscoveryDecisionsPerSender] != 4 {
		t.Errorf("limits %v, want 4 refused at a sender's share", limits)
	}
}

// refusalLogger is a Logger that records the entries about refused UDP
// discovery requests and blocks on the first until release is closed.
type refusalLogger struct {
	ethernetip.Logger
	entered, release chan struct{}
	once             sync.Once

	mu    sync.Mutex
	lines []string
}

func (l *refusalLogger) Warnf(format string, args ...any) {
	m := fmt.Sprintf(format, args...)
	if !strings.Contains(m, "UDP discovery requests not answered") {
		return
	}
	l.mu.Lock()
	l.lines = append(l.lines, m)
	l.mu.Unlock()
	l.once.Do(func() {
		close(l.entered)
		<-l.release
	})
}

// logged returns the sum of the counts of the entries.
func (l *refusalLogger) logged() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, m := range l.lines {
		if c := regexp.MustCompile(`count=(\d+)`).FindStringSubmatch(m); c != nil {
			k, _ := strconv.Atoi(c[1])
			n += k
		}
	}
	return n
}

// TestUDPRefusalsLoggedOffSocket (C1, C5): the refused discovery requests
// are counted and logged off the UDP socket's goroutine: while the
// application's logger blocks on that entry, the socket goes on refusing
// and answering, and the refusals meanwhile are logged together after it.
func TestUDPRefusalsLoggedOffSocket(t *testing.T) {
	h := newHeldDiscovery()
	log := &refusalLogger{Logger: ethernetip.NopLogger(), entered: make(chan struct{}), release: make(chan struct{})}
	s := startUDPServer(t, append(h.options(), WithLogger(log))...)
	defer decisionsReturned(t, s)
	defer h.free()
	var released sync.Once
	release := func() { released.Do(func() { close(log.release) }) }
	defer release()
	const first, more = maxUDPDecisionsPerSender + 3, 10
	for i := range first {
		inject(s, netip.AddrPortFrom(doc4(1), uint16(40000+i)))
	}
	signal(t, log.entered, "the log entry of the refusals")
	for i := range more {
		inject(s, netip.AddrPortFrom(doc4(1), uint16(41000+i)))
	}
	p := dialUDP(t, s)
	p.send(encap.CommandListServices)
	p.answered("another sender's request while the log blocks")
	if r := s.DiscoveryRefusals(); r.SenderShare != first-maxUDPDecisionsPerSender+more {
		t.Fatalf("refusals %+v, want %d at the sender's share", r, first-maxUDPDecisionsPerSender+more)
	}
	release()
	deadline := time.Now().Add(testenv.LeakWait)
	for log.logged() != first-maxUDPDecisionsPerSender+more {
		if time.Now().After(deadline) {
			t.Fatalf("%d refusals logged, want %d", log.logged(), first-maxUDPDecisionsPerSender+more)
		}
		time.Sleep(time.Millisecond)
	}
}
