// SPDX-License-Identifier: MIT

package server

import (
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/otfabric/go-ethernetip/internal/latest"
)

// maxUDPDecisionsPerSender bounds the Authorizer's decisions on UDP
// discovery requests in progress for one sender (discoverySender): an
// eighth of maxUDPDecisions, at least one. A sender whose decisions stall
// therefore holds at most these, and the other places stay for the other
// senders. UDP source addresses can be forged: the share binds senders
// that do not forge theirs, and maxUDPDecisions still bounds the rest.
const maxUDPDecisionsPerSender = max(1, maxUDPDecisions/8)

// discoverySender returns the sender a UDP discovery request counts
// against: its IPv4 address (an IPv4-mapped IPv6 address counts as the
// IPv4 address), or the /64 of its IPv6 address, which one host commonly
// holds whole.
func discoverySender(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	p, _ := a.Prefix(64)
	return p
}

// udpDecisionPlaces admits the Authorizer's decisions on UDP discovery
// requests: at most maxUDPDecisions in progress, maxUDPDecisionsPerSender
// of them for one sender. It holds only the senders with a decision in
// progress (at most maxUDPDecisions).
type udpDecisionPlaces struct {
	mu      sync.Mutex
	senders map[netip.Prefix]int
}

// admit takes a place for a decision of sender, counted in n (the
// server's udpDecisions), or reports the limit that refuses it.
func (p *udpDecisionPlaces) admit(sender netip.Prefix, n *atomic.Int32) (Limit, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// The sender's share first: a sender at its share is refused by it
	// whatever the others do, and the global limit names the senders
	// below their share.
	if p.senders[sender] >= maxUDPDecisionsPerSender {
		return LimitDiscoveryDecisionsPerSender, false
	}
	if n.Load() >= maxUDPDecisions {
		return LimitDiscoveryDecisions, false
	}
	if p.senders == nil {
		p.senders = map[netip.Prefix]int{}
	}
	p.senders[sender]++
	n.Add(1)
	return 0, true
}

// release gives back a place admit took for sender.
func (p *udpDecisionPlaces) release(sender netip.Prefix, n *atomic.Int32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.senders[sender] <= 1 {
		delete(p.senders, sender)
	} else {
		p.senders[sender]--
	}
	n.Add(-1)
}

// DiscoveryRefusals counts the UDP discovery requests the server did not
// answer because of a limit, over its life. Each is also reported to
// WithSecurityEvents (EventLimit), and logged: a goroutine of the server
// logs one entry per limit with the refusals since its previous entry, so
// that a flood of requests neither delays the UDP socket nor chooses how
// often the application's logger runs.
type DiscoveryRefusals struct {
	// Decisions counts the requests that found maxUDPDecisions (32)
	// Authorizer decisions in progress (LimitDiscoveryDecisions).
	Decisions uint64
	// SenderShare counts the requests whose sender had its share of them
	// in progress (LimitDiscoveryDecisionsPerSender).
	SenderShare uint64
	// PendingReplies counts the ListIdentity requests that found 256
	// delayed replies waiting (LimitPendingDiscovery).
	PendingReplies uint64
}

// Reasons of a refused discovery request, in the order of the counters of
// udpRefusals.
const (
	refusedDecisions = iota
	refusedSenderShare
	refusedPendingReplies
	refusedReasons
)

// refusedMessages are the log entries of the reasons.
var refusedMessages = [refusedReasons]string{
	"UDP discovery requests not answered: Authorizer decisions in progress at their limit",
	"UDP discovery requests not answered: the sender's share of Authorizer decisions in progress",
	"UDP discovery requests not answered: delayed replies waiting at their limit",
}

// udpRefusals counts the refused UDP discovery requests and logs them off
// the UDP socket's goroutine, as the client's dropped packets are: the
// socket counts and signals a lane (internal/latest), which does not
// block; the lane's goroutine, a worker of the server's s.wg, logs one
// entry per reason with the count since its previous delivery and the
// latest sender. Shutdown still writes the entries that wait, within its
// bound; an entry that is not written then is not counted as a log entry,
// but every refusal stays counted (DiscoveryRefusals).
type udpRefusals struct {
	s    *Server
	lane *latest.Lane

	mu      sync.Mutex
	total   [refusedReasons]uint64
	pending [refusedReasons]uint64
	latest  [refusedReasons]netip.AddrPort
}

func newUDPRefusals(s *Server) *udpRefusals {
	r := &udpRefusals{s: s}
	r.lane = latest.NewIn(&s.wg, r.deliver)
	return r
}

// add counts a refusal for reason of a request from from.
func (r *udpRefusals) add(reason int, from netip.AddrPort) {
	r.mu.Lock()
	r.total[reason]++
	r.pending[reason]++
	r.latest[reason] = from
	r.mu.Unlock()
	r.lane.Signal()
}

// deliver is the lane's: it logs the refusals counted since its previous
// call, one entry per reason.
func (r *udpRefusals) deliver() {
	r.mu.Lock()
	pending, from := r.pending, r.latest
	r.pending = [refusedReasons]uint64{}
	r.mu.Unlock()
	for i, n := range pending {
		if n > 0 {
			r.s.log.Warn(refusedMessages[i], "count", n, "sender", from[i].String())
		}
	}
}

// DiscoveryRefusals returns the counts of the UDP discovery requests the
// server did not answer because of a limit.
func (s *Server) DiscoveryRefusals() DiscoveryRefusals {
	s.udpRefused.mu.Lock()
	defer s.udpRefused.mu.Unlock()
	t := s.udpRefused.total
	return DiscoveryRefusals{Decisions: t[refusedDecisions], SenderShare: t[refusedSenderShare], PendingReplies: t[refusedPendingReplies]}
}
