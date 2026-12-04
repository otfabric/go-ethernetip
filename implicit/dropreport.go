// SPDX-License-Identifier: MIT

package implicit

import (
	"net"
	"net/netip"
	"sync"

	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/latest"
)

// dropReasons are the reasons OnIODropped reports, in the order of the
// counters of dropReports.
var dropReasons = [...]string{DropMalformed, DropUnknownConnection, DropWrongSource, DropWrongSize, DropOldSequence}

// dropReports reports the datagrams the endpoint drops to
// IOMetrics.OnIODropped off the receiving goroutine (engineering policy
// 1.8, real-time cyclic paths): the receiving goroutine counts the drop
// per reason, keeps the address of the latest, and signals a lane
// (internal/latest), which neither blocks nor allocates. The lane's
// goroutine calls OnIODropped once per reason with drops since its
// previous call; the drops beyond the first are counted as coalesced
// (EndpointStats.DropReportsCoalesced).
type dropReports struct {
	e    *Endpoint
	lane *latest.Lane

	mu        sync.Mutex
	pending   [len(dropReasons)]uint64
	last      [len(dropReasons)]netip.AddrPort
	coalesced uint64
}

func newDropReports(e *Endpoint) *dropReports {
	r := &dropReports{e: e}
	r.lane = latest.New(r.deliver)
	return r
}

// add counts a drop for reason from from and signals the lane.
func (r *dropReports) add(from netip.AddrPort, reason string) {
	i := 0
	for i < len(dropReasons)-1 && dropReasons[i] != reason {
		i++
	}
	r.mu.Lock()
	r.pending[i]++
	r.last[i] = from
	r.mu.Unlock()
	r.lane.Signal()
}

// deliver is the lane's: it takes the drops counted so far and calls
// OnIODropped once for each reason among them, with the latest address.
func (r *dropReports) deliver() {
	var pending [len(dropReasons)]uint64
	var last [len(dropReasons)]netip.AddrPort
	r.mu.Lock()
	pending, last = r.pending, r.last
	r.pending = [len(dropReasons)]uint64{}
	for _, n := range pending {
		if n > 1 {
			r.coalesced += n - 1
		}
	}
	r.mu.Unlock()
	m := r.e.metrics
	for i, n := range pending {
		if n == 0 {
			continue
		}
		from, reason := last[i], dropReasons[i]
		callback.Do(r.e.log, "IOMetrics.OnIODropped", func() { m.OnIODropped(net.UDPAddrFromAddrPort(from), reason) })
	}
}

// coalescedDrops returns the drops OnIODropped was not called for because
// one call covered them with others.
func (r *dropReports) coalescedDrops() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.coalesced
}
