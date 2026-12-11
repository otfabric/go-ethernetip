// SPDX-License-Identifier: MIT

package implicit

import (
	"net"
	"net/netip"
	"sync"

	ethernetip "github.com/otfabric/go-ethernetip"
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
// goroutine, a worker of the endpoint's lanes group, calls OnIODropped
// inside its App once per reason with drops since its previous call; the
// drops beyond the first are counted as coalesced
// (EndpointStats.DropReportsCoalesced). Drops not reported because the
// reports closed first, or because a call ended its goroutine
// (runtime.Goexit) before their reason's turn, are counted as dropped
// (EndpointStats.DropReportsDropped).
type dropReports struct {
	e    *Endpoint
	lane *latest.Lane

	mu        sync.Mutex
	pending   [len(dropReasons)]uint64
	last      [len(dropReasons)]netip.AddrPort
	lastID    [len(dropReasons)]uint32
	coalesced uint64
	dropped   uint64
	closed    bool
}

func newDropReports(e *Endpoint) *dropReports {
	r := &dropReports{e: e}
	r.lane = latest.NewIn(&e.lanes, r.deliver)
	return r
}

// add counts a drop for reason from from, of the datagram with connection
// ID id, and signals the lane; once the reports are closed, it counts the
// drop as not reported.
func (r *dropReports) add(from netip.AddrPort, id uint32, reason string) {
	i := 0
	for i < len(dropReasons)-1 && dropReasons[i] != reason {
		i++
	}
	r.mu.Lock()
	if r.closed {
		r.dropped++
		r.mu.Unlock()
		return
	}
	r.pending[i]++
	r.last[i] = from
	r.lastID[i] = id
	r.mu.Unlock()
	r.lane.Signal()
}

// deliver is the lane's: it takes the drops counted so far and calls
// OnIODropped once for each reason among them, with the latest address,
// as long as the reports are not closed: no call starts once
// Endpoint.Close returned.
func (r *dropReports) deliver() {
	r.mu.Lock()
	pending, last, ids := r.pending, r.last, r.lastID
	r.pending = [len(dropReasons)]uint64{}
	r.mu.Unlock()
	m := r.e.metrics
	mc, withID := m.(ethernetip.IODropConnMetrics)
	i := 0
	defer func() {
		// The drops whose reason was not reported: the reports closed, or
		// a call ended the goroutine (runtime.Goexit) at reason i.
		var n uint64
		for _, p := range pending[i:] {
			n += p
		}
		r.mu.Lock()
		r.dropped += n
		r.mu.Unlock()
	}()
	for ; i < len(pending); i++ {
		n := pending[i]
		if n == 0 {
			continue
		}
		if !r.take(n) {
			return
		}
		pending[i] = 0
		from, id, reason := last[i], ids[i], dropReasons[i]
		if withID {
			callback.Do(r.e.laneLog, "IOMetrics.OnIODroppedConn", func() { mc.OnIODroppedConn(net.UDPAddrFromAddrPort(from), id, reason) })
		} else {
			callback.Do(r.e.laneLog, "IOMetrics.OnIODropped", func() { m.OnIODropped(net.UDPAddrFromAddrPort(from), reason) })
		}
	}
}

// take reports whether n drops of one reason are to be reported, and then
// counts those beyond the first as coalesced; it reports false once the
// reports are closed.
func (r *dropReports) take(n uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.coalesced += n - 1
	return true
}

// close stops the reports: the drops still waiting, and those counted
// later, are counted as not reported. A call in progress is not waited for
// here: the endpoint's lanes group is, within its bound.
func (r *dropReports) close() {
	r.mu.Lock()
	r.closed = true
	for i, n := range r.pending {
		r.dropped += n
		r.pending[i] = 0
	}
	r.mu.Unlock()
	r.lane.Close()
}

// counts returns the drops OnIODropped was not called for because one call
// covered them with others, and those it was not called for at all.
func (r *dropReports) counts() (coalesced, dropped uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.coalesced, r.dropped
}
