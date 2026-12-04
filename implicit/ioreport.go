// SPDX-License-Identifier: MIT

package implicit

import (
	"sync"

	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/latest"
)

// maxIOReports is the number of datagrams sent and received that wait for
// IOMetrics.OnIOSent and OnIOReceived; those beyond are not reported, and
// counted (EndpointStats.IOReportsDropped).
const maxIOReports = 1024

// ioReport is one datagram for IOMetrics: sent or received, on the
// connection with ID connID, size octets.
type ioReport struct {
	connID uint32
	size   int32
	sent   bool
}

// ioReports reports the datagrams the endpoint's connections send and
// receive to IOMetrics.OnIOSent and OnIOReceived off the cyclic goroutines
// (the receiving goroutine, shared by every connection of the endpoint, and
// each connection's production goroutine, shared by the listeners of a
// multicast production): those goroutines put the datagram in a ring of
// fixed size and signal a lane (internal/latest), which neither blocks
// nor allocates. The lane's goroutine calls the hooks, one call per
// datagram, in the order the datagrams were put. A datagram that finds the
// ring full is not reported and is counted; the endpoint's and the
// connections' counters (Stats) count every datagram.
type ioReports struct {
	e    *Endpoint
	lane *latest.Lane

	mu      sync.Mutex
	ring    [maxIOReports]ioReport
	head, n int
	dropped uint64
	// batch is the lane's copy of the ring, so that the hooks run without
	// mu; only the lane's goroutine uses it.
	batch [maxIOReports]ioReport
}

func newIOReports(e *Endpoint) *ioReports {
	r := &ioReports{e: e}
	r.lane = latest.New(r.deliver)
	return r
}

// add puts a datagram in the ring and signals the lane, or counts it when
// the ring is full. It never blocks on application code and never
// allocates.
func (r *ioReports) add(connID uint32, size int, sent bool) {
	r.mu.Lock()
	if r.n == maxIOReports {
		r.dropped++
		r.mu.Unlock()
		return
	}
	r.ring[(r.head+r.n)%maxIOReports] = ioReport{connID: connID, size: int32(min(size, 1<<30)), sent: sent}
	r.n++
	r.mu.Unlock()
	r.lane.Signal()
}

// deliver is the lane's: it takes the datagrams put so far and calls the
// hooks for each.
func (r *ioReports) deliver() {
	r.mu.Lock()
	n := r.n
	for i := range n {
		r.batch[i] = r.ring[(r.head+i)%maxIOReports]
	}
	r.head, r.n = (r.head+n)%maxIOReports, 0
	r.mu.Unlock()
	m := r.e.metrics
	i := 0
	defer func() {
		if i < n {
			// A hook ended the goroutine (runtime.Goexit) at datagram i:
			// the rest of the batch is not reported, and is counted.
			r.mu.Lock()
			r.dropped += uint64(n - i - 1)
			r.mu.Unlock()
		}
	}()
	for ; i < n; i++ {
		d := r.batch[i]
		if d.sent {
			callback.Do(r.e.log, "IOMetrics.OnIOSent", func() { m.OnIOSent(d.connID, int(d.size)) })
		} else {
			callback.Do(r.e.log, "IOMetrics.OnIOReceived", func() { m.OnIOReceived(d.connID, int(d.size)) })
		}
	}
}

// close stops the lane, without waiting for a call in progress; the
// datagrams still waiting are counted as not reported.
func (r *ioReports) close() {
	r.lane.Close()
	r.mu.Lock()
	r.dropped += uint64(r.n)
	r.n = 0
	r.mu.Unlock()
}

// droppedReports returns the datagrams not reported.
func (r *ioReports) droppedReports() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped
}
