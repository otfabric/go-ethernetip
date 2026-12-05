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
// nor allocates. The lane's goroutine, a worker of the endpoint's lanes
// group, calls the hooks inside its App, one call per datagram, in the
// order the datagrams were put. A datagram that finds the ring full, or
// the reports closed, is not reported and is counted; the endpoint's and
// the connections' counters (Stats) count every datagram.
type ioReports struct {
	e    *Endpoint
	lane *latest.Lane

	mu      sync.Mutex
	ring    [maxIOReports]ioReport
	head, n int
	dropped uint64
	closed  bool
	// batch is the lane's copy of the ring, so that the hooks run without
	// mu; only the lane's goroutine uses it.
	batch [maxIOReports]ioReport
}

func newIOReports(e *Endpoint) *ioReports {
	r := &ioReports{e: e}
	r.lane = latest.NewIn(&e.lanes, r.deliver)
	return r
}

// add puts a datagram in the ring and signals the lane, or counts it when
// the ring is full or the reports closed. It never blocks on application
// code and never allocates.
func (r *ioReports) add(connID uint32, size int, sent bool) {
	r.mu.Lock()
	if r.n == maxIOReports || r.closed {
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
// hooks for each, as long as the reports are not closed: the rest of the
// batch is then counted as not reported, so that no hook is called once
// Endpoint.Close returned.
func (r *ioReports) deliver() {
	r.mu.Lock()
	n := r.n
	for i := range n {
		r.batch[i] = r.ring[(r.head+i)%maxIOReports]
	}
	r.head, r.n = (r.head+n)%maxIOReports, 0
	r.mu.Unlock()
	m := r.e.metrics
	i, finished := 0, false
	defer func() {
		if !finished {
			// A hook ended the goroutine (runtime.Goexit) at datagram i:
			// the rest of the batch is not reported, and is counted.
			r.drop(n - i - 1)
		}
	}()
	for ; i < n; i++ {
		if r.isClosed() {
			r.drop(n - i)
			break
		}
		d := r.batch[i]
		if d.sent {
			callback.Do(r.e.laneLog, "IOMetrics.OnIOSent", func() { m.OnIOSent(d.connID, int(d.size)) })
		} else {
			callback.Do(r.e.laneLog, "IOMetrics.OnIOReceived", func() { m.OnIOReceived(d.connID, int(d.size)) })
		}
	}
	finished = true
}

// isClosed reports whether close was called.
func (r *ioReports) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

// drop counts n datagrams as not reported.
func (r *ioReports) drop(n int) {
	r.mu.Lock()
	r.dropped += uint64(n)
	r.mu.Unlock()
}

// close stops the reports: the datagrams still waiting, and those put
// later, are counted as not reported. A call in progress is not waited for
// here: the endpoint's lanes group is, within its bound.
func (r *ioReports) close() {
	r.mu.Lock()
	r.closed = true
	r.dropped += uint64(r.n)
	r.n = 0
	r.mu.Unlock()
	r.lane.Close()
}

// droppedReports returns the datagrams not reported.
func (r *ioReports) droppedReports() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped
}
