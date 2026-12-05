// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"net"
	"sync"

	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/latest"
)

// maxPacketReports is the number of packets read that wait for
// Metrics.OnPacketReceived; those beyond are not reported, and counted
// (DropStats.ReportsDropped).
const maxPacketReports = 1024

// packetReport is one packet read for Metrics.OnPacketReceived.
type packetReport struct {
	remote net.Addr
	cmd    encap.Command
	size   int32
}

// packetReports reports the packets the session's reader reads to
// Metrics.OnPacketReceived off the reader: the reader puts the packet in a
// ring of fixed size and signals a lane (internal/latest), which neither
// blocks nor allocates. The lane's goroutine calls the hook, one call per
// packet, in the order the packets were read. A packet that finds the ring
// full is not reported and is counted.
type packetReports struct {
	c    *Client
	lane *latest.Lane
	lw   *laneWorker

	mu         sync.Mutex
	ring       [maxPacketReports]packetReport
	head, n    int
	dropped    uint64
	delivering bool
	// idle is closed, and set to nil, when nothing waits and no call is in
	// progress; drain waits for it.
	idle chan struct{}
	// batch is the lane's copy of the ring, so that the hook runs without
	// mu; only the lane's goroutine uses it.
	batch [maxPacketReports]packetReport
}

func newPacketReports(c *Client) *packetReports {
	r := &packetReports{c: c, lw: newLaneWorker(c)}
	r.lane = latest.New(r.deliver)
	return r
}

// add puts a packet in the ring and signals the lane, or counts it when the
// ring is full.
func (r *packetReports) add(remote net.Addr, cmd encap.Command, size int) {
	r.mu.Lock()
	if r.n == maxPacketReports {
		r.dropped++
		r.mu.Unlock()
		return
	}
	r.ring[(r.head+r.n)%maxPacketReports] = packetReport{remote: remote, cmd: cmd, size: int32(min(size, 1<<30))}
	r.n++
	r.mu.Unlock()
	r.lane.Signal()
}

// deliver is the lane's: it takes the packets put so far and calls the hook
// for each, as application code of the lane's worker.
func (r *packetReports) deliver() {
	id, ok := r.lw.begin()
	if !ok {
		return
	}
	defer r.lw.end(id)
	r.mu.Lock()
	n := r.n
	for i := range n {
		r.batch[i] = r.ring[(r.head+i)%maxPacketReports]
		r.ring[(r.head+i)%maxPacketReports] = packetReport{}
	}
	r.head, r.n = (r.head+n)%maxPacketReports, 0
	r.delivering = true
	r.mu.Unlock()
	m := r.c.opts.metrics
	called := 0 // the hooks started
	defer func() {
		r.mu.Lock()
		// The hook ended the goroutine (runtime.Goexit), or Shutdown
		// abandoned it or stopped the client: the rest of the batch is not
		// reported, and is counted.
		r.dropped += uint64(n - called)
		clear(r.batch[:n])
		r.delivering = false
		r.signalIdle()
		r.mu.Unlock()
	}()
	for i := range n {
		p := r.batch[i]
		if !r.lw.w.App(func() {
			called++
			r.c.call("Metrics.OnPacketReceived", func() { m.OnPacketReceived(p.remote, p.cmd, int(p.size)) })
		}) {
			return
		}
	}
}

// signalIdle wakes drain when nothing is left; r.mu is held.
func (r *packetReports) signalIdle() {
	if r.idle != nil && r.n == 0 && !r.delivering {
		close(r.idle)
		r.idle = nil
	}
}

// drain waits until the packets put so far were reported, or ctx ends.
func (r *packetReports) drain(ctx context.Context) {
	r.mu.Lock()
	if r.n == 0 && !r.delivering {
		r.mu.Unlock()
		return
	}
	if r.idle == nil {
		r.idle = make(chan struct{})
	}
	idle := r.idle
	r.mu.Unlock()
	select {
	case <-idle:
	case <-ctx.Done():
	}
}

// close stops the lane; the packets still waiting are counted as not
// reported. Shutdown waits for a call in progress within its bound.
func (r *packetReports) close() {
	r.lane.Close()
	r.lw.close()
	r.mu.Lock()
	r.dropped += uint64(r.n)
	clear(r.ring[:])
	r.n = 0
	r.signalIdle()
	r.mu.Unlock()
}

// droppedReports returns the packets not reported.
func (r *packetReports) droppedReports() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped
}
