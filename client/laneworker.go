// SPDX-License-Identifier: MIT

package client

import (
	"sync"

	"github.com/otfabric/go-ethernetip/internal/goid"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// laneWorker accounts the deliveries of one of the client's report lanes
// (the drop reports, the packets read) as a worker of the client, from New
// to Shutdown: Shutdown waits for a delivery in progress within its bound
// and counts it as abandoned past it (Client.Abandoned), and no delivery
// starts once the lane was closed. A lane's goroutines (a new one after
// application code ended the previous one with runtime.Goexit) take over
// one another's worker.
type laneWorker struct {
	c *Client
	w *workers.Worker

	mu         sync.Mutex
	delivering bool
	closed     bool
}

func newLaneWorker(c *Client) *laneWorker {
	return &laneWorker{c: c, w: c.wg.Add()}
}

// begin starts a delivery on the calling goroutine and returns its
// goroutine ID, for end; ok is false, and nothing is to be delivered, once
// the lane was closed. A Shutdown called from the delivery's application
// code finds the worker by that ID, and does not wait for itself.
func (l *laneWorker) begin() (id uint64, ok bool) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return 0, false
	}
	l.delivering = true
	l.mu.Unlock()
	id = goid.ID()
	if id != 0 {
		l.c.mu.Lock()
		l.c.reporters[id] = l.w
		l.c.mu.Unlock()
	}
	return id, true
}

// end ends the delivery begin started, also when application code ended
// the goroutine; past close, the worker is done.
func (l *laneWorker) end(id uint64) {
	if id != 0 {
		l.c.mu.Lock()
		delete(l.c.reporters, id)
		l.c.mu.Unlock()
	}
	l.mu.Lock()
	l.delivering = false
	closed := l.closed
	l.mu.Unlock()
	if closed {
		l.c.wg.Done(l.w)
	}
}

// close stops the deliveries: the worker is done now, or when the delivery
// in progress ends.
func (l *laneWorker) close() {
	l.mu.Lock()
	l.closed = true
	delivering := l.delivering
	l.mu.Unlock()
	if !delivering {
		l.c.wg.Done(l.w)
	}
}

// owns reports whether w is the lane's worker.
func (l *laneWorker) owns(w *workers.Worker) bool { return w != nil && w == l.w }
