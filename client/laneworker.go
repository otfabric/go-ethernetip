// SPDX-License-Identifier: MIT

package client

import (
	"sync"

	"github.com/otfabric/go-ethernetip/internal/workers"
)

// laneWorker accounts the deliveries of one of the client's report lanes
// (the drop reports, the packets read) as a worker of the client, from New
// to Shutdown: Shutdown waits for a delivery in progress within its bound
// and counts it as abandoned past it (Client.Abandoned), and no delivery
// starts once the lane was closed. A lane's goroutines (a new one after
// application code ended the previous one with runtime.Goexit) take over
// one another's worker. A Shutdown called from a delivery's application
// code does not wait for it (workers.Group.Wait, appframe.Inside).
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

// begin starts a delivery on the calling goroutine; it reports false, and
// nothing is to be delivered, once the lane was closed.
func (l *laneWorker) begin() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.delivering = true
	return true
}

// end ends the delivery begin started, also when application code ended
// the goroutine; past close, the worker is done.
func (l *laneWorker) end() {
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
