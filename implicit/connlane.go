// SPDX-License-Identifier: MIT

package implicit

import (
	"sync"

	"github.com/otfabric/go-ethernetip/internal/workers"
)

// connLane runs the calls of an endpoint's Conn that change its state
// (JoinGroup, LeaveGroup, Close) when the Conn is the application's (not a
// *net.UDPConn): application code, run in order on one goroutine of the
// endpoint's connWG group inside workers.Worker.App, so that it never runs
// under the endpoint's lock or on the caller of Close and Shutdown, and so
// that Shutdown stops waiting for it at its bound and counts it.
//
// The queue holds at most one operation per membership change and one
// Close: it is bounded by the endpoint's connections, and by
// maxPendingJoins for joins that have not returned.
type connLane struct {
	w *workers.Worker

	mu     sync.Mutex
	ops    []func()
	ended  bool          // Close queued: the lane's last operation
	signal chan struct{} // capacity 1: ops were queued
}

// newConnLane starts the lane of e on a worker of e's lanes group.
func newConnLane(e *Endpoint) *connLane {
	l := &connLane{w: e.connWG.Add(), signal: make(chan struct{}, 1)}
	go l.run(e)
	return l
}

// add queues op; last makes it the lane's last operation. The endpoint
// queues nothing after its Close (it is closed under its lock first).
func (l *connLane) add(op func(), last bool) {
	l.mu.Lock()
	l.ops = append(l.ops, op)
	l.ended = last
	if last {
		l.w.Owe(true)
	}
	l.mu.Unlock()
	select {
	case l.signal <- struct{}{}:
	default:
	}
}

// run runs the operations as they are queued, until the last one. Once a
// Shutdown abandoned the lane (App reports false), no other operation
// starts on it but the last, which Shutdown queued before it waited: the
// Close of the Conn, which the endpoint owes the application. It runs when
// the abandoned call returned (workers.Worker.AfterWait).
func (l *connLane) run(e *Endpoint) {
	defer e.connWG.Done(l.w)
	for range l.signal {
		l.mu.Lock()
		ops, ended := l.ops, l.ended
		l.ops = nil
		l.mu.Unlock()
		for i, op := range ops {
			if ended && i == len(ops)-1 {
				l.w.Owe(false) // App runs the release itself
			}
			if l.w.App(op) {
				continue
			}
			if ended && i == len(ops)-1 {
				return // the last operation ran
			}
			l.mu.Lock()
			rest := append(ops[i+1:], l.ops...)
			ended = l.ended
			l.ops = nil
			l.mu.Unlock()
			if ended {
				l.w.AfterWait(rest[len(rest)-1])
			}
			return
		}
		if ended {
			return
		}
	}
}
