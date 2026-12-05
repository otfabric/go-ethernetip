// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net"
	"sync"

	ethernetip "github.com/otfabric/go-ethernetip"
)

// maxQueuedReports bounds the reports of ended connections waiting for the
// report lane; reports beyond it are dropped and counted.
const maxQueuedReports = 64

// closedReport is the report of a connection that ended. For a CIP
// connection: a log entry, a security event and
// ServerMetrics.OnConnectionClosed. For a TCP connection (end set): the
// security event end and Metrics.OnDisconnect.
type closedReport struct {
	peer   Peer
	remote net.Addr
	info   ethernetip.ConnectionInfo
	err    error
	end    SecurityEventKind
}

// reportLane reports ended connections on a goroutine of its own, so that
// the goroutine that ended them (a Class 3 inactivity timer, an I/O
// connection's watchdog, the session goroutine of a TCP connection that
// ended) runs no application code and holds nothing while that code runs. It holds at most maxQueuedReports; a report that finds it
// full is dropped and counted (Server.DroppedReports). At most one goroutine
// runs the application's code, whatever the number of connections that end.
// close stops it: it waits for an idle goroutine, which ends at once, never
// for one inside application code, which is counted (calling) until it
// returns and reports nothing after it.
type reportLane struct {
	s    *Server
	wake chan struct{}

	mu      sync.Mutex
	queue   []closedReport
	calling bool
	closed  bool
	exited  chan struct{} // closed when the goroutine ends; nil without one
	dropped uint64
	// idle is closed, and replaced, each time the lane has nothing left to
	// report; drain waits for it.
	idle chan struct{}
}

func newReportLane(s *Server) *reportLane {
	return &reportLane{s: s, wake: make(chan struct{}, 1)}
}

// push queues r, or drops and counts it when the lane is full or closed.
// It never blocks.
func (l *reportLane) push(r closedReport) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || len(l.queue) >= maxQueuedReports {
		l.dropped++
		return
	}
	l.queue = append(l.queue, r)
	if l.exited == nil {
		l.exited = make(chan struct{})
		go l.run(l.exited)
		return
	}
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// run is the lane's goroutine. When application code ends it
// (runtime.Goexit), a new goroutine reports what waits.
func (l *reportLane) run(exited chan struct{}) {
	returned := false
	defer func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.calling = false
		close(exited)
		l.exited = nil
		if !returned && len(l.queue) > 0 && !l.closed {
			l.exited = make(chan struct{})
			go l.run(l.exited)
			return
		}
		l.signalIdle()
	}()
	for {
		l.mu.Lock()
		for len(l.queue) == 0 && !l.closed {
			l.calling = false
			l.signalIdle()
			l.mu.Unlock()
			<-l.wake
			l.mu.Lock()
		}
		if l.closed {
			l.mu.Unlock()
			returned = true
			return
		}
		r := l.queue[0]
		l.queue = append(l.queue[:0], l.queue[1:]...)
		l.calling = true
		l.mu.Unlock()
		if r.end != 0 {
			l.s.reportEnd(r)
		} else {
			l.s.cm.reportClosed(r)
		}
	}
}

// signalIdle wakes the waiters of drain when nothing is left; l.mu is held.
func (l *reportLane) signalIdle() {
	if l.idle != nil && len(l.queue) == 0 && !l.calling {
		close(l.idle)
		l.idle = nil
	}
}

// drain waits until the lane reported what it holds, or ctx ends.
func (l *reportLane) drain(ctx context.Context) {
	l.mu.Lock()
	if len(l.queue) == 0 && !l.calling {
		l.mu.Unlock()
		return
	}
	if l.idle == nil {
		l.idle = make(chan struct{})
	}
	idle := l.idle
	l.mu.Unlock()
	select {
	case <-idle:
	case <-ctx.Done():
	}
}

// close stops the lane; see reportLane. The reports still queued are
// dropped and counted.
func (l *reportLane) close() {
	l.mu.Lock()
	l.closed = true
	l.dropped += uint64(len(l.queue))
	l.queue = nil
	exited, calling := l.exited, l.calling
	l.mu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default:
	}
	if exited != nil && !calling {
		<-exited
	}
}

// inProgress reports whether application code runs on the lane.
func (l *reportLane) inProgress() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calling
}

// DroppedReports returns the number of ended connections whose report (the
// log entry, the security event EventCIPConnectionClosed and
// ServerMetrics.OnConnectionClosed), or TCP connections whose end (the
// security event that reports it and Metrics.OnDisconnect), was not
// reported: because 64 reports waited for the ones before them, or because
// the server closed first. The reports of CIP connections that end on a
// goroutine of the server's (by timeout) or with their TCP connection, and
// those of TCP connections that end while the server serves, wait in that
// queue; see WithSecurityEvents.
func (s *Server) DroppedReports() uint64 {
	s.reports.mu.Lock()
	defer s.reports.mu.Unlock()
	return s.reports.dropped
}
