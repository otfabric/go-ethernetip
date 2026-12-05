// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"sync"

	"github.com/otfabric/go-ethernetip/internal/appframe"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// maxQueuedEvents bounds the security events of the UDP socket waiting
// for WithSecurityEvents; events beyond it are dropped and counted.
const maxQueuedEvents = 64

// eventLane reports security events to WithSecurityEvents on a goroutine
// of its own, a worker of the server's s.wg that calls it inside
// workers.Worker.App, so that the goroutine that detects them runs no
// application code. The server has two: one for the events of the UDP
// socket, one for those of connections that ended (reportLane.push), so
// that neither the UDP socket nor a metrics hook that blocks the report
// lane holds a connection's security event. It holds at most maxQueuedEvents;
// an event that finds it full is dropped and counted
// (Server.DroppedEvents). Shutdown drains it within its bound (drain),
// then stops it (close): the events still queued then, and those pushed
// after it, are dropped and counted. close waits for an idle goroutine,
// which ends at once, never for one inside WithSecurityEvents; s.wg's Wait
// waits for that one within its bound and counts it as abandoned past it,
// and it reports nothing after it.
type eventLane struct {
	s    *Server
	wake chan struct{}

	mu      sync.Mutex
	queue   []SecurityEvent
	calling bool
	closed  bool
	exited  chan struct{} // closed when the goroutine ends; nil without one
	dropped uint64
	// idle is closed, and replaced, each time the lane has nothing left to
	// report; drain waits for it.
	idle chan struct{}
}

// push queues e, or drops and counts it when the lane is full or closed.
// It never blocks.
func (l *eventLane) push(e SecurityEvent) {
	if l.s.opts.events == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || len(l.queue) >= maxQueuedEvents {
		l.dropped++
		return
	}
	l.queue = append(l.queue, e)
	if l.exited == nil {
		l.start()
		return
	}
	l.signal()
}

// signal wakes the lane's goroutine; a wake-up already pending suffices.
func (l *eventLane) signal() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// start starts the lane's goroutine, a worker of s.wg; l.mu is held.
func (l *eventLane) start() {
	l.exited = make(chan struct{})
	go l.run(l.exited, l.s.wg.Add())
}

// run is the lane's goroutine; w is its worker. When WithSecurityEvents
// ends it (runtime.Goexit), a new goroutine reports the events that wait.
func (l *eventLane) run(exited chan struct{}, w *workers.Worker) {
	returned := false
	defer func() {
		l.s.wg.Done(w)
		l.mu.Lock()
		defer l.mu.Unlock()
		l.calling = false
		close(exited)
		l.exited = nil
		if !returned && len(l.queue) > 0 && !l.closed {
			l.start()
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
		e := l.queue[0]
		l.queue = append(l.queue[:0], l.queue[1:]...)
		l.calling = true
		l.mu.Unlock()
		if !w.App(func() { l.s.observe(e) }) {
			// The server stopped, or abandoned this event.
			returned = true
			return
		}
	}
}

// signalIdle wakes the waiters of drain when nothing is left; l.mu is held.
func (l *eventLane) signalIdle() {
	if l.idle != nil && len(l.queue) == 0 && !l.calling {
		close(l.idle)
		l.idle = nil
	}
}

// drain waits until the lane reported what it holds, or ctx ends. Called
// from application code (appframe.Inside), such as a Shutdown from
// WithSecurityEvents, it does not wait for an event in progress, which may
// be its caller's own: it returns at once while one is.
func (l *eventLane) drain(ctx context.Context) {
	self := appframe.Inside()
	l.mu.Lock()
	if (len(l.queue) == 0 && !l.calling) || (self && l.calling) {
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

// close stops the lane; see eventLane. The events still queued are
// dropped and counted.
func (l *eventLane) close() {
	l.mu.Lock()
	l.closed = true
	l.dropped += uint64(len(l.queue))
	l.queue = nil
	exited, calling := l.exited, l.calling
	l.mu.Unlock()
	l.signal()
	if exited != nil && !calling {
		<-exited
	}
}

// DroppedEvents returns the number of security events that were not
// reported to WithSecurityEvents from one of its two queues: the events of
// the UDP socket (malformed datagrams, discovery limits, discovery
// decisions that did not return normally), and the events of connections
// that ended (see WithSecurityEvents). An event is dropped because 64 of
// its queue waited for the calls before them, or because the server closed
// first: Shutdown reports those that wait within its bound, and drops and
// counts those still waiting then and those made after it. Losses of
// other reports are counted apart (DroppedReports).
func (s *Server) DroppedEvents() uint64 {
	return s.udpEvents.droppedCount() + s.connEvents.droppedCount()
}

// droppedCount returns the number of events l dropped.
func (l *eventLane) droppedCount() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dropped
}
