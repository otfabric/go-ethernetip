// SPDX-License-Identifier: MIT

package server

import (
	"sync"

	"github.com/otfabric/go-ethernetip/internal/workers"
)

// maxQueuedEvents bounds the security events of the UDP socket waiting
// for WithSecurityEvents; events beyond it are dropped and counted.
const maxQueuedEvents = 64

// eventLane reports security events to WithSecurityEvents on a goroutine
// of its own, a worker of the server's s.wg that calls it inside
// workers.Worker.App, so that the goroutine that detects them (the UDP
// socket's) runs no application code. It holds at most maxQueuedEvents;
// an event that finds it full is dropped and counted
// (Server.DroppedEvents). close stops it: it waits for an idle goroutine,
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
}

// push queues e, or drops and counts it when the lane is full. It never
// blocks.
func (l *eventLane) push(e SecurityEvent) {
	if l.s.opts.events == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	if len(l.queue) >= maxQueuedEvents {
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
		}
	}()
	for {
		l.mu.Lock()
		for len(l.queue) == 0 && !l.closed {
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
		l.mu.Lock()
		l.calling = false
		l.mu.Unlock()
	}
}

// close stops the lane; see eventLane.
func (l *eventLane) close() {
	l.mu.Lock()
	l.closed = true
	l.queue = nil
	exited, calling := l.exited, l.calling
	l.mu.Unlock()
	l.signal()
	if exited != nil && !calling {
		<-exited
	}
}

// DroppedEvents returns the number of security events of the UDP socket
// (malformed datagrams, discovery limits, discovery decisions that did not
// return normally) that were not reported, because WithSecurityEvents had
// not yet taken the 64 before them. Those still waiting when Shutdown
// stops the UDP socket's events are not reported and not counted.
func (s *Server) DroppedEvents() uint64 {
	s.udpEvents.mu.Lock()
	defer s.udpEvents.mu.Unlock()
	return s.udpEvents.dropped
}
