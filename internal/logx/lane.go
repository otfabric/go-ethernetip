// SPDX-License-Identifier: MIT

package logx

import (
	"context"
	"sync"

	"github.com/otfabric/go-ethernetip/internal/appframe"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// maxQueuedEntries bounds the entries waiting for a lane; entries beyond
// it are dropped and counted.
const maxQueuedEntries = 256

// Lane writes the entries of the loggers bound to it (Logger.OnLane) on a
// goroutine of its own, a worker of its owner's group, inside
// workers.Worker.App: the goroutine that logs calls no code of the
// application's (the logger, or the String and Error methods of what it
// logs) and holds nothing while that code runs. At most maxQueuedEntries
// wait; an entry that finds the lane full or closed is dropped and counted
// (Dropped). The owner closes the lane before it waits for its group,
// which then waits for an entry in progress within its bound and counts it
// as abandoned past it; to have the entries queued before then written,
// it drains the lane first (Drain).
type Lane struct {
	group *workers.Group
	wake  chan struct{}

	mu      sync.Mutex
	queue   []func()
	closed  bool
	running bool // the goroutine exists
	writing bool // the goroutine is writing an entry
	dropped uint64
	// idle is closed, and set to nil, when nothing is queued or being
	// written; Drain waits for it.
	idle chan struct{}
}

// NewLane returns a lane whose goroutine is a worker of g.
func NewLane(g *workers.Group) *Lane {
	return &Lane{group: g, wake: make(chan struct{}, 1)}
}

// push queues the entry e, or drops and counts it. It never blocks.
func (l *Lane) push(e func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || len(l.queue) >= maxQueuedEntries {
		l.dropped++
		return
	}
	l.queue = append(l.queue, e)
	if !l.running {
		l.running = true
		go l.run(l.group.Add())
		return
	}
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// run is the lane's goroutine. When the application's code ends it
// (runtime.Goexit), a new goroutine writes what waits.
func (l *Lane) run(w *workers.Worker) {
	returned := false
	defer func() {
		l.group.Done(w)
		l.mu.Lock()
		defer l.mu.Unlock()
		l.running, l.writing = false, false
		if !returned && len(l.queue) > 0 && !l.closed {
			l.running = true
			go l.run(l.group.Add())
		}
		l.signalIdle()
	}()
	for {
		l.mu.Lock()
		l.writing = false
		for len(l.queue) == 0 && !l.closed {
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
		l.queue[0] = nil
		l.queue = l.queue[1:]
		l.writing = true
		l.mu.Unlock()
		if !w.App(e) {
			// The group stopped, or abandoned this entry.
			returned = true
			return
		}
	}
}

// signalIdle wakes the waiters of Drain when nothing is queued or being
// written; l.mu is held.
func (l *Lane) signalIdle() {
	if l.idle != nil && len(l.queue) == 0 && !l.writing {
		close(l.idle)
		l.idle = nil
	}
}

// Drain waits until the entries queued are written, or ctx ends. Called
// from application code (appframe.Inside), such as a Close from a logger
// or a callback, it does not wait for an entry being written, which may be
// its caller's own: it returns at once while one is.
func (l *Lane) Drain(ctx context.Context) {
	self := appframe.Inside()
	l.mu.Lock()
	if (len(l.queue) == 0 && !l.writing) || (self && l.writing) {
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

// Close stops the lane: the entries still queued are dropped and counted;
// an entry in progress is not waited for (the owner's group does). Close
// is idempotent.
func (l *Lane) Close() {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		l.dropped += uint64(len(l.queue))
		l.queue = nil
		l.signalIdle()
	}
	l.mu.Unlock()
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// Dropped returns the number of entries not written: the lane was full or
// closed.
func (l *Lane) Dropped() uint64 {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dropped
}
