// SPDX-License-Identifier: MIT

// Package latest delivers the latest value of a cyclic data path to the
// application on a goroutine of its own, so that a slow consumer never
// delays the cycle (engineering policy 1.8, real-time cyclic paths, layer
// 4: independent application delivery).
//
// The producer stores each value in state it owns and signals the lane
// ([Lane.Signal]); the lane's goroutine then takes the latest value and
// calls the application ([Lane] deliver). A value signalled while an
// earlier one still waits supersedes it: it is counted
// ([Lane.Superseded]), never queued. Signal neither blocks nor allocates
// once the lane's goroutine runs.
//
// [Lane.Close] stops the lane. It waits for the lane's goroutine only when
// that goroutine is idle, which ends at once; a goroutine inside the
// application's code is not waited for: it is counted ([Lane.Calling])
// until that code returns, then it ends and delivers nothing more. A Close
// called from the application's code, on the lane's goroutine or on
// another one it waits for, therefore never waits for itself.
//
// A lane made with [NewIn] belongs to its owner's [workers.Group]: its
// goroutine is a worker of the group and calls deliver inside
// [workers.Worker.App]. The owner closes the lane before it waits for the
// group, which then waits for a call in progress within its bound and
// counts it as abandoned past it (Abandoned, AbandonedRunning); nothing is
// delivered once the group stopped.
package latest

import (
	"sync"

	"github.com/otfabric/go-ethernetip/internal/workers"
)

// Lane is a latest-value delivery lane. Its zero value is not usable: use
// [New].
type Lane struct {
	deliver func()
	wake    chan struct{}
	group   *workers.Group // nil: not accounted

	mu         sync.Mutex
	waiting    bool          // a signal not taken yet
	calling    bool          // the goroutine is in deliver
	closed     bool          // Close was called
	exited     chan struct{} // closed when the goroutine ends; nil without one
	superseded uint64
}

// New returns a lane whose goroutine calls deliver for the latest signal.
// deliver takes the latest value from the producer's state (under the
// producer's lock, into a buffer it owns) and calls the application with
// it; it runs on the lane's goroutine, one call at a time. When it ends
// that goroutine (runtime.Goexit), a new goroutine takes over the signals
// that wait.
func New(deliver func()) *Lane {
	return &Lane{deliver: deliver, wake: make(chan struct{}, 1)}
}

// NewIn is New for a lane whose goroutine is a worker of g, the owner's
// group (see the package documentation).
func NewIn(g *workers.Group, deliver func()) *Lane {
	l := New(deliver)
	l.group = g
	return l
}

// Signal reports that a new value is stored. When the previous one was not
// taken yet, it is superseded and counted. Signal does nothing after
// Close.
func (l *Lane) Signal() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	if l.waiting {
		l.superseded++
		return
	}
	l.waiting = true
	if l.exited == nil {
		l.start()
		return
	}
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// start starts the lane's goroutine; l.mu is held.
func (l *Lane) start() {
	l.exited = make(chan struct{})
	var w *workers.Worker
	if l.group != nil {
		w = l.group.Add()
	}
	go l.run(l.exited, w)
}

// run is the lane's goroutine; w is its worker, nil when the lane is not
// accounted.
func (l *Lane) run(exited chan struct{}, w *workers.Worker) {
	returned := false
	defer func() {
		if w != nil {
			l.group.Done(w)
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.calling = false
		close(exited)
		l.exited = nil
		if !returned && l.waiting && !l.closed {
			// Ended by the application's code (runtime.Goexit): a
			// value waits.
			l.start()
		}
	}()
	for {
		l.mu.Lock()
		for !l.waiting && !l.closed {
			l.mu.Unlock()
			<-l.wake
			l.mu.Lock()
		}
		if l.closed {
			l.mu.Unlock()
			returned = true
			return
		}
		l.waiting, l.calling = false, true
		l.mu.Unlock()
		if w == nil {
			l.deliver()
		} else if !w.App(l.deliver) {
			// The group stopped: nothing more is delivered.
			l.mu.Lock()
			l.calling = false
			l.mu.Unlock()
			returned = true
			return
		}
		l.mu.Lock()
		l.calling = false
		l.mu.Unlock()
	}
}

// Close stops the lane: nothing is delivered after the call in progress,
// if any. It waits for an idle goroutine to end, never for one inside
// deliver (see [Lane.Calling]). Close is idempotent.
func (l *Lane) Close() {
	l.mu.Lock()
	l.closed = true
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

// Superseded returns the number of values that were replaced by a later
// one before they were delivered.
func (l *Lane) Superseded() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.superseded
}

// Calling reports whether the lane's goroutine is inside the application's
// code: after Close, such a goroutine is an abandoned callback, counted
// here until it returns.
func (l *Lane) Calling() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calling
}
