// SPDX-License-Identifier: MIT

// Package workers accounts for the goroutines of a component (a server, an
// I/O endpoint or connection, a scanner's connection) and for the
// application code they run, so that a shutdown is bounded (engineering
// policy 1.8, CONC-R02).
//
// Each goroutine of the group holds a [Worker] ([Group.Add], [Group.Done])
// and runs the application's code through [Worker.App]. [Group.Wait] waits
// for the goroutines until its context ends; then it still waits for those
// that run the library's own code, which is bounded once the component
// closed its sockets and canceled its contexts, and stops waiting only for
// those inside application code. These are counted as abandoned
// ([Group.Abandoned]); what their code returns is not used ([Worker.App]
// reports false), and no application code starts on a worker of the group
// once Wait returned.
//
// [Worker.App] takes no lock and does not allocate: two atomic operations
// on the worker and one load of the group, so that it fits cyclic paths.
package workers

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// States of a worker.
const (
	inLibrary int32 = iota // running the library's code
	inApp                  // inside App
	abandoned              // inside App when Wait gave up on it
)

// pollInterval is how often Wait, past its bound, looks at the workers
// still in the library's code: one of them may enter App without ending.
const pollInterval = time.Millisecond

// Group is a set of goroutines that a shutdown waits for. The zero value is
// ready to use.
type Group struct {
	stopped atomic.Bool

	mu        sync.Mutex
	workers   map[*Worker]struct{} // added and not done
	idle      chan struct{}        // closed, and set to nil, when workers empties
	abandoned uint64
}

// Worker is one goroutine of a group, or a succession of goroutines that
// take over one another's work. Only its goroutine calls App.
type Worker struct {
	g     *Group
	state atomic.Int32
	depth int // nested App calls; owned by the worker's goroutine
}

// Add counts a goroutine of the group and returns its worker. Call it
// before the goroutine starts.
func (g *Group) Add() *Worker {
	w := &Worker{g: g}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.workers == nil {
		g.workers = map[*Worker]struct{}{}
	}
	g.workers[w] = struct{}{}
	return w
}

// Done ends the count of w. It may be called while w is inside App, by the
// goroutine that runs it (a Close called from application code): Wait then
// no longer waits for it. A second call does nothing.
func (g *Group) Done(w *Worker) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.workers, w)
	if len(g.workers) == 0 && g.idle != nil {
		close(g.idle)
		g.idle = nil
	}
}

// App runs f, the application's code, on the goroutine of w. It reports
// false without running f when the group stopped (Wait returned) or w was
// abandoned, and false after f when a Wait abandoned it meanwhile: the
// caller then uses nothing f returned. A nil w runs f outside any group,
// and App reports true.
func (w *Worker) App(f func()) (valid bool) {
	if w == nil {
		f()
		return true
	}
	if w.depth > 0 {
		// Nested: accounted by the outermost call.
		w.depth++
		defer func() { w.depth--; valid = w.state.Load() != abandoned }()
		f()
		return
	}
	if w.g.stopped.Load() || !w.state.CompareAndSwap(inLibrary, inApp) {
		return false
	}
	w.depth = 1
	// Also when f ends the goroutine (runtime.Goexit).
	defer func() {
		w.depth = 0
		valid = w.state.CompareAndSwap(inApp, inLibrary)
	}()
	f()
	return
}

// Wait waits until no goroutine of the group runs, or until ctx ends; it
// then waits for the goroutines that are not inside App, and stops the
// group. It returns the number of goroutines it abandoned inside App, which
// Abandoned adds up.
func (g *Group) Wait(ctx context.Context) int {
	defer g.stopped.Store(true)
	for {
		g.mu.Lock()
		if len(g.workers) == 0 {
			g.mu.Unlock()
			return 0
		}
		if g.idle == nil {
			g.idle = make(chan struct{})
		}
		idle := g.idle
		g.mu.Unlock()
		select {
		case <-idle:
			continue
		case <-ctx.Done():
		}
		break
	}
	// Past the bound: the library's own code is still joined.
	n := 0
	for {
		g.mu.Lock()
		inLib := false
		for w := range g.workers {
			if w.state.CompareAndSwap(inApp, abandoned) {
				n++
			}
			if w.state.Load() == inLibrary {
				inLib = true
			}
		}
		if !inLib {
			g.abandoned += uint64(n)
			g.mu.Unlock()
			return n
		}
		g.mu.Unlock()
		time.Sleep(pollInterval)
	}
}

// Stopped reports whether a Wait returned: no application code starts on
// a worker of the group any more.
func (g *Group) Stopped() bool { return g.stopped.Load() }

// Abandoned returns the number of goroutines Wait stopped waiting for
// because they were inside application code past its bound.
func (g *Group) Abandoned() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.abandoned
}

type workerKey struct{}

// With returns ctx carrying w, for application code called with ctx on the
// goroutine of w.
func With(ctx context.Context, w *Worker) context.Context {
	return context.WithValue(ctx, workerKey{}, w)
}

// From returns the worker ctx carries, nil for none.
func From(ctx context.Context) *Worker {
	w, _ := ctx.Value(workerKey{}).(*Worker)
	return w
}
