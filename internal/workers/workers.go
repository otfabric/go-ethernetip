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
// once Wait returned, but the one release a component owes the
// application ([Worker.AfterWait]).
//
// A Wait called from application code that the library called
// ([appframe.Inside]), a Close from a callback, does not wait for one
// worker inside App: it may be the caller's own. When only that one is
// left, Wait abandons and counts it at once, whichever goroutine it is.
//
// [Group.Abandon] gives up on one worker before Wait, for a caller that
// waits for its application code only until a bound of its own; it is
// counted as Wait counts it.
//
// [Group.Abandoned] is cumulative; [Group.AbandonedRunning] is the number
// of abandoned workers still inside application code.
//
// Past its bound, Wait still joins the workers in the library's code: that
// code must end once the component closed its sockets and canceled its
// contexts, and must not call application code outside App. A Wait that
// joins them for longer than [OverrunAfter] past its bound reports it to
// the hook set with [SetOverrunHook]; the module's tests set one that fails
// the test binary, so that a counted worker that stays in the library's
// code past the bound does not go unnoticed.
//
// [Worker.App] takes no lock and does not allocate: two atomic operations
// on the worker and one load of the group, so that it fits cyclic paths.
package workers

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otfabric/go-ethernetip/internal/appframe"
)

// States of a worker.
const (
	inLibrary int32 = iota // running the library's code
	inApp                  // inside App
	abandoned              // inside App when Wait gave up on it
	returned               // abandoned, and its application code returned
)

// pollInterval is how often Wait, past its bound, looks at the workers
// still in the library's code: one of them may enter App without ending.
const pollInterval = time.Millisecond

// OverrunAfter is how long past its bound a Wait joins workers in the
// library's code before it reports an overrun (SetOverrunHook).
const OverrunAfter = time.Second

// overrun is the hook SetOverrunHook sets; nil for none.
var overrun atomic.Pointer[func(waited time.Duration)]

// SetOverrunHook sets f to be called, once per Wait, when a Wait has joined
// workers in the library's code for OverrunAfter past its bound, and
// returns the hook it replaces; nil removes it. f is called on Wait's
// goroutine, with no lock held. It is meant for the module's tests.
func SetOverrunHook(f func(waited time.Duration)) (previous func(waited time.Duration)) {
	var p *func(time.Duration)
	if f != nil {
		p = &f
	}
	if old := overrun.Swap(p); old != nil {
		previous = *old
	}
	return previous
}

// Group is a set of goroutines that a shutdown waits for. The zero value is
// ready to use.
type Group struct {
	stopped atomic.Bool
	running atomic.Int64 // abandoned workers still inside App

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
	// owed is set (Owe) while the worker owes the application a release
	// (AfterWait): an abandoned App that returns then keeps its count in
	// AbandonedRunning for it, and carried records that it did.
	owed    atomic.Bool
	carried bool // owned by the worker's goroutine
}

// Owe sets whether w owes the application a release that it runs with
// AfterWait once abandoned: while it does, an abandoned App call that
// returns hands its count in AbandonedRunning over to AfterWait, so that
// the count does not read 0 between the two. Clear it before App runs the
// release itself.
func (w *Worker) Owe(owed bool) { w.owed.Store(owed) }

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

// Abandon gives up on w before the group's Wait: a caller that waits for
// application code on another goroutine until a bound of its own (a call
// of a connection's method that ignores its deadline). When w is inside
// App, it is counted as abandoned (Abandoned, and AbandonedRunning until
// its code returns) and its App reports false; otherwise no application
// code starts on w any more. Either way w is done: Wait no longer waits
// for it. A worker that Wait or Abandon abandoned before is not counted
// again. Abandon reports whether it counted w.
func (g *Group) Abandon(w *Worker) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	counted := w.state.CompareAndSwap(inApp, abandoned)
	if counted {
		g.abandoned++
		g.running.Add(1)
	} else {
		w.state.CompareAndSwap(inLibrary, returned)
	}
	delete(g.workers, w)
	if len(g.workers) == 0 && g.idle != nil {
		close(g.idle)
		g.idle = nil
	}
	return counted
}

// App runs f, the application's code, on the goroutine of w. It reports
// false without running f when the group stopped (Wait returned) or w was
// abandoned, and false after f when a Wait abandoned it meanwhile: the
// caller then uses nothing f returned. A nil w runs f outside any group,
// and App reports true.
func (w *Worker) App(f func()) (valid bool) {
	if w == nil {
		appframe.Call(f)
		return true
	}
	if w.depth > 0 {
		// Nested: accounted by the outermost call.
		w.depth++
		defer func() { w.depth--; valid = w.state.Load() == inApp }()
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
		if !valid && w.state.CompareAndSwap(abandoned, returned) {
			if w.owed.Load() {
				w.carried = true // AfterWait takes the count over
			} else {
				w.g.running.Add(-1)
			}
		}
	}()
	appframe.Call(f)
	return
}

// AfterWait runs f on the goroutine of w after a Wait or Abandon gave up
// on w, as soon as w's abandoned application code returned: f is a
// release the component owes the application (the Close of a socket the
// application gave it), the one application call that starts on a worker
// once Wait returned. It is counted in AbandonedRunning while it runs.
func (w *Worker) AfterWait(f func()) {
	if !w.carried {
		w.g.running.Add(1)
	}
	w.carried = false
	defer w.g.running.Add(-1)
	appframe.Call(f)
}

// Wait waits until no goroutine of the group runs, or until ctx ends; it
// then waits for the goroutines that are not inside App, and stops the
// group. Called from application code (appframe.Inside), it also stops
// waiting once the one goroutine left is inside App, which may be its
// caller. It returns the number of goroutines it abandoned inside App,
// which Abandoned adds up.
func (g *Group) Wait(ctx context.Context) int {
	return g.wait(ctx, appframe.Inside())
}

// WaitOthers is Wait for a group none of whose goroutines can be its
// caller: their application code may not close the component (a socket of
// the application's). Called from application code, it still waits for
// them within ctx rather than abandoning one inside App at once.
func (g *Group) WaitOthers(ctx context.Context) int {
	return g.wait(ctx, false)
}

func (g *Group) wait(ctx context.Context, self bool) int {
	defer g.stopped.Store(true)
	for {
		g.mu.Lock()
		if len(g.workers) == 0 {
			g.mu.Unlock()
			return 0
		}
		if self && g.onlyOneInApp() {
			g.mu.Unlock()
			break
		}
		if g.idle == nil {
			g.idle = make(chan struct{})
		}
		idle := g.idle
		g.mu.Unlock()
		if g.await(ctx, idle, self) {
			continue
		}
		break
	}
	// Past the bound: the library's own code is still joined.
	n := 0
	start, reported := time.Now(), false
	for {
		g.mu.Lock()
		inLib := false
		for w := range g.workers {
			if w.state.CompareAndSwap(inApp, abandoned) {
				n++
				g.running.Add(1)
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
		if waited := time.Since(start); !reported && waited >= OverrunAfter {
			reported = true
			if f := overrun.Load(); f != nil {
				(*f)(waited)
			}
		}
		time.Sleep(pollInterval)
	}
}

// await waits for idle until ctx ends, and reports whether to look again.
// For a Wait called from application code it looks again every
// pollInterval: a worker entering App closes nothing.
func (g *Group) await(ctx context.Context, idle <-chan struct{}, self bool) bool {
	var poll <-chan time.Time
	if self {
		t := time.NewTimer(pollInterval)
		defer t.Stop()
		poll = t.C
	}
	select {
	case <-idle:
		return true
	case <-poll:
		return true
	case <-ctx.Done():
		return false
	}
}

// onlyOneInApp reports whether one worker is left, inside App; g.mu is
// held.
func (g *Group) onlyOneInApp() bool {
	in := false
	for w := range g.workers {
		in = len(g.workers) == 1 && w.state.Load() == inApp
	}
	return in
}

// Stopped reports whether a Wait returned: no application code starts on
// a worker of the group any more.
func (g *Group) Stopped() bool { return g.stopped.Load() }

// Abandoned returns the number of goroutines Wait stopped waiting for
// because they were inside application code past its bound, or because one
// was left inside application code when Wait was called from application
// code. It is cumulative.
func (g *Group) Abandoned() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.abandoned
}

// AbandonedRunning returns the number of abandoned goroutines whose
// application code has not returned yet.
func (g *Group) AbandonedRunning() uint64 {
	return uint64(g.running.Load())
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
