// SPDX-License-Identifier: MIT

package testenv

import (
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// stallAttempts is how often Undisturbed runs a test whose timed assertions
// fail while the process stands still.
const stallAttempts = 5

// Undisturbed runs a test with assertions about time: that a connection
// with a short timeout does not time out, that a call returns within a
// bound. A machine that stops the whole process for a moment (a loaded CI
// runner) can break these, whatever the code under test does.
//
// There are two kinds of failures in f:
//
//   - A failure reported to the Attempt itself is final, whatever the
//     machine did, and so is one in a Cleanup function, and an attempt that
//     ends before f returns (runtime.Goexit).
//   - A failure reported to a [Timed] is final too, unless the process stood
//     still for limit or longer in the time that this Timed measures. Then
//     it says nothing: the attempt ends there, and f runs again from the
//     beginning, with the same assertions.
//
// That the process stood still does not prove that it caused the failure.
// So such a failure is repeated, and never counts as a success: when the
// last attempt has one too, the test fails.
//
// Choose limit below the shortest stall that can break the assertion.
func Undisturbed(t testing.TB, limit time.Duration, f func(t *Attempt)) {
	t.Helper()
	w := newStallWatch()
	defer w.stop()
	undisturbed(t, limit, w.window, f)
}

// undisturbed is Undisturbed with the source of stalls given: window opens
// a measurement.
func undisturbed(t testing.TB, limit time.Duration, window func() stallWindow, f func(t *Attempt)) {
	t.Helper()
	for n := 1; ; n++ {
		a := &Attempt{TB: t, limit: limit, window: window}
		a.run(f)
		log := strings.Join(a.log, "\n")
		switch {
		case a.failed:
			t.Fatal(log)
			return
		case !a.disturbed:
			for _, l := range a.log {
				t.Log(l)
			}
			return
		case n == stallAttempts:
			t.Fatalf("%s\n(attempt %d: the process stood still for %v or longer in each)", log, n, limit)
			return
		}
		t.Logf("attempt %d says nothing: %s", n, log)
	}
}

// Attempt is the testing.TB of one attempt of Undisturbed. A failure
// reported to it is final.
type Attempt struct {
	testing.TB
	limit  time.Duration
	window func() stallWindow

	mu        sync.Mutex
	failed    bool // finally
	disturbed bool // a timed assertion failed during a stall
	exited    bool // exit was called
	log       []string
	cleanups  []func()
}

// Timed starts a measurement: it returns the testing.TB for the assertions
// that depend on the time from now on, and for no others.
func (a *Attempt) Timed() *Timed { return &Timed{Attempt: a, now: a.window()} }

// Timed is the testing.TB of the assertions about one measured time (see
// [Undisturbed]).
type Timed struct {
	*Attempt
	mu       sync.Mutex
	before   stallWindow // since the last but one Progress
	now      stallWindow // since the last Progress
	ended    bool
	measured time.Duration
}

// Progress says that what is measured starts anew, such as the timeout of a
// connection at each datagram: only the stalls since the last but one call
// count from here on. (The last but one, as the test may learn of the
// datagram late.)
func (m *Timed) Progress() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.before != nil {
		m.before.close()
	}
	m.before, m.now = m.now, m.window()
}

// End ends the measurement: no later stall counts for the assertions that
// follow.
func (m *Timed) End() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.measured, m.ended = m.stall(), true
}

// stall returns the longest stall of the measurement. The caller holds mu.
func (m *Timed) stall() time.Duration {
	if m.ended {
		return m.measured
	}
	d := m.now.longest()
	if m.before != nil {
		d = max(d, m.before.longest())
	}
	return d
}

// fail reports a failure. During a stall it ends the attempt: what follows
// may fail for the same reason.
func (m *Timed) fail(text string, now bool) {
	m.mu.Lock()
	d := m.stall()
	m.mu.Unlock()
	a := m.Attempt
	if d < a.limit {
		a.add(true, fmt.Sprintf("%s (longest stall in the time measured: %v)", text, d.Round(time.Microsecond)))
		if now {
			a.exit()
		}
		return
	}
	a.add(false, fmt.Sprintf("%s (the process stood still for %v)", text, d.Round(time.Microsecond)))
	a.mu.Lock()
	a.disturbed = true
	a.mu.Unlock()
	a.exit()
}

func (m *Timed) Fail()                             { m.fail("failed", false) }
func (m *Timed) FailNow()                          { m.fail("failed", true) }
func (m *Timed) Error(args ...any)                 { m.fail(line(args), false) }
func (m *Timed) Errorf(format string, args ...any) { m.fail(fmt.Sprintf(format, args...), false) }
func (m *Timed) Fatal(args ...any)                 { m.fail(line(args), true) }
func (m *Timed) Fatalf(format string, args ...any) { m.fail(fmt.Sprintf(format, args...), true) }

func line(args []any) string { return strings.TrimSuffix(fmt.Sprintln(args...), "\n") }

// run runs f and then the cleanup functions, the last one first. Each has a
// goroutine of its own, which FailNow ends.
func (a *Attempt) run(f func(t *Attempt)) {
	a.call("the attempt", func() { f(a) })
	for {
		a.mu.Lock()
		n := len(a.cleanups)
		if n == 0 {
			a.mu.Unlock()
			return
		}
		c := a.cleanups[n-1]
		a.cleanups = a.cleanups[:n-1]
		a.mu.Unlock()
		a.call("a Cleanup function", c)
	}
}

// call runs f on a goroutine of its own. When that ends before f returns,
// and not by exit, assertions are missing: the attempt failed.
func (a *Attempt) call(what string, f func()) {
	a.mu.Lock()
	a.exited = false
	a.mu.Unlock()
	returned, done := false, make(chan struct{})
	go func() {
		defer close(done)
		f()
		returned = true
	}()
	<-done
	a.mu.Lock()
	defer a.mu.Unlock()
	if !returned && !a.exited {
		a.failed = true
		a.log = append(a.log, what+" ended before it returned (runtime.Goexit)")
	}
}

// exit ends the goroutine after a failure was reported.
func (a *Attempt) exit() {
	a.mu.Lock()
	a.exited = true
	a.mu.Unlock()
	runtime.Goexit()
}

func (a *Attempt) add(fail bool, text string) {
	text = position() + text
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failed = a.failed || fail
	a.log = append(a.log, text)
}

// position returns the lines of the test files that lead to the caller, the
// innermost first.
func position() string {
	pc := make([]uintptr, 32)
	frames := runtime.CallersFrames(pc[:runtime.Callers(3, pc)])
	var at []string
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.File, "_test.go") {
			at = append(at, fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line))
		}
		if !more {
			break
		}
	}
	if len(at) == 0 {
		return ""
	}
	return strings.Join(at, " < ") + ": "
}

func (a *Attempt) Helper() {}

func (a *Attempt) Cleanup(f func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleanups = append(a.cleanups, f)
}

// Failed reports whether the attempt failed, by either kind of failure.
func (a *Attempt) Failed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.failed || a.disturbed
}

func (a *Attempt) Log(args ...any)                   { a.add(false, line(args)) }
func (a *Attempt) Logf(format string, args ...any)   { a.add(false, fmt.Sprintf(format, args...)) }
func (a *Attempt) Fail()                             { a.add(true, "failed") }
func (a *Attempt) FailNow()                          { a.add(true, "failed"); a.exit() }
func (a *Attempt) Error(args ...any)                 { a.add(true, line(args)) }
func (a *Attempt) Errorf(format string, args ...any) { a.add(true, fmt.Sprintf(format, args...)) }
func (a *Attempt) Fatal(args ...any)                 { a.add(true, line(args)); a.exit() }
func (a *Attempt) Fatalf(format string, args ...any) {
	a.add(true, fmt.Sprintf(format, args...))
	a.exit()
}

// An attempt is not skipped: skip before Undisturbed.
func (a *Attempt) SkipNow()             { a.Fatal("SkipNow in Undisturbed") }
func (a *Attempt) Skip(...any)          { a.Fatal("Skip in Undisturbed") }
func (a *Attempt) Skipf(string, ...any) { a.Fatal("Skipf in Undisturbed") }

// stallWindow is a time in which stalls are measured.
type stallWindow interface {
	// longest returns the longest stall since the window was opened.
	longest() time.Duration
	close()
}

// stallWatch measures for how long the process stands still: how much
// later than asked a goroutine runs that sleeps for a millisecond at a
// time.
type stallWatch struct {
	quit, done chan struct{}
	mu         sync.Mutex
	last       time.Time // the goroutine ran
	open       []*openWindow
}

// openWindow is the stallWindow of a stallWatch.
type openWindow struct {
	w    *stallWatch
	from time.Time
	most time.Duration
}

const stallStep = time.Millisecond

func newStallWatch() *stallWatch {
	w := &stallWatch{quit: make(chan struct{}), done: make(chan struct{}), last: time.Now()}
	go w.watch()
	return w
}

func (w *stallWatch) watch() {
	defer close(w.done)
	for {
		select {
		case <-w.quit:
			return
		default:
		}
		time.Sleep(stallStep)
		w.tick(time.Now())
	}
}

// tick notes that the goroutine ran at now.
func (w *stallWatch) tick(now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, o := range w.open {
		o.most = max(o.most, w.since(o, now))
	}
	w.last = now
}

// since returns the stall from the goroutine's last run to now, as far as
// it is in the window.
func (w *stallWatch) since(o *openWindow, now time.Time) time.Duration {
	return max(min(now.Sub(w.last)-stallStep, now.Sub(o.from)), 0)
}

func (w *stallWatch) window() stallWindow {
	w.mu.Lock()
	defer w.mu.Unlock()
	o := &openWindow{w: w, from: time.Now()}
	w.open = append(w.open, o)
	return o
}

// longest counts a stall that the watch has not noticed yet, too: after one,
// the test may run first.
func (o *openWindow) longest() time.Duration {
	o.w.mu.Lock()
	defer o.w.mu.Unlock()
	return max(o.most, o.w.since(o, time.Now()))
}

func (o *openWindow) close() {
	o.w.mu.Lock()
	defer o.w.mu.Unlock()
	o.w.open = slices.DeleteFunc(o.w.open, func(x *openWindow) bool { return x == o })
}

func (w *stallWatch) stop() { close(w.quit); <-w.done }
