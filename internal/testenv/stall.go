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

// stallAttempts is how often Undisturbed runs a test that fails while the
// process stalls.
const stallAttempts = 5

// Undisturbed runs a test that measures time: that a connection with a
// short timeout does not time out, or that a call returns within a bound. A
// machine that stops the whole process for longer than that (a loaded CI
// runner) breaks it, whatever the code under test does.
//
// Undisturbed measures how long the process stood still during f. If f
// fails and the process did not stand still for limit, the test fails at
// once. If it did, the failure says nothing about the code: f runs again,
// from the beginning, with the same assertions. A disturbed failure never
// counts as a success: when the last attempt is one, the test fails.
//
// f gets a testing.TB of its own, with its own Cleanup. Choose limit below
// the shortest stall that can make f fail, and make f as short as possible.
func Undisturbed(t testing.TB, limit time.Duration, f func(t testing.TB)) {
	t.Helper()
	undisturbed(t, limit, watchStalls, f)
}

func undisturbed(t testing.TB, limit time.Duration, watch func() func() time.Duration, f func(t testing.TB)) {
	t.Helper()
	for n := 1; ; n++ {
		a := &attempt{TB: t}
		stop := watch()
		a.run(f)
		stall := stop()
		failed, log := a.result()
		switch {
		case !failed:
			for _, l := range log {
				t.Log(l)
			}
			return
		case stall < limit:
			t.Fatalf("%s\n(the longest stall of the process: %v)", strings.Join(log, "\n"), stall)
			return
		case n == stallAttempts:
			t.Fatalf("%s\n(attempt %d, and the process stood still for %v or longer in each: the last time %v)", strings.Join(log, "\n"), n, limit, stall)
			return
		}
		t.Logf("attempt %d says nothing, the process stood still for %v: %s", n, stall, strings.Join(log, "; "))
	}
}

// watchStalls measures until the function it returns is called; that one
// returns the longest time for which a goroutine that sleeps for a
// millisecond at a time did not run.
func watchStalls() func() time.Duration {
	const step = time.Millisecond
	quit, longest := make(chan struct{}), make(chan time.Duration)
	go func() {
		var most time.Duration
		last := time.Now()
		for {
			time.Sleep(step)
			now := time.Now()
			most = max(most, now.Sub(last)-step)
			last = now
			select {
			case <-quit:
				longest <- most
				return
			default:
			}
		}
	}()
	return func() time.Duration { close(quit); return <-longest }
}

// attempt is the testing.TB of one attempt: it records failures and runs
// its cleanup functions at the end of the attempt.
type attempt struct {
	testing.TB
	mu       sync.Mutex
	failed   bool
	log      []string
	cleanups []func()
}

// run runs f and then the cleanup functions, the last one first. Each has a
// goroutine of its own, which FailNow ends.
func (a *attempt) run(f func(t testing.TB)) {
	call := func(f func()) {
		done := make(chan struct{})
		go func() { defer close(done); f() }()
		<-done
	}
	call(func() { f(a) })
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
		call(c)
	}
}

func (a *attempt) result() (failed bool, log []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.failed, slices.Clone(a.log)
}

func (a *attempt) add(fail bool, text string) {
	text = position() + strings.TrimSuffix(text, "\n")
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

func (a *attempt) Helper() {}

func (a *attempt) Cleanup(f func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.cleanups = append(a.cleanups, f)
}

func (a *attempt) Failed() bool {
	failed, _ := a.result()
	return failed
}

func (a *attempt) Fail() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failed = true
}

func (a *attempt) FailNow() { a.Fail(); runtime.Goexit() }

func (a *attempt) Log(args ...any)                 { a.add(false, fmt.Sprintln(args...)) }
func (a *attempt) Logf(format string, args ...any) { a.add(false, fmt.Sprintf(format, args...)) }
func (a *attempt) Error(args ...any)               { a.add(true, fmt.Sprintln(args...)) }
func (a *attempt) Errorf(format string, args ...any) {
	a.add(true, fmt.Sprintf(format, args...))
}
func (a *attempt) Fatal(args ...any) { a.add(true, fmt.Sprintln(args...)); runtime.Goexit() }
func (a *attempt) Fatalf(format string, args ...any) {
	a.add(true, fmt.Sprintf(format, args...))
	runtime.Goexit()
}

// An attempt is not skipped: skip before Undisturbed.
func (a *attempt) SkipNow()             { a.Fatal("SkipNow in Undisturbed") }
func (a *attempt) Skip(...any)          { a.Fatal("Skip in Undisturbed") }
func (a *attempt) Skipf(string, ...any) { a.Fatal("Skipf in Undisturbed") }
