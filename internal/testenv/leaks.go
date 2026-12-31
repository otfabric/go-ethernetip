// SPDX-License-Identifier: MIT

package testenv

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/internal/workers"
)

// module is the import path prefix of the code whose goroutines are
// checked.
const module = "github.com/otfabric/go-ethernetip/"

// LeakWait is how long the leak checks wait for goroutines to end.
const LeakWait = 10 * time.Second

// runner is the part of *testing.M that RunLeakChecked uses.
type runner interface{ Run() int }

var _ runner = (*testing.M)(nil)

// RunLeakChecked runs the tests of m and then checks that every goroutine
// they started has ended: a goroutine that did not exist before the tests
// and runs code of this module is a leak. It waits up to LeakWait for them
// to end, prints the stacks of those left, and returns the exit code for
// os.Exit. Call it from TestMain:
//
//	func TestMain(m *testing.M) { os.Exit(testenv.RunLeakChecked(m)) }
func RunLeakChecked(m runner) int { return runLeakChecked(m, LeakWait, os.Stderr) }

// runLeakChecked is RunLeakChecked with the wait and the output given.
//
// It also fails the run when a Close or Shutdown joined a worker in the
// library's code for workers.OverrunAfter past its bound: library code on
// a counted worker must end once the component closed.
func runLeakChecked(m runner, wait time.Duration, out io.Writer) int {
	var overruns atomic.Int64
	previous := workers.SetOverrunHook(func(waited time.Duration) {
		overruns.Add(1)
		_, _ = fmt.Fprintf(out, "overrun: a worker stayed in the library's code %v past the bound\n%s\n", waited.Round(time.Millisecond), strings.Join(stacks(), "\n\n"))
	})
	defer func() { _ = workers.SetOverrunHook(previous) }()
	before := goroutineIDs(stacks())
	code := m.Run()
	if code != 0 {
		return code
	}
	if n := overruns.Load(); n > 0 {
		_, _ = fmt.Fprintf(out, "overrun: %d wait(s) joined library code past the bound\n", n)
		return 1
	}
	if left := waitGone(before, "", wait); len(left) > 0 {
		_, _ = fmt.Fprintf(out, "leak: %d goroutine(s) left after the tests\n%s\n", len(left), strings.Join(left, "\n\n"))
		return 1
	}
	return 0
}

// reporterF is the part of testing.TB that NoGoroutine uses.
type reporterF interface {
	Helper()
	Fatalf(format string, args ...any)
}

// NoGoroutine fails t unless, within LeakWait, no goroutine of this module
// other than the caller's has a stack that contains frame (a function name
// such as "implicit.(*Connection).run").
func NoGoroutine(t reporterF, frame string) { noGoroutine(t, frame, LeakWait) }

// Abandoned fails t unless, within LeakWait, a goroutine of this module
// other than the caller's has a stack that contains frame and every other
// one has ended: the goroutine left after a Close is an abandoned
// application callback, in the application's function frame names (a test
// function's closure), and no library worker is left (engineering
// standards/lifecycle.md, "Leaked workers and abandoned callbacks").
func Abandoned(t reporterF, frame string) { abandoned(t, frame, LeakWait) }

// abandoned is Abandoned with the wait given.
func abandoned(t reporterF, frame string, wait time.Duration) {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		left := running(stacks())
		in, other := 0, []string(nil)
		for _, s := range left {
			if strings.Contains(s, frame) {
				in++
			} else {
				other = append(other, s)
			}
		}
		if in > 0 && len(other) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutine(s) in %s, %d other(s) left:\n%s", in, frame, len(other), strings.Join(other, "\n\n"))
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// noGoroutine is NoGoroutine with the wait given.
func noGoroutine(t reporterF, frame string, wait time.Duration) {
	t.Helper()
	if left := waitGone(nil, frame, wait); len(left) > 0 {
		t.Fatalf("%d goroutine(s) in %s left:\n%s", len(left), frame, strings.Join(left, "\n\n"))
	}
}

// waitGone polls until no goroutine is left that is not in before, runs
// code of this module and, when frame is set, has frame in its stack; it
// returns the stacks of those left after d.
func waitGone(before map[string]bool, frame string, d time.Duration) []string {
	deadline := time.Now().Add(d)
	for {
		left := leftOver(stacks(), before, frame)
		if len(left) == 0 || time.Now().After(deadline) {
			return left
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// stacks returns the stacks of every goroutine but the caller's and those
// of Undisturbed: the one that measures stalls, and the one of the test,
// which waits for the attempt.
func stacks() []string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	all := strings.Split(string(buf), "\n\n")
	// The first is the caller's.
	return slices.DeleteFunc(all[1:], func(s string) bool {
		return strings.Contains(s, "testenv.undisturbed(") || strings.Contains(s, "testenv.(*stallWatch).watch(")
	})
}

// goroutineIDs returns the IDs of the goroutines of stacks.
func goroutineIDs(stacks []string) map[string]bool {
	ids := make(map[string]bool, len(stacks))
	for _, s := range stacks {
		ids[goroutineID(s)] = true
	}
	return ids
}

// goroutineID returns the ID of a stack, "goroutine 7 [running]:...": "7".
func goroutineID(stack string) string {
	f := strings.Fields(stack)
	if len(f) < 2 || f[0] != "goroutine" {
		return ""
	}
	return f[1]
}

// leftOver returns the stacks that are not in before, run code of this
// module other than the test framework's, and contain frame.
func leftOver(stacks []string, before map[string]bool, frame string) []string {
	var out []string
	for _, s := range stacks {
		if before[goroutineID(s)] || !strings.Contains(s, module) || strings.Contains(s, "testing.(*M).") {
			continue
		}
		if frame != "" && !strings.Contains(s, frame) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// Blocking is a callback whose first call blocks until it is released: it
// checks that a Close waits for a callback in progress ([Blocking.Check]).
type Blocking struct {
	entered, release, done chan struct{}
	first                  sync.Once
	releaseOnce            sync.Once
	returned               atomic.Bool // the first call returned
	after                  bool        // returned, when the Close returned
}

// NewBlocking returns a Blocking.
func NewBlocking() *Blocking {
	return &Blocking{entered: make(chan struct{}), release: make(chan struct{}), done: make(chan struct{})}
}

// Call is the callback: its first call reports that it runs and waits
// until Check releases it; later calls return at once.
func (b *Blocking) Call() {
	first := false
	b.first.Do(func() { first = true })
	if !first {
		return
	}
	close(b.entered)
	<-b.release
	b.returned.Store(true)
}

// Closed is called by the code under test once its Close returned.
func (b *Blocking) Closed() {
	b.after = b.returned.Load()
	close(b.done)
}

func (b *Blocking) unblock() { b.releaseOnce.Do(func() { close(b.release) }) }

// Check waits for the first call of Call and runs start, which starts a
// Close that calls Closed when it returns. It fails t unless that Close
// waits in sync.(*WaitGroup).Wait called from waiter, with each of in in
// its stack (see [Waiting]), while the call is in progress, and returns
// only once the call, released then, returned. Each wait is bounded by
// LeakWait.
func (b *Blocking) Check(t reporterF, start func(), waiter string, in ...string) {
	t.Helper()
	b.check(t, start, waiter, in, LeakWait)
}

// check is Check with the wait given.
func (b *Blocking) check(t reporterF, start func(), waiter string, in []string, wait time.Duration) {
	t.Helper()
	defer b.unblock()
	select {
	case <-b.entered:
	case <-time.After(wait):
		t.Fatalf("the callback was not called")
		return
	}
	start()
	if !waiting(t, b.done, waiter, in, wait) {
		t.Fatalf("Close returned while the callback was in progress")
		return
	}
	b.unblock()
	select {
	case <-b.done:
	case <-time.After(wait):
		t.Fatalf("Close has not returned after the callback returned")
		return
	}
	if !b.after {
		t.Fatalf("Close returned before the callback returned")
	}
}

// Waiting reports whether a goroutine of this module other than the
// caller's waits in sync.(*WaitGroup).Wait called from a function whose
// name contains waiter (such as "implicit.(*Endpoint).Close"), with each
// of in in its stack. It polls until there is one, and returns true, or
// until done is closed, and returns false; it fails t when neither happens
// within LeakWait.
func Waiting(t reporterF, done <-chan struct{}, waiter string, in ...string) bool {
	t.Helper()
	return waiting(t, done, waiter, in, LeakWait)
}

// waiting is Waiting with the wait given.
func waiting(t reporterF, done <-chan struct{}, waiter string, in []string, d time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		select {
		case <-done:
			return false
		default:
		}
		for _, s := range leftOver(stacks(), nil, "") {
			if waitsIn(s, waiter, in) {
				return true
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no goroutine waits in %s", waiter)
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// waitsIn reports whether stack waits in sync.(*WaitGroup).Wait called from
// a function whose name contains waiter, or in the Wait of an
// internal/workers group called from it (directly or through Shutdown),
// with each of in in the stack.
func waitsIn(stack, waiter string, in []string) bool {
	for _, f := range in {
		if !strings.Contains(stack, f) {
			return false
		}
	}
	lines := strings.Split(stack, "\n")
	for i, l := range lines {
		// A function's line, its file's line, then its caller's line.
		if strings.HasPrefix(l, "sync.(*WaitGroup).Wait(") && i+2 < len(lines) && strings.Contains(lines[i+2], waiter) {
			return true
		}
		if strings.Contains(l, "/internal/workers.(*Group).Wait(") && strings.Contains(strings.Join(lines[i+1:], "\n"), waiter) {
			return true
		}
	}
	return false
}
