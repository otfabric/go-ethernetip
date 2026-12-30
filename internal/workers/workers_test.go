// SPDX-License-Identifier: MIT

package workers

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func expired() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// TestWaitJoins: Wait returns once every worker is done, and stops the
// group.
func TestWaitJoins(t *testing.T) {
	var g Group
	w := g.Add()
	go func() {
		time.Sleep(10 * time.Millisecond)
		w.App(func() {})
		g.Done(w)
	}()
	if n := g.Wait(context.Background()); n != 0 {
		t.Fatalf("Wait abandoned %d", n)
	}
	if !g.Stopped() || g.Abandoned() != 0 {
		t.Fatalf("stopped %v, abandoned %d", g.Stopped(), g.Abandoned())
	}
	if w.App(func() { t.Error("application code ran after Wait") }) {
		t.Error("App valid after Wait")
	}
}

// TestWaitAbandonsAppOnly: past the bound, Wait still joins a worker in
// the library's code and abandons only the one inside App, whose result
// is invalid.
func TestWaitAbandonsAppOnly(t *testing.T) {
	var g Group
	inApp, lib := g.Add(), g.Add()
	entered, release := make(chan struct{}), make(chan struct{})
	result := make(chan bool, 1)
	go func() {
		result <- inApp.App(func() { close(entered); <-release })
		g.Done(inApp)
	}()
	<-entered
	libDone := make(chan struct{})
	go func() {
		time.Sleep(50 * time.Millisecond) // the library's own, bounded work
		// Signalled before Done: Wait may return as soon as Done runs.
		close(libDone)
		g.Done(lib)
	}()
	if n := g.Wait(expired()); n != 1 {
		t.Fatalf("Wait abandoned %d, want 1", n)
	}
	select {
	case <-libDone:
	default:
		t.Fatal("Wait returned before the worker in library code ended")
	}
	if g.Abandoned() != 1 {
		t.Fatalf("Abandoned = %d", g.Abandoned())
	}
	close(release)
	if <-result {
		t.Error("the abandoned call's result is valid")
	}
}

// TestDoneInsideApp: a worker done while inside App (a Close from
// application code) is not waited for, and its App ends normally; no App
// starts after Wait.
func TestDoneInsideApp(t *testing.T) {
	var g Group
	w := g.Add()
	ok := w.App(func() {
		if !w.App(func() {}) { // nested
			t.Error("nested App invalid")
		}
		g.Done(w)
		g.Done(w) // a second Done does nothing
		if n := g.Wait(context.Background()); n != 0 {
			t.Errorf("Wait abandoned %d", n)
		}
	})
	if !ok {
		t.Error("App of a worker done invalid")
	}
	if w.App(func() { t.Error("application code ran after Wait") }) {
		t.Error("App valid after Wait")
	}
}

// TestNestedAbandoned: a nested App returning after Wait abandoned its
// worker is invalid, and the abandoned worker runs no more application
// code, a second Wait included.
func TestNestedAbandoned(t *testing.T) {
	var g Group
	w := g.Add()
	entered, release := make(chan struct{}), make(chan struct{})
	results := make(chan bool, 3)
	go func() {
		defer g.Done(w)
		results <- w.App(func() {
			results <- w.App(func() { close(entered); <-release })
		})
		results <- w.App(func() { t.Error("ran on an abandoned worker") })
	}()
	<-entered
	if n := g.Wait(expired()); n != 1 {
		t.Fatalf("Wait abandoned %d", n)
	}
	if n := g.Wait(expired()); n != 0 {
		t.Fatalf("second Wait abandoned %d", n)
	}
	close(release)
	for i := 0; i < 3; i++ {
		if <-results {
			t.Errorf("result %d valid", i)
		}
	}
}

// TestAppGoexit: application code that ends its goroutine leaves the
// worker outside App.
func TestAppGoexit(t *testing.T) {
	var g Group
	w := g.Add()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer g.Done(w)
		w.App(runtime.Goexit)
	}()
	<-done
	if n := g.Wait(expired()); n != 0 {
		t.Fatalf("Wait abandoned %d", n)
	}
}

// TestNilWorkerAndContext: a nil worker runs f; With and From carry a
// worker.
func TestNilWorkerAndContext(t *testing.T) {
	var w *Worker
	ran := false
	if !w.App(func() { ran = true }) || !ran {
		t.Fatal("nil worker")
	}
	if From(context.Background()) != nil {
		t.Fatal("worker from an empty context")
	}
	var g Group
	x := g.Add()
	if From(With(context.Background(), x)) != x {
		t.Fatal("worker not carried")
	}
}

// TestWaitFromApp: a Wait called from application code (a Close from a
// callback) does not wait for the worker it runs on: once that is the one
// worker left, inside App, Wait abandons and counts it at once. It still
// waits for the other workers first.
func TestWaitFromApp(t *testing.T) {
	var g Group
	own, other := g.Add(), g.Add()
	otherDone := make(chan struct{})
	go func() {
		other.App(func() { time.Sleep(30 * time.Millisecond) })
		close(otherDone)
		g.Done(other)
	}()
	var n int
	var took time.Duration
	valid := own.App(func() {
		start := time.Now()
		n = g.Wait(context.Background())
		took = time.Since(start)
	})
	select {
	case <-otherDone:
	default:
		t.Fatal("Wait from App returned before the other worker ended")
	}
	if n != 1 || g.Abandoned() != 1 || valid {
		t.Fatalf("Wait from App: abandoned %d (total %d), result valid %v; want 1, 1, false", n, g.Abandoned(), valid)
	}
	if took > time.Second {
		t.Fatalf("Wait from App took %v", took)
	}
	if g.AbandonedRunning() != 0 {
		t.Fatalf("AbandonedRunning = %d after the call returned", g.AbandonedRunning())
	}
}

// TestWaitFromAppWaitsForLibrary: called from application code, Wait does
// not stop at one worker inside App while another runs the library's code.
func TestWaitFromAppWaitsForLibrary(t *testing.T) {
	var g Group
	own, lib := g.Add(), g.Add()
	libDone := make(chan struct{})
	go func() {
		time.Sleep(30 * time.Millisecond)
		close(libDone)
		g.Done(lib)
	}()
	own.App(func() { g.Wait(context.Background()) })
	select {
	case <-libDone:
	default:
		t.Fatal("Wait from App returned while a worker ran the library's code")
	}
}

// TestAbandonedRunning: an abandoned call counts in AbandonedRunning until
// it returns, also when it ends its goroutine; Abandoned keeps counting.
func TestAbandonedRunning(t *testing.T) {
	for _, exit := range []bool{false, true} {
		var g Group
		w := g.Add()
		entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			w.App(func() {
				close(entered)
				<-release
				if exit {
					runtime.Goexit()
				}
			})
		}()
		<-entered
		if n := g.Wait(expired()); n != 1 {
			t.Fatalf("Wait abandoned %d", n)
		}
		if g.AbandonedRunning() != 1 {
			t.Fatalf("AbandonedRunning = %d while the call runs", g.AbandonedRunning())
		}
		close(release)
		<-done
		if g.AbandonedRunning() != 0 || g.Abandoned() != 1 {
			t.Fatalf("goexit %v: AbandonedRunning %d, Abandoned %d after it returned", exit, g.AbandonedRunning(), g.Abandoned())
		}
	}
}

// TestAbandon: a worker given up on inside App is counted once, its result
// is invalid and it is done; one given up on before App runs no
// application code and is not counted; Wait waits for neither.
func TestAbandon(t *testing.T) {
	var g Group
	w := g.Add()
	entered, release, result := make(chan struct{}), make(chan struct{}), make(chan bool, 1)
	go func() {
		result <- w.App(func() { close(entered); <-release })
	}()
	<-entered
	if !g.Abandon(w) {
		t.Fatal("Abandon of a worker inside App did not count it")
	}
	if g.Abandon(w) {
		t.Fatal("a second Abandon counted the worker again")
	}
	if g.Abandoned() != 1 || g.AbandonedRunning() != 1 {
		t.Fatalf("Abandoned %d, AbandonedRunning %d; want 1, 1", g.Abandoned(), g.AbandonedRunning())
	}
	idle := g.Add()
	if g.Abandon(idle) {
		t.Fatal("Abandon of a worker outside App counted it")
	}
	if idle.App(func() { t.Error("application code ran on a worker given up on") }) {
		t.Fatal("App valid on a worker given up on")
	}
	if n := g.Wait(context.Background()); n != 0 {
		t.Fatalf("Wait abandoned %d", n)
	}
	close(release)
	if <-result {
		t.Fatal("the abandoned call's result is valid")
	}
	if g.Abandoned() != 1 || g.AbandonedRunning() != 0 {
		t.Fatalf("after it returned: Abandoned %d, AbandonedRunning %d; want 1, 0", g.Abandoned(), g.AbandonedRunning())
	}
}

// TestAbandonAfterWait: a worker that Wait abandoned is not counted again
// by Abandon.
func TestAbandonAfterWait(t *testing.T) {
	var g Group
	w := g.Add()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		w.App(func() { close(entered); <-release })
	}()
	<-entered
	if n := g.Wait(expired()); n != 1 {
		t.Fatalf("Wait abandoned %d", n)
	}
	if g.Abandon(w) || g.Abandoned() != 1 {
		t.Fatalf("Abandon after Wait counted the worker again: Abandoned %d", g.Abandoned())
	}
	close(release)
	<-done
}

// TestOverrunReported: a Wait that joins a worker in the library's code
// for OverrunAfter past its bound reports it once to the hook; without a
// hook it reports nothing.
func TestOverrunReported(t *testing.T) {
	got := make(chan time.Duration, 4)
	reported := make(chan struct{}, 4)
	previous := SetOverrunHook(func(d time.Duration) { got <- d; reported <- struct{}{} })
	t.Cleanup(func() { SetOverrunHook(previous) })
	var g Group
	w := g.Add()
	go func() {
		// The worker ends after the report, however late a slow machine lets
		// Wait look, and stays for some more looks: they report nothing.
		select {
		case <-reported:
			time.Sleep(20 * pollInterval)
		case <-time.After(30 * time.Second):
		}
		g.Done(w)
	}()
	if n := g.Wait(expired()); n != 0 {
		t.Fatalf("Wait abandoned %d", n)
	}
	select {
	case d := <-got:
		if d < OverrunAfter {
			t.Fatalf("reported after %v", d)
		}
	default:
		t.Fatal("no overrun reported")
	}
	if len(got) != 0 {
		t.Fatalf("%d more reports, want one per Wait", len(got))
	}
	if f := SetOverrunHook(nil); f == nil {
		t.Fatal("SetOverrunHook returned no previous hook")
	}
	var g2 Group
	w2 := g2.Add()
	go func() {
		time.Sleep(OverrunAfter + 50*time.Millisecond)
		g2.Done(w2)
	}()
	g2.Wait(expired())
	if len(got) != 0 {
		t.Fatal("reported without a hook")
	}
}

// TestWaitOthersFromApplicationCode: called from application code, Wait
// abandons at once the one worker left inside App (it may be its caller),
// WaitOthers waits for it within its context.
func TestWaitOthersFromApplicationCode(t *testing.T) {
	for _, others := range []bool{false, true} {
		var g Group
		w := g.Add()
		release := make(chan struct{})
		inApp := make(chan struct{})
		go func() {
			defer g.Done(w)
			w.App(func() { close(inApp); <-release })
		}()
		<-inApp
		time.AfterFunc(20*time.Millisecond, func() { close(release) })
		var n int
		var outer Group
		ow := outer.Add()
		ow.App(func() {
			if others {
				n = g.WaitOthers(context.Background())
			} else {
				n = g.Wait(context.Background())
			}
		})
		outer.Done(ow)
		if want := map[bool]int{false: 1, true: 0}[others]; n != want {
			t.Errorf("others=%v: abandoned %d, want %d", others, n, want)
		}
		if !others {
			<-release
		}
	}
}

// TestAfterWait: AfterWait runs on an abandoned worker after Wait returned,
// counted in AbandonedRunning while it runs.
func TestAfterWait(t *testing.T) {
	var g Group
	w := g.Add()
	g.Abandon(w)
	if g.Wait(context.Background()) != 0 {
		t.Fatal("Wait counted a worker abandoned before it")
	}
	ran := false
	w.AfterWait(func() {
		ran = true
		if g.AbandonedRunning() != 1 {
			t.Errorf("AbandonedRunning = %d inside AfterWait, want 1", g.AbandonedRunning())
		}
	})
	if !ran || g.AbandonedRunning() != 0 {
		t.Errorf("ran = %v, AbandonedRunning = %d after AfterWait", ran, g.AbandonedRunning())
	}
}

// TestOweCarriesCount: an abandoned App call of a worker that owes a
// release hands its count in AbandonedRunning to AfterWait without a gap;
// a release run by App itself is counted once.
func TestOweCarriesCount(t *testing.T) {
	var g Group
	w := g.Add()
	w.Owe(true)
	release := make(chan struct{})
	inApp := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer g.Done(w)
		valid := w.App(func() { close(inApp); <-release })
		if valid {
			t.Error("App valid after Wait abandoned it")
		}
		if n := g.AbandonedRunning(); n != 1 {
			t.Errorf("AbandonedRunning = %d between App and AfterWait, want 1", n)
		}
		w.AfterWait(func() {})
	}()
	<-inApp
	if n := g.Wait(expired()); n != 1 {
		t.Fatalf("Wait abandoned %d", n)
	}
	close(release)
	<-done
	if n := g.AbandonedRunning(); n != 0 {
		t.Errorf("AbandonedRunning = %d after AfterWait, want 0", n)
	}
	// Not owed (cleared before App runs the release): App's own count.
	var h Group
	v := h.Add()
	v.Owe(true)
	v.Owe(false)
	rel2, in2 := make(chan struct{}), make(chan struct{})
	go func() {
		defer h.Done(v)
		v.App(func() { close(in2); <-rel2 })
	}()
	<-in2
	h.Wait(expired())
	close(rel2)
	deadline := time.Now().Add(2 * time.Second)
	for h.AbandonedRunning() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := h.AbandonedRunning(); n != 0 {
		t.Errorf("AbandonedRunning = %d after the release returned, want 0", n)
	}
}
