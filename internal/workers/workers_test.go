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
