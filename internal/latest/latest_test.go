// SPDX-License-Identifier: MIT

package latest

import (
	"context"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

func TestMain(m *testing.M) { os.Exit(testenv.RunLeakChecked(m)) }

// gate is a deliver function whose calls report on entered and wait for
// release while held.
type gate struct {
	value            atomic.Int64 // the producer's state
	got              chan int64
	entered, release chan struct{}
	hold             atomic.Bool
	exit             atomic.Bool // the next call ends its goroutine
}

func newGate() *gate {
	return &gate{got: make(chan int64, 64), entered: make(chan struct{}, 64), release: make(chan struct{})}
}

func (g *gate) deliver() {
	v := g.value.Load()
	if g.hold.Load() {
		g.entered <- struct{}{}
		<-g.release
	}
	g.got <- v
	if g.exit.CompareAndSwap(true, false) {
		runtime.Goexit()
	}
}

func recv[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(testenv.LeakWait):
		t.Fatalf("%s did not happen", what)
		var zero T
		return zero
	}
}

// TestSupersede (C1, C5): while deliver blocks, Signal returns at once;
// the values signalled meanwhile are superseded but the latest, which is
// delivered next.
func TestSupersede(t *testing.T) {
	g := newGate()
	l := New(g.deliver)
	g.hold.Store(true)
	g.value.Store(1)
	l.Signal()
	recv(t, g.entered, "the first delivery")
	for v := int64(2); v <= 10; v++ {
		g.value.Store(v)
		l.Signal()
	}
	if n := l.Superseded(); n != 8 {
		t.Fatalf("superseded %d, want 8", n)
	}
	if !l.Calling() {
		t.Fatal("not calling while deliver runs")
	}
	g.hold.Store(false)
	close(g.release)
	if v := recv(t, g.got, "the first value"); v != 1 {
		t.Fatalf("first %d", v)
	}
	if v := recv(t, g.got, "the latest value"); v != 10 {
		t.Fatalf("latest %d, want 10", v)
	}
	l.Close()
	testenv.NoGoroutine(t, "latest.(*Lane).run")
	l.Signal() // after Close: counted, not delivered
	l.Close()  // idempotent
	if n := l.Discarded(); n != 1 {
		t.Fatalf("discarded %d, want 1 (the signal after Close)", n)
	}
	select {
	case v := <-g.got:
		t.Fatalf("%d delivered after Close", v)
	default:
	}
}

// TestCloseAbandons (C4, C11): Close does not wait for a deliver call in
// progress, which is counted until it returns; nothing is delivered after
// it, and its goroutine then ends.
func TestCloseAbandons(t *testing.T) {
	g := newGate()
	l := New(g.deliver)
	g.hold.Store(true)
	l.Signal()
	recv(t, g.entered, "the delivery")
	l.Signal() // waits behind the call
	done := make(chan struct{})
	go func() { l.Close(); close(done) }()
	recv(t, done, "Close")
	if !l.Calling() {
		t.Fatal("the abandoned call is not counted")
	}
	if n := l.Discarded(); n != 1 {
		t.Fatalf("discarded %d, want 1 (the value waiting at Close)", n)
	}
	testenv.Abandoned(t, "latest.(*gate).deliver")
	g.hold.Store(false)
	close(g.release)
	recv(t, g.got, "the abandoned call's return")
	testenv.NoGoroutine(t, "latest.(*Lane).run")
	if l.Calling() {
		t.Fatal("still counted after it returned")
	}
	select {
	case v := <-g.got:
		t.Fatalf("%d delivered after Close", v)
	default:
	}
}

// TestCloseFromDeliver (C4): Close called from deliver, on the lane's
// goroutine, returns.
func TestCloseFromDeliver(t *testing.T) {
	var l *Lane
	done := make(chan struct{})
	l = New(func() { l.Close(); close(done) })
	l.Signal()
	recv(t, done, "Close from deliver")
	testenv.NoGoroutine(t, "latest.(*Lane).run")
}

// TestIdleClose: Close waits for an idle goroutine to end; a lane that
// never started has none.
func TestIdleClose(t *testing.T) {
	New(func() {}).Close()
	g := newGate()
	l := New(g.deliver)
	l.Signal()
	recv(t, g.got, "the delivery")
	l.Close()
	testenv.NoGoroutine(t, "latest.(*Lane).run")
}

// TestGoexit (C10): deliver that ends its goroutine: a new goroutine takes
// over the value that waits.
func TestGoexit(t *testing.T) {
	g := newGate()
	l := New(g.deliver)
	defer l.Close()
	g.hold.Store(true)
	g.exit.Store(true)
	g.value.Store(1)
	l.Signal()
	recv(t, g.entered, "the delivery")
	g.value.Store(2)
	l.Signal()
	g.hold.Store(false)
	close(g.release)
	if v := recv(t, g.got, "the exiting call"); v != 1 {
		t.Fatalf("got %d", v)
	}
	if v := recv(t, g.got, "the value after the exit"); v != 2 {
		t.Fatalf("got %d, want 2", v)
	}
	// And a later signal is delivered by the new goroutine.
	g.value.Store(3)
	l.Signal()
	if v := recv(t, g.got, "a later value"); v != 3 {
		t.Fatalf("got %d, want 3", v)
	}
}

// TestSignalAllocations (C12): Signal allocates nothing once the lane's
// goroutine runs.
func TestSignalAllocations(t *testing.T) {
	g := newGate()
	l := New(g.deliver)
	g.hold.Store(true)
	l.Signal()
	recv(t, g.entered, "the delivery")
	if n := testing.AllocsPerRun(100, l.Signal); n != 0 {
		t.Errorf("Signal allocates %v", n)
	}
	l.Close()
	g.hold.Store(false)
	close(g.release)
	recv(t, g.got, "the call's return")
	testenv.NoGoroutine(t, "latest.(*Lane).run")
}

// TestSignalWhileWakePending: a signal while a wake-up is still pending
// (the goroutine took the previous value without waiting for it) is
// delivered too.
func TestSignalWhileWakePending(t *testing.T) {
	entered, next := make(chan int64, 4), make(chan struct{})
	var value atomic.Int64
	l := New(func() {
		entered <- value.Load()
		<-next
	})
	value.Store(1)
	l.Signal()
	recv(t, entered, "the first delivery")
	value.Store(2)
	l.Signal() // waits; its wake-up stays pending
	next <- struct{}{}
	if v := recv(t, entered, "the second delivery"); v != 2 {
		t.Fatalf("second %d", v)
	}
	value.Store(3)
	l.Signal() // the wake-up of the second is still pending
	next <- struct{}{}
	if v := recv(t, entered, "the third delivery"); v != 3 {
		t.Fatalf("third %d", v)
	}
	if n := l.Superseded(); n != 0 {
		t.Fatalf("superseded %d", n)
	}
	close(next)
	l.Close()
	testenv.NoGoroutine(t, "latest.(*Lane).run")
}

// TestAccountedLane: a lane made with NewIn is a worker of its owner's
// group. After Close, the group's Wait waits for a delivery in progress
// within its bound, then counts it as abandoned (and as running until it
// returns); nothing is delivered after it.
func TestAccountedLane(t *testing.T) {
	var g workers.Group
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	l := NewIn(&g, func() {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	})
	l.Signal()
	<-entered
	l.Signal()
	l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if n := g.Wait(ctx); n != 1 || g.Abandoned() != 1 || g.AbandonedRunning() != 1 {
		t.Fatalf("Wait abandoned %d (Abandoned %d, running %d), want 1", n, g.Abandoned(), g.AbandonedRunning())
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for g.AbandonedRunning() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the abandoned delivery is still running after it returned")
		}
		time.Sleep(time.Millisecond)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d deliveries, want 1", n)
	}
	waitDiscarded(t, l, 1)
}

func waitDiscarded(t *testing.T, l *Lane, want uint64) {
	t.Helper()
	deadline := time.Now().Add(testenv.LeakWait)
	for l.Discarded() != want {
		if time.Now().After(deadline) {
			t.Fatalf("discarded %d, want %d", l.Discarded(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestAccountedLaneDrains (C6, graceful drain): Close of an accounted lane
// still delivers the value waiting behind the call in progress, within the
// group's bound; nothing is discarded.
func TestAccountedLaneDrains(t *testing.T) {
	var g workers.Group
	g1 := newGate()
	l := NewIn(&g, g1.deliver)
	g1.hold.Store(true)
	g1.value.Store(1)
	l.Signal()
	recv(t, g1.entered, "the first delivery")
	g1.value.Store(2)
	l.Signal()
	l.Close()
	g1.hold.Store(false)
	close(g1.release)
	if n := g.Wait(context.Background()); n != 0 {
		t.Fatalf("Wait abandoned %d", n)
	}
	if a, b := recv(t, g1.got, "the first value"), recv(t, g1.got, "the waiting value"); a != 1 || b != 2 {
		t.Fatalf("delivered %d, %d; want 1, 2", a, b)
	}
	if n := l.Discarded(); n != 0 {
		t.Fatalf("discarded %d", n)
	}
	testenv.NoGoroutine(t, "latest.(*Lane).run")
}

// TestAccountedLaneIdle: an idle accounted lane's goroutine ends at Close,
// and the group's Wait abandons nothing.
func TestAccountedLaneIdle(t *testing.T) {
	var g workers.Group
	done := make(chan struct{}, 1)
	l := NewIn(&g, func() { done <- struct{}{} })
	l.Signal()
	<-done
	l.Close()
	if n := g.Wait(context.Background()); n != 0 {
		t.Fatalf("Wait abandoned %d", n)
	}
	l2 := NewIn(&g, func() { t.Error("delivered after the group stopped") })
	l2.Signal()
	l2.Close()
	waitDiscarded(t, l2, 1)
}
