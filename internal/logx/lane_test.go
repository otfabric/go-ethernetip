// SPDX-License-Identifier: MIT

package logx

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/internal/workers"
)

// blockingLogger blocks every entry until release is closed, after
// signalling entered.
type blockingLogger struct {
	plainLogger
	entered chan struct{}
	release chan struct{}
	debugOn bool
}

func (b *blockingLogger) block(level, f string, a []any) {
	b.entered <- struct{}{}
	<-b.release
	b.add(level, f, a)
}
func (b *blockingLogger) Debugf(f string, a ...any) { b.block("D", f, a) }
func (b *blockingLogger) Infof(f string, a ...any)  { b.block("I", f, a) }
func (b *blockingLogger) Warnf(f string, a ...any)  { b.block("W", f, a) }
func (b *blockingLogger) Errorf(f string, a ...any) { b.block("E", f, a) }
func (b *blockingLogger) DebugEnabled() bool        { return b.debugOn }

// waitUntil polls cond for up to five seconds.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestLaneWritesOffTheCaller: an entry of a logger on a lane is written on
// the lane's goroutine: the caller returns while the application's logger
// blocks. At most maxQueuedEntries wait; the rest, and those queued at
// Close, are dropped and counted. The group's Wait counts the entry in
// progress as abandoned past its bound.
func TestLaneWritesOffTheCaller(t *testing.T) {
	var g workers.Group
	b := &blockingLogger{entered: make(chan struct{}, 1), release: make(chan struct{})}
	lane := NewLane(&g)
	l := New(b, "server").OnLane(lane)
	l.Info("first", "k", 1)
	<-b.entered
	for i := range maxQueuedEntries + 5 {
		l.Warn("more", "i", i)
	}
	if got := lane.Dropped(); got != 5 {
		t.Fatalf("Dropped = %d with the lane full, want 5", got)
	}
	lane.Close()
	if got := lane.Dropped(); got != 5+maxQueuedEntries {
		t.Fatalf("Dropped = %d after Close, want %d", got, 5+maxQueuedEntries)
	}
	l.Error("after close")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if n := g.Wait(ctx); n != 1 || g.AbandonedRunning() != 1 {
		t.Fatalf("Wait abandoned %d (running %d), want 1", n, g.AbandonedRunning())
	}
	close(b.release)
	waitUntil(t, "the abandoned entry to return", func() bool { return g.AbandonedRunning() == 0 })
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.lines) != 1 || !strings.Contains(b.lines[0], "first") {
		t.Fatalf("written %q, want the first entry only", b.lines)
	}
}

// TestLaneEveryLevel: every level and the context variants go to the lane,
// in order, with the component's fields; DebugEnabled reports what the
// application said for the previous entry.
func TestLaneEveryLevel(t *testing.T) {
	var g workers.Group
	b := &blockingLogger{entered: make(chan struct{}, 8), release: make(chan struct{})}
	close(b.release)
	lane := NewLane(&g)
	l := New(b, "server", "k", "v").OnLane(lane).With("x", 1)
	if !l.DebugEnabled() {
		t.Fatal("DebugEnabled false before any entry")
	}
	ctx := context.Background()
	l.Debug("d")
	l.Info("i")
	l.Warn("w")
	l.Error("e")
	l.DebugContext(ctx, "dc")
	l.WarnContext(ctx, "wc")
	waitUntil(t, "six entries", func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.lines) == 6 })
	if l.DebugEnabled() {
		t.Error("DebugEnabled true after the application said false")
	}
	b.mu.Lock()
	got := strings.Join(b.lines, "|")
	b.mu.Unlock()
	for _, want := range []string{"D ethernetip server k=v x=1: d", "I ", ": i", ": w", ": e", ": dc", ": wc"} {
		if !strings.Contains(got, want) {
			t.Errorf("entries %q lack %q", got, want)
		}
	}
	lane.Close()
	if n := g.Wait(context.Background()); n != 0 {
		t.Fatalf("Wait abandoned %d", n)
	}
	var nilLogger *Logger
	if nilLogger.OnLane(lane) != nil || (*Lane)(nil).Dropped() != 0 {
		t.Error("nil logger or lane")
	}
}

// goexitLogger ends the goroutine of its first entry.
type goexitLogger struct {
	plainLogger
	exited bool
}

func (x *goexitLogger) Infof(f string, a ...any) {
	x.mu.Lock()
	first := !x.exited
	x.exited = true
	x.mu.Unlock()
	if first {
		runtime.Goexit()
	}
	x.add("I", f, a)
}

// TestLaneGoexit: a logger that ends the lane's goroutine (runtime.Goexit)
// loses its entry; a new goroutine writes what waits.
func TestLaneGoexit(t *testing.T) {
	var g workers.Group
	x := &goexitLogger{}
	lane := NewLane(&g)
	l := New(x, "server").OnLane(lane)
	l.Info("lost")
	l.Info("kept")
	waitUntil(t, "the entry after the Goexit", func() bool { x.mu.Lock(); defer x.mu.Unlock(); return len(x.lines) == 1 })
	lane.Close()
	g.Wait(context.Background())
}

// TestLaneDrain: Drain returns at once on an idle lane, at the end of its
// context while an entry is being written, and once the entries queued
// before it are written otherwise.
func TestLaneDrain(t *testing.T) {
	var g workers.Group
	b := &blockingLogger{entered: make(chan struct{}, 2), release: make(chan struct{})}
	lane := NewLane(&g)
	l := New(b, "server").OnLane(lane)
	lane.Drain(context.Background()) // idle
	l.Info("first")
	l.Info("second")
	<-b.entered
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	lane.Drain(ctx)
	if ctx.Err() == nil {
		t.Fatal("Drain returned before its context ended while an entry is written")
	}
	close(b.release)
	lane.Drain(context.Background())
	b.mu.Lock()
	n := len(b.lines)
	b.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d entries written when Drain returned, want 2", n)
	}
	lane.Close()
	if n := g.Wait(context.Background()); n != 0 || lane.Dropped() != 0 {
		t.Fatalf("Wait abandoned %d, Dropped = %d", n, lane.Dropped())
	}
}

// drainingLogger drains its own lane from its first entry and records
// whether that Drain returned.
type drainingLogger struct {
	plainLogger
	lane     *Lane
	drained  bool // owned by the lane's goroutine
	returned chan struct{}
}

func (d *drainingLogger) Infof(f string, a ...any) {
	if !d.drained {
		d.drained = true
		d.lane.Drain(context.Background())
		close(d.returned)
	}
	d.add("I", f, a)
}

// TestLaneDrainFromApplicationCode: Drain called from application code
// (here the logger, on the lane's goroutine, with an entry queued behind
// it) does not wait for the entry being written; Close from it drops what
// waits.
func TestLaneDrainFromApplicationCode(t *testing.T) {
	var g workers.Group
	lane := NewLane(&g)
	d := &drainingLogger{lane: lane, returned: make(chan struct{})}
	l := New(d, "server").OnLane(lane)
	l.Info("first")
	l.Info("second")
	select {
	case <-d.returned:
	case <-time.After(5 * time.Second):
		t.Fatal("Drain from the lane's own entry has not returned")
	}
	lane.Drain(context.Background())
	lane.Close()
	g.Wait(context.Background())
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.lines) != 2 {
		t.Fatalf("%d entries written, want 2", len(d.lines))
	}
}
