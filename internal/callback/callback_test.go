// SPDX-License-Identifier: MIT

package callback

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/otfabric/go-ethernetip/internal/logx"
)

// recorder is an ethernetip.Logger that keeps its entries.
type recorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *recorder) add(level, f string, a []any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, level+" "+fmt.Sprintf(f, a...))
}
func (r *recorder) Debugf(f string, a ...any) { r.add("D", f, a) }
func (r *recorder) Infof(f string, a ...any)  { r.add("I", f, a) }
func (r *recorder) Warnf(f string, a ...any)  { r.add("W", f, a) }
func (r *recorder) Errorf(f string, a ...any) { r.add("E", f, a) }

// stopsAbnormally is application code that does not return normally.
func stopsAbnormally() { panic(errors.New("stopped by test")) }

func TestDo(t *testing.T) {
	rec := &recorder{}
	log := logx.New(rec, "test")
	ran := false
	if !Do(log, "Normal", func() { ran = true }) || !ran {
		t.Fatal("a function that returns normally is not reported as such")
	}
	if len(rec.lines) != 0 {
		t.Fatalf("entries for a normal return: %q", rec.lines)
	}
	if Do(log, "Handler", stopsAbnormally) {
		t.Fatal("a function that does not return normally is reported as returned")
	}
	if len(rec.lines) != 1 {
		t.Fatalf("%d entries, want 1: %q", len(rec.lines), rec.lines)
	}
	e := rec.lines[0]
	for _, want := range []string{"E ", "callback=Handler", "value=stopped by test", "stopsAbnormally"} {
		if !strings.Contains(e, want) {
			t.Errorf("entry %q lacks %q", e, want)
		}
	}
	// Without a logger the failure is still stopped.
	if Do(nil, "Handler", stopsAbnormally) {
		t.Fatal("a function that does not return normally is reported as returned")
	}
}

// TestDoGoexit: application code that calls runtime.Goexit is logged as
// such, and its goroutine ends; Resume continues the work on another.
func TestDoGoexit(t *testing.T) {
	rec := &recorder{}
	log := logx.New(rec, "test")
	resumed := make(chan struct{})
	ended := make(chan bool, 1)
	go func() {
		done := false
		defer Resume(&done, func() { close(resumed) })
		ended <- Do(log, "Handler", runtime.Goexit)
		done = true
	}()
	<-resumed
	select {
	case <-ended:
		t.Fatal("Do returned after runtime.Goexit")
	default:
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.lines) != 1 || !strings.Contains(rec.lines[0], "value=runtime.Goexit") || !strings.Contains(rec.lines[0], "callback=Handler") {
		t.Errorf("entries %q", rec.lines)
	}
	// A goroutine that returned is not resumed.
	done := true
	Resume(&done, func() { t.Error("resumed after a return") })
}

// blockingValue is a panic value whose methods block: rendering it must
// not call them.
type blockingValue struct{ ch chan struct{} }

func (b blockingValue) String() string { <-b.ch; return "never" }
func (b blockingValue) Error() string  { <-b.ch; return "never" }

type myString string

func (myString) String() string { select {} }

// TestValue (C1): a panic value is rendered by its type, without calling
// a method of the application's; the text of the runtime's errors and of
// errors.New and fmt.Errorf is kept.
func TestValue(t *testing.T) {
	var m map[string]int
	var nilMapWrite any
	func() {
		defer func() { nilMapWrite = recover() }()
		m["x"] = 1
	}()
	joined := errors.Join(blockingValue{})
	for _, tc := range []struct {
		v    any
		want string
	}{
		{"text", "text"},
		{42, "42"},
		{true, "true"},
		{1.5, "1.5"},
		{errors.New("plain"), "plain"},
		{fmt.Errorf("wrapped: %w", errors.New("x")), "wrapped: x"},
		{fmt.Errorf("two: %w %w", errors.New("x"), errors.New("y")), "two: x y"},
		{nilMapWrite, "assignment to entry in nil map"},
		{blockingValue{}, "callback.blockingValue"},
		{&blockingValue{}, "*callback.blockingValue"},
		{myString("s"), "callback.myString"},
		{joined, "*errors.joinError"},
		{nil, "<nil>"},
	} {
		if got := Value(tc.v); got != tc.want {
			t.Errorf("Value(%T) = %q, want %q", tc.v, got, tc.want)
		}
	}
}
