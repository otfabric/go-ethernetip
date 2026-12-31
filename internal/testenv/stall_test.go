// SPDX-License-Identifier: MIT

package testenv

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// outerTB records what Undisturbed reports to the test.
type outerTB struct {
	testing.TB
	fatal, logs []string
}

func (o *outerTB) Helper()                   {}
func (o *outerTB) Fatal(a ...any)            { o.fatal = append(o.fatal, fmt.Sprint(a...)) }
func (o *outerTB) Fatalf(f string, a ...any) { o.fatal = append(o.fatal, fmt.Sprintf(f, a...)) }
func (o *outerTB) Log(a ...any)              { o.logs = append(o.logs, fmt.Sprint(a...)) }
func (o *outerTB) Logf(f string, a ...any)   { o.logs = append(o.logs, fmt.Sprintf(f, a...)) }

// clock is a source of stalls that the test sets: total is the sum of the
// stalls so far, and a window has those since it was opened as one.
type clock struct {
	total time.Duration
	open  int
}

type clockWindow struct {
	c    *clock
	from time.Duration
}

func (c *clock) window() stallWindow { c.open++; return &clockWindow{c, c.total} }

func (w *clockWindow) longest() time.Duration { return w.c.total - w.from }
func (w *clockWindow) close()                 { w.c.open-- }

const testLimit, long = 100 * time.Millisecond, 200 * time.Millisecond

// A timed assertion that fails during a stall is repeated a bounded number
// of times; without a stall it is final.
func TestUndisturbedTimed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stalls []time.Duration // of each attempt; the last for the rest
		fails  int             // the first attempts that fail
		runs   int
		fatal  bool
	}{
		{"success", []time.Duration{0}, 0, 1, false},
		{"success during a stall", []time.Duration{long}, 0, 1, false},
		{"failure", []time.Duration{0}, 9, 1, true},
		{"failure just below the limit", []time.Duration{testLimit - 1}, 9, 1, true},
		{"failure during a stall, then success", []time.Duration{long}, 2, 3, false},
		{"failure during a stall, then without one", []time.Duration{long, 0}, 9, 2, true},
		{"failure during a stall each time", []time.Duration{long}, 9, stallAttempts, true},
	} {
		for name, fail := range map[string]func(t testing.TB){
			"Fail": testing.TB.Fail, "FailNow": testing.TB.FailNow,
			"Error": func(t testing.TB) { t.Error("late") }, "Errorf": func(t testing.TB) { t.Errorf("late") },
			"Fatal": func(t testing.TB) { t.Fatal("late") }, "Fatalf": func(t testing.TB) { t.Fatalf("late") },
		} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				o, c, runs := &outerTB{TB: t}, &clock{}, 0
				undisturbed(o, testLimit, c.window, func(t *Attempt) {
					runs++
					m := t.Timed()
					c.total += tc.stalls[min(runs, len(tc.stalls))-1]
					if runs <= tc.fails {
						fail(m)
						if !t.Failed() {
							o.logs = append(o.logs, "not failed")
						}
					}
				})
				if runs != tc.runs || (len(o.fatal) == 1) != tc.fatal || len(o.fatal) > 1 || slices.Contains(o.logs, "not failed") {
					t.Errorf("%d runs, fatal %q, log %q; want %d, %v", runs, o.fatal, o.logs, tc.runs, tc.fatal)
				}
				if tc.fatal && !strings.Contains(o.fatal[0], "stall_test.go:") {
					t.Errorf("message %q", o.fatal[0])
				}
			})
		}
	}
}

// Every other failure is final, however long the process stood still: an
// ordinary assertion, one in a Cleanup function, one beside a timed one,
// and an attempt or a Cleanup function that ends without having returned.
func TestUndisturbedFinal(t *testing.T) {
	for name, fail := range map[string]func(t *Attempt){
		"Fail": (*Attempt).Fail, "FailNow": (*Attempt).FailNow,
		"Error": func(t *Attempt) { t.Error("x") }, "Errorf": func(t *Attempt) { t.Errorf("x") },
		"Fatal": func(t *Attempt) { t.Fatal("x") }, "Fatalf": func(t *Attempt) { t.Fatalf("x") },
		"Skip": func(t *Attempt) { t.Skip("x") }, "Skipf": func(t *Attempt) { t.Skipf("x") }, "SkipNow": (*Attempt).SkipNow,
		"Fatal in Cleanup":               func(t *Attempt) { t.Cleanup(func() { t.Fatal("x") }) },
		"Error, then a timed one":        func(t *Attempt) { m := t.Timed(); t.Error("x"); m.Fatal("late") },
		"a timed one, then in Cleanup":   func(t *Attempt) { t.Cleanup(func() { t.Error("x") }); late(t) },
		"Goexit":                         func(*Attempt) { runtime.Goexit() },
		"Goexit in Cleanup":              func(t *Attempt) { t.Cleanup(runtime.Goexit) },
		"a timed one, Goexit in Cleanup": func(t *Attempt) { t.Cleanup(runtime.Goexit); late(t) },
		"Goexit after Log":               func(t *Attempt) { t.Log("so far"); runtime.Goexit() },
	} {
		t.Run(name, func(t *testing.T) {
			o, c, runs := &outerTB{TB: t}, &clock{}, 0
			undisturbed(o, testLimit, c.window, func(t *Attempt) {
				runs++
				outer := t.Timed()
				c.total += long
				if outer.now.longest() != long {
					t.Log("the stall is not measured")
				}
				fail(t)
			})
			if runs != 1 || len(o.fatal) != 1 {
				t.Errorf("%d runs, fatal %q, log %q; want one final failure", runs, o.fatal, o.logs)
			}
		})
	}
}

// late fails a timed assertion during a stall.
func late(t *Attempt) {
	m := t.Timed()
	m.now.(*clockWindow).c.total += long
	m.Fatal("late")
}

// Only a stall in the time measured counts: none before Timed or after End,
// and with Progress none before its last but one call.
func TestTimedWindow(t *testing.T) {
	for _, tc := range []struct {
		name  string
		f     func(m func() *Timed, stall func()) *Timed
		final bool
	}{
		{"before Timed", func(m func() *Timed, stall func()) *Timed { stall(); return m() }, true},
		{"in it", func(m func() *Timed, stall func()) *Timed { x := m(); stall(); return x }, false},
		{"in it, then End", func(m func() *Timed, stall func()) *Timed { x := m(); stall(); x.End(); return x }, false},
		{"after End", func(m func() *Timed, stall func()) *Timed { x := m(); x.End(); stall(); x.End(); return x }, true},
		{"before the last Progress", func(m func() *Timed, stall func()) *Timed { x := m(); x.Progress(); stall(); x.Progress(); return x }, false},
		{"before the last but one Progress", func(m func() *Timed, stall func()) *Timed {
			x := m()
			stall()
			for range 5 {
				x.Progress()
			}
			return x
		}, true},
		{"of another measurement", func(m func() *Timed, stall func()) *Timed { m(); stall(); return m() }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, c, runs := &outerTB{TB: t}, &clock{}, 0
			undisturbed(o, testLimit, c.window, func(t *Attempt) {
				if runs++; runs > 1 {
					return
				}
				tc.f(t.Timed, func() { c.total += long }).Errorf("late")
			})
			if final := len(o.fatal) == 1; final != tc.final || (runs == 1) != tc.final {
				t.Errorf("%d runs, fatal %q; want final %v", runs, o.fatal, tc.final)
			}
			if c.open > 3*runs {
				t.Errorf("%d windows left open", c.open)
			}
		})
	}
}

// The cleanup functions run at the end of each attempt, the last one first,
// also after a failure, and those that they add.
func TestUndisturbedCleanup(t *testing.T) {
	o, c := &outerTB{TB: t}, &clock{}
	var order []int
	runs := 0
	undisturbed(o, testLimit, c.window, func(t *Attempt) {
		t.Helper()
		t.Cleanup(func() { order = append(order, 1) })
		t.Cleanup(func() { order = append(order, 2); t.Cleanup(func() { order = append(order, 3) }) })
		if runs++; runs == 1 {
			late(t)
		}
		t.Log("a", 1)
		t.Logf("b %d", 2)
	})
	if len(o.fatal) != 0 || !slices.Equal(order, []int{2, 3, 1, 2, 3, 1}) {
		t.Errorf("fatal %q, cleanup %v", o.fatal, order)
	}
	if n := len(o.logs); n != 3 || !strings.HasPrefix(o.logs[0], "attempt 1 says nothing") || !strings.HasSuffix(o.logs[1], ": a 1") || !strings.HasSuffix(o.logs[2], ": b 2") {
		t.Errorf("log %q", o.logs)
	}
}

// The watch on a clock of the test: a stall counts as far as it is in the
// window, also before the watch has noticed it.
func TestStallWatch(t *testing.T) {
	start := time.Now()
	w := &stallWatch{last: start}
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	open := func(ms int) *openWindow {
		o := w.window().(*openWindow)
		o.from = at(ms)
		return o
	}
	a := open(0)
	for ms := 1; ms <= 5; ms++ {
		w.tick(at(ms))
	}
	if a.most != 0 {
		t.Errorf("stall %v without one", a.most)
	}
	b := open(10) // within the stall from 5 to 50
	w.tick(at(50))
	w.tick(at(51))
	if a.most != 44*time.Millisecond || b.most != 40*time.Millisecond {
		t.Errorf("stalls %v, %v; want 44ms, 40ms", a.most, b.most)
	}
	w.last = time.Now().Add(-time.Second)
	c := open(0)
	c.from = w.last
	if d := c.longest(); d < 900*time.Millisecond {
		t.Errorf("a stall that the watch has not noticed: %v", d)
	}
	b.close()
	if len(w.open) != 2 || slices.Contains(w.open, b) {
		t.Errorf("%d windows", len(w.open))
	}
}

// Undisturbed on the real watch: the leak checks see what an attempt leaves,
// and not the goroutines of Undisturbed itself.
func TestUndisturbedLeakChecks(t *testing.T) {
	Undisturbed(t, time.Hour, func(t *Attempt) {
		m := t.Timed()
		NoGoroutine(t, "testenv.(*stallWatch)")
		NoGoroutine(t, "testenv.TestUndisturbedLeakChecks")
		release, done := make(chan struct{}), make(chan struct{})
		go func() { defer close(done); <-release }()
		Abandoned(m, "testenv.TestUndisturbedLeakChecks")
		close(release)
		<-done
	})
	NoGoroutine(t, "testenv.(*stallWatch)")
}
