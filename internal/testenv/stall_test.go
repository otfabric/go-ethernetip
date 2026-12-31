// SPDX-License-Identifier: MIT

package testenv

import (
	"fmt"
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
func (o *outerTB) Fatalf(f string, a ...any) { o.fatal = append(o.fatal, fmt.Sprintf(f, a...)) }
func (o *outerTB) Log(a ...any)              { o.logs = append(o.logs, fmt.Sprint(a...)) }
func (o *outerTB) Logf(f string, a ...any)   { o.logs = append(o.logs, fmt.Sprintf(f, a...)) }
func stalls(d ...time.Duration) func() func() time.Duration {
	return func() func() time.Duration {
		return func() time.Duration {
			first := d[0]
			if len(d) > 1 {
				d = d[1:]
			}
			return first
		}
	}
}

func TestUndisturbed(t *testing.T) {
	const limit, none, long = 100 * time.Millisecond, time.Millisecond, 200 * time.Millisecond
	for _, tc := range []struct {
		name   string
		stalls []time.Duration
		fails  int // the first attempts that fail
		runs   int
		fatal  bool
	}{
		{"success", []time.Duration{none}, 0, 1, false},
		{"success during a stall", []time.Duration{long}, 0, 1, false},
		{"failure", []time.Duration{none}, 9, 1, true},
		{"failure just below the limit", []time.Duration{limit - 1}, 9, 1, true},
		{"failure during a stall, then success", []time.Duration{long}, 2, 3, false},
		{"failure during a stall, then without one", []time.Duration{long, none}, 9, 2, true},
		{"failure during a stall each time", []time.Duration{long}, 9, stallAttempts, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, runs := &outerTB{TB: t}, 0
			undisturbed(o, limit, stalls(tc.stalls...), func(t testing.TB) {
				if runs++; runs <= tc.fails {
					t.Fatalf("broken %d", runs)
				}
			})
			if runs != tc.runs || (len(o.fatal) == 1) != tc.fatal || len(o.fatal) > 1 {
				t.Errorf("%d runs, fatal %q; want %d, %v", runs, o.fatal, tc.runs, tc.fatal)
			}
			if tc.fatal && (!strings.Contains(o.fatal[0], fmt.Sprintf("broken %d", tc.runs)) || !strings.Contains(o.fatal[0], "stall_test.go:")) {
				t.Errorf("message %q", o.fatal[0])
			}
		})
	}
}

// Every way to fail is a failure of the attempt, and its cleanup functions
// run at its end, the last one first, also after a failure in one of them.
func TestUndisturbedAttempt(t *testing.T) {
	for name, fail := range map[string]func(t testing.TB){
		"Fail": testing.TB.Fail, "FailNow": testing.TB.FailNow,
		"Error": func(t testing.TB) { t.Error("x") }, "Errorf": func(t testing.TB) { t.Errorf("x") },
		"Fatal": func(t testing.TB) { t.Fatal("x") }, "Fatalf": func(t testing.TB) { t.Fatalf("x") },
		"Skip": func(t testing.TB) { t.Skip("x") }, "Skipf": func(t testing.TB) { t.Skipf("x") }, "SkipNow": testing.TB.SkipNow,
		"in Cleanup": func(t testing.TB) { t.Cleanup(func() { t.Fatal("x") }) },
	} {
		o := &outerTB{TB: t}
		var order []int
		undisturbed(o, time.Second, stalls(0), func(t testing.TB) {
			t.Helper()
			t.Cleanup(func() { order = append(order, 1) })
			t.Cleanup(func() { order = append(order, 2); t.Cleanup(func() { order = append(order, 3) }) })
			fail(t)
			if name != "in Cleanup" && !t.Failed() {
				o.logs = append(o.logs, "not failed")
			}
		})
		if len(o.fatal) != 1 || len(o.logs) != 0 || !slices.Equal(order, []int{2, 3, 1}) {
			t.Errorf("%s: fatal %q, log %q, cleanup %v", name, o.fatal, o.logs, order)
		}
	}
	o := &outerTB{TB: t}
	Undisturbed(o, time.Hour, func(t testing.TB) { t.Log("a", 1); t.Logf("b %d", 2) })
	if len(o.fatal) != 0 || len(o.logs) != 2 || !strings.HasSuffix(o.logs[0], ": a 1") || !strings.HasSuffix(o.logs[1], ": b 2") {
		t.Errorf("fatal %q, log %q", o.fatal, o.logs)
	}
}

func TestWatchStalls(t *testing.T) {
	stop := watchStalls()
	time.Sleep(20 * time.Millisecond)
	if d := stop(); d < 0 || d > LeakWait {
		t.Errorf("stall %v", d)
	}
}

// The leak checks see what an attempt leaves, and not the goroutines of
// Undisturbed itself.
func TestUndisturbedLeakChecks(t *testing.T) {
	Undisturbed(t, time.Hour, func(t testing.TB) {
		NoGoroutine(t, "testenv.watchStalls")
		NoGoroutine(t, "testenv.TestUndisturbedLeakChecks")
		release, done := make(chan struct{}), make(chan struct{})
		go func() { defer close(done); <-release }()
		Abandoned(t, "testenv.TestUndisturbedLeakChecks")
		close(release)
		<-done
	})
}
