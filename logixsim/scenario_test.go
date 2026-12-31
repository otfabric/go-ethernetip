// SPDX-License-Identifier: MIT

package logixsim

import (
	"context"
	"errors"
	"math"
	"testing"
	"testing/synctest"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/logix"
)

func set(name string, v int32) logix.TagWrite {
	return logix.TagWrite{Tag: name, Value: dint(v)}
}

func speed(t *testing.T, c *Controller, want int64) {
	t.Helper()
	v, err := c.Tags().Get("LineSpeed")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := v.Int(0); err != nil || n != want {
		t.Errorf("LineSpeed %d, %v, want %d", n, err, want)
	}
}

func ramp(repeat time.Duration) Scenario {
	return Scenario{Repeat: repeat, Steps: []Step{
		{At: 0, Set: []logix.TagWrite{set("LineSpeed", 100)}},
		{At: time.Second, Set: []logix.TagWrite{set("LineSpeed", 200), set("Pump.Speed", 2), set("Secret", 3)}},
		{At: time.Second, Set: []logix.TagWrite{set("LineSpeed", 300)}},
	}}
}

func TestAdvance(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	s := ramp(3 * time.Second)
	p, err := c.Play(s)
	must(t, err)
	s.Steps[0].Set[0].Value.Data[0] = 1 // the player has its own
	speed(t, c, 1200)
	must(t, p.Advance(0))
	speed(t, c, 100)
	must(t, p.Advance(999*time.Millisecond))
	speed(t, c, 100)
	must(t, p.Advance(time.Millisecond))
	speed(t, c, 300)
	must(t, p.Advance(2*time.Second))
	speed(t, c, 100)
	must(t, p.Advance(7*time.Second)) // two rounds and one second
	speed(t, c, 300)
	if p.Now() != 10*time.Second {
		t.Errorf("now %v", p.Now())
	}
	if err := p.Advance(-1); !errors.Is(err, ethernetip.ErrInvalidOption) || p.Now() != 10*time.Second {
		t.Errorf("%v at %v", err, p.Now())
	}
}

func TestPlayRefuses(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	step := func(at time.Duration, w ...logix.TagWrite) Step { return Step{At: at, Set: w} }
	for name, s := range map[string]Scenario{
		"absent":           {Steps: []Step{step(0, set("Absent", 1))}},
		"another type":     {Steps: []Step{step(0, logix.TagWrite{Tag: "LineSpeed", Value: logix.Value{Type: cip.TypeREAL, Count: 1, Data: make([]byte, 4)}})}},
		"a constant":       {Steps: []Step{step(0, set("maxspeed", 1))}},
		"no order":         {Steps: []Step{step(2, set("LineSpeed", 1)), step(1, set("LineSpeed", 1))}},
		"negative time":    {Steps: []Step{step(-1, set("LineSpeed", 1))}},
		"repeats at once":  {Steps: []Step{step(0, set("LineSpeed", 1))}, Repeat: 1},
		"repeats too soon": {Steps: []Step{step(time.Second, set("LineSpeed", 1))}, Repeat: time.Second},
		"repeats nothing":  {Repeat: time.Second},
		"no tag":           {Steps: []Step{step(0, set("Program:Main", 1))}},
	} {
		if _, err := c.Play(s); err == nil {
			t.Errorf("%s is played", name)
		}
	}
	speed(t, c, 1200)
	p, err := c.Play(Scenario{})
	must(t, err)
	must(t, p.Advance(time.Hour))
	must(t, p.Run(context.Background()))
	if p, err := c.Play(Scenario{Steps: []Step{step(0, set("Program:Main.Step", 1), set("Totals[1]", 4))}}); err != nil || p.Advance(0) != nil {
		t.Error(err)
	}
}

func TestRun(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	synctest.Test(t, func(t *testing.T) {
		p, err := c.Play(ramp(0))
		must(t, err)
		began := time.Now()
		if err := p.Run(context.Background()); err != nil || time.Since(began) != time.Second {
			t.Errorf("%v after %v", err, time.Since(began))
		}
		speed(t, c, 300)

		// Without an end it plays until it is told to stop, and goes on later.
		p, err = c.Play(ramp(2 * time.Second))
		must(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		defer cancel()
		if err := p.Run(ctx); !errors.Is(err, context.DeadlineExceeded) || p.Now() != 2*time.Second {
			t.Errorf("%v at %v", err, p.Now())
		}
		speed(t, c, 100)
		must(t, p.Advance(time.Second))
		speed(t, c, 300)
	})
}

// A player is for the declarations it was checked against. After another
// database, or a change of this one, it does nothing more.
func TestPlayerEndsWithItsDatabase(t *testing.T) {
	other := func(constant bool) *logix.TagServer {
		ts := logix.NewTagServer()
		must(t, ts.AddTag("LineSpeed", cip.TypeDINT))
		must(t, ts.SetConstant("LineSpeed", constant))
		return ts
	}
	for name, change := range map[string]func(ts *logix.TagServer) error{
		"replaced, a constant now": func(ts *logix.TagServer) error { return ts.Replace(other(true)) },
		"replaced, no constant":    func(ts *logix.TagServer) error { return ts.Replace(other(false)) },
		"made a constant":          func(ts *logix.TagServer) error { return ts.SetConstant("LineSpeed", true) },
		"another tag":              func(ts *logix.TagServer) error { return ts.AddTag("New", cip.TypeDINT) },
	} {
		c := simulate(t, file(t, demoFile))
		p, err := c.Play(Scenario{Repeat: 2 * time.Second, Steps: ramp(0).Steps[:1]})
		must(t, err)
		must(t, p.Advance(time.Second))
		must(t, change(c.Tags()))
		must(t, c.Tags().Set("LineSpeed", dint(7)))
		for range 2 {
			if err := p.Advance(time.Second); !errors.Is(err, logix.ErrChanged) || p.Now() != time.Second {
				t.Errorf("%s: %v at %v", name, err, p.Now())
			}
		}
		if err := p.Run(context.Background()); !errors.Is(err, logix.ErrChanged) {
			t.Errorf("%s: %v", name, err)
		}
		speed(t, c, 7)
	}
}

// A database that comes while a player runs is never written by it.
func TestPlayerAndReplaceConcurrent(t *testing.T) {
	for range 50 {
		c := simulate(t, file(t, demoFile))
		p, err := c.Play(Scenario{Repeat: time.Millisecond, Steps: ramp(0).Steps[:1]})
		must(t, err)
		done := make(chan error)
		go func() {
			for {
				if err := p.Advance(time.Millisecond); err != nil {
					done <- err
					return
				}
			}
		}()
		ts := logix.NewTagServer()
		must(t, ts.AddTag("LineSpeed", cip.TypeDINT))
		must(t, ts.Set("LineSpeed", dint(7)))
		must(t, c.Tags().Replace(ts))
		if err := <-done; !errors.Is(err, logix.ErrChanged) {
			t.Fatal(err)
		}
		speed(t, c, 7)
	}
}

// Play checks against the tags the controller has now, not those of the project
// it was made of.
func TestPlayAfterReplace(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	ts := logix.NewTagServer()
	must(t, ts.AddTag("LineSpeed", cip.TypeDINT))
	must(t, ts.AddTag("New", cip.TypeDINT))
	must(t, ts.SetConstant("LineSpeed", true))
	must(t, ts.AddAlias("Same", "LineSpeed"))
	must(t, c.Tags().Replace(ts))
	one := func(name string) Scenario { return Scenario{Steps: []Step{{Set: []logix.TagWrite{set(name, 5)}}}} }
	for _, name := range []string{"LineSpeed", "Same", "Setpoint"} {
		if _, err := c.Play(one(name)); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p, err := c.Play(one("New"))
	must(t, err)
	must(t, p.Advance(0))
	if v, err := c.Tags().Get("New"); err != nil || v.Data[0] != 5 {
		t.Errorf("%v, %v", v, err)
	}
}

// Time that cannot be represented is an error, and changes nothing.
func TestTimeOverflow(t *testing.T) {
	const end = time.Duration(math.MaxInt64)
	c := simulate(t, file(t, demoFile))
	p, err := c.Play(ramp(0))
	must(t, err)
	must(t, p.Advance(time.Second))
	must(t, c.Tags().Set("LineSpeed", dint(7)))
	for _, d := range []time.Duration{end, end - time.Second + 1} {
		if err := p.Advance(d); !errors.Is(err, ethernetip.ErrInvalidOption) || p.Now() != time.Second {
			t.Errorf("%v: %v at %v", d, err, p.Now())
		}
	}
	must(t, p.Advance(end-time.Second))
	if err := p.Advance(1); !errors.Is(err, ethernetip.ErrInvalidOption) || p.Now() != end {
		t.Errorf("%v at %v", err, p.Now())
	}
	speed(t, c, 7)

	// The second step of the third round, and then the third round itself, is
	// after the last time there is.
	for _, last := range []time.Duration{end/2 - 1, 1} {
		p, err = c.Play(Scenario{Repeat: end / 2, Steps: []Step{{At: 0, Set: []logix.TagWrite{set("LineSpeed", 1)}}, {At: last, Set: []logix.TagWrite{set("LineSpeed", 2)}}}})
		must(t, err)
		must(t, p.Advance(end))
		if p.Now() != end {
			t.Errorf("at %v", p.Now())
		}
		must(t, p.Advance(0))
		if err := p.Run(context.Background()); !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("a scenario that repeats has ended: %v", err)
		}
	}
	p, err = c.Play(Scenario{Repeat: end, Steps: []Step{{Set: []logix.TagWrite{set("LineSpeed", 3)}}}})
	must(t, err)
	must(t, p.Advance(end))
	speed(t, c, 3)
}

// An element of an array of BOOL is a bit of a DWORD in a scenario, as for a
// client.
func TestStepOfBOOLArray(t *testing.T) {
	c := simulate(t, project(t, `<Tags>`+tag("Flags", "BOOL", rw+` Constant="false" Dimensions="64"`, "")+alias("Bit37", "Flags[37]")+`</Tags>`))
	p, err := c.Play(Scenario{Steps: []Step{{Set: []logix.TagWrite{{Tag: "Flags[1].5", Value: logix.Value{Type: cip.TypeBOOL, Count: 1, Data: []byte{1}}}}}}})
	must(t, err)
	must(t, p.Advance(0))
	if v, err := c.Tags().Get("Bit37"); err != nil || v.Data[0] != 1 {
		t.Errorf("%v, %v", v, err)
	}
}
