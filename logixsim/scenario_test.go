// SPDX-License-Identifier: MIT

package logixsim

import (
	"context"
	"errors"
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

// The tags can be replaced under a player: a step then fails and is not tried
// again.
func TestTagsReplaced(t *testing.T) {
	c := simulate(t, file(t, demoFile))
	p, err := c.Play(ramp(0))
	must(t, err)
	must(t, c.Tags().Replace(logix.NewTagServer()))
	for i := range 3 {
		if err := p.Advance(time.Second); err == nil {
			t.Errorf("step %d on no tags", i)
		}
	}
	must(t, p.Run(context.Background()))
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
