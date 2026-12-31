// SPDX-License-Identifier: MIT

package logixsim

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/logix"
)

// Step sets values at a time of a [Scenario].
type Step struct {
	// At is the time since the start of the scenario.
	At time.Duration
	// Set are the values, set in one step: a request sees all of them or none
	// (logix.TagServer.SetAll). A name may have an index, a member or a bit.
	Set []logix.TagWrite
}

// Scenario is what happens in a simulated controller by itself. It stands for
// the logic that does not run.
type Scenario struct {
	// Steps are in the order of their time. Two at one time are two steps, and
	// a client can see the first without the second.
	Steps []Step
	// Repeat starts the scenario again after this time, from its first step;
	// 0 plays it once. It is at least a millisecond and after the last step. The
	// values of the project are not set back.
	Repeat time.Duration
}

// Player plays a scenario. It is safe for concurrent use.
type Player struct {
	mu       sync.Mutex
	tags     *logix.TagServer
	scenario Scenario
	now      time.Duration
	start    time.Duration // of this round
	next     int           // step
}

// Play checks a scenario against the project and returns a player that stands
// before its first step. Nothing is set yet. It fails when a name is not
// served, a value does not fit, or a step writes a constant, which no logic can
// do; a tag without external access can be set.
func (c *Controller) Play(s Scenario) (*Player, error) {
	invalid := func(i int, format string, args ...any) error {
		return fmt.Errorf("%w: step %d: %s", ethernetip.ErrInvalidOption, i, fmt.Sprintf(format, args...))
	}
	last := time.Duration(0)
	// The values are tried on another controller of the same project.
	try := &Controller{project: c.project, constant: map[string]bool{}}
	ts, err := try.build()
	if err != nil {
		return nil, err
	}
	for i, step := range s.Steps {
		if step.At < last {
			return nil, invalid(i, "%v is before %v", step.At, last)
		}
		last = step.At
		for _, w := range step.Set {
			if try.constant[strings.ToLower(tagOf(w.Tag))] {
				return nil, invalid(i, "%s is a constant, or may be one", w.Tag)
			}
		}
		if err := ts.SetAll(step.Set); err != nil {
			return nil, fmt.Errorf("step %d: %w", i, err)
		}
	}
	if s.Repeat != 0 && (s.Repeat < time.Millisecond || s.Repeat <= last || len(s.Steps) == 0) {
		return nil, fmt.Errorf("%w: a scenario that repeats after %v, with its last step at %v", ethernetip.ErrInvalidOption, s.Repeat, last)
	}
	p := &Player{tags: c.tags, scenario: s}
	p.scenario.Steps = make([]Step, len(s.Steps))
	for i, step := range s.Steps {
		set := make([]logix.TagWrite, len(step.Set))
		for k, w := range step.Set {
			w.Value.Data = append([]byte(nil), w.Value.Data...)
			set[k] = w
		}
		p.scenario.Steps[i] = Step{At: step.At, Set: set}
	}
	return p, nil
}

// tagOf returns the full name of the tag that a name begins with.
func tagOf(name string) string {
	from := 0
	if strings.HasPrefix(strings.ToLower(name), "program:") {
		if from = strings.IndexByte(name, '.') + 1; from == 0 {
			return name
		}
	}
	if i := strings.IndexAny(name[from:], ".["); i >= 0 {
		return name[:from+i]
	}
	return name
}

// Now returns the time of the scenario.
func (p *Player) Now() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.now
}

// Advance moves the time of the scenario by d and does the steps that are due,
// in their order, one at the present time included: Advance(0) does those at 0.
// With it a test needs no waiting and has the same result each time. A step
// fails only when the tags of the controller were replaced, and is then not
// done again.
func (p *Player) Advance(d time.Duration) error {
	if d < 0 {
		return fmt.Errorf("%w: time does not go back (%v)", ethernetip.ErrInvalidOption, d)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.to(p.now + d)
}

func (p *Player) to(now time.Duration) error {
	for {
		at, ok := p.due()
		if !ok || at > now {
			p.now = max(p.now, now)
			return nil
		}
		p.now = max(p.now, at)
		step := p.scenario.Steps[p.next]
		if p.next++; p.next == len(p.scenario.Steps) && p.scenario.Repeat > 0 {
			p.next, p.start = 0, p.start+p.scenario.Repeat
		}
		if err := p.tags.SetAll(step.Set); err != nil {
			return fmt.Errorf("step at %v: %w", at, err)
		}
	}
}

// due returns the time of the next step, and false after the last one.
func (p *Player) due() (time.Duration, bool) {
	if p.next >= len(p.scenario.Steps) {
		return 0, false
	}
	return p.start + p.scenario.Steps[p.next].At, true
}

// Run plays the scenario in real time from where it stands, until its last
// step, which returns nil, or until ctx ends, which returns its error. After
// Run it can go on, with Run or Advance. Steps that are late, because the computer was busy or
// asleep, are done at once and in their order.
func (p *Player) Run(ctx context.Context) error {
	began, from := time.Now(), p.Now()
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
		p.mu.Lock()
		err := p.to(from + time.Since(began))
		at, more := p.due()
		p.mu.Unlock()
		if err != nil || !more {
			return err
		}
		timer.Reset(at - from - time.Since(began))
	}
}
