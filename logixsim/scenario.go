// SPDX-License-Identifier: MIT

package logixsim

import (
	"context"
	"fmt"
	"math"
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
	mark     logix.ChangeMark // of the tags the scenario was checked against
	scenario Scenario
	now      time.Duration
	start    time.Duration // of this round
	next     int           // step
	beyond   bool          // the scenario goes on after the last time there is
	ended    error         // the tags are others now
}

// Play checks a scenario against the tags that the controller has now, and
// returns a player that stands before its first step. Nothing is set yet. It
// fails when a name is not served, a value does not fit, or a step writes a
// constant, or a tag that may be one, which no logic can do; a tag without
// external access can be set.
//
// The player is for these tags. When they are replaced, or a tag, type, access
// or constant changes ([logix.TagServer.ChangeMark]), it has ended: Advance and
// Run set nothing more and return [logix.ErrChanged]. Play again then.
func (c *Controller) Play(s Scenario) (*Player, error) {
	p := &Player{tags: c.tags, mark: c.tags.ChangeMark(), scenario: Scenario{Steps: make([]Step, len(s.Steps)), Repeat: s.Repeat}}
	last := time.Duration(0)
	for i, step := range s.Steps {
		if step.At < last {
			return nil, fmt.Errorf("%w: step %d: %v is before %v", ethernetip.ErrInvalidOption, i, step.At, last)
		}
		last = step.At
		set := make([]logix.TagWrite, len(step.Set))
		for k, w := range step.Set {
			w.Value.Data = append([]byte(nil), w.Value.Data...)
			set[k] = w
		}
		p.scenario.Steps[i] = Step{At: step.At, Set: set}
		mark, err := c.tags.CheckAll(set)
		if err == nil && mark != p.mark {
			err = logix.ErrChanged
		}
		if err != nil {
			return nil, fmt.Errorf("step %d: %w", i, err)
		}
	}
	if s.Repeat != 0 && (s.Repeat < time.Millisecond || s.Repeat <= last || len(s.Steps) == 0) {
		return nil, fmt.Errorf("%w: a scenario that repeats after %v, with its last step at %v", ethernetip.ErrInvalidOption, s.Repeat, last)
	}
	return p, nil
}

// Now returns the time of the scenario.
func (p *Player) Now() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.now
}

// add returns the sum of two times that are not negative, and false when a
// Duration cannot hold it.
func add(a, b time.Duration) (time.Duration, bool) { return a + b, a <= math.MaxInt64-b }

// Advance moves the time of the scenario by d and does the steps that are due,
// in their order, one at the present time included: Advance(0) does those at 0.
// With it a test needs no waiting and has the same result each time.
//
// A negative d, and one that leads to a time above what a time.Duration holds
// (292 years), is an error and changes nothing. After [logix.ErrChanged]
// the time stands still, at the step that was not done.
func (p *Player) Advance(d time.Duration) error {
	if d < 0 {
		return fmt.Errorf("%w: time does not go back (%v)", ethernetip.ErrInvalidOption, d)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.by(p.now, d)
}

// by moves the time to d after from.
func (p *Player) by(from, d time.Duration) error {
	now, ok := add(from, d)
	if !ok {
		return fmt.Errorf("%w: %v after %v is no time a scenario can have", ethernetip.ErrInvalidOption, d, from)
	}
	if p.ended == nil && p.tags.ChangeMark() != p.mark {
		p.ended = logix.ErrChanged
	}
	for p.ended == nil {
		at, ok := p.due()
		if !ok || at > now {
			p.now = max(p.now, now)
			return nil
		}
		p.now = max(p.now, at)
		// The tags are compared again, together with setting them.
		if err := p.tags.SetAllAt(p.mark, p.scenario.Steps[p.next].Set); err != nil {
			p.ended = fmt.Errorf("step at %v: %w", at, err)
			break
		}
		if p.next++; p.next == len(p.scenario.Steps) && p.scenario.Repeat > 0 {
			if start, ok := add(p.start, p.scenario.Repeat); ok {
				p.start, p.next = start, 0
			} else {
				p.beyond = true
			}
		}
	}
	return p.ended
}

// due returns the time of the next step, and false when there is none.
func (p *Player) due() (time.Duration, bool) {
	if p.next >= len(p.scenario.Steps) {
		return 0, false
	}
	at, ok := add(p.start, p.scenario.Steps[p.next].At)
	p.beyond = p.beyond || !ok
	return at, ok
}

// Run plays the scenario in real time from where it stands, until its last
// step, which returns nil, or until ctx ends, which returns its error. After
// that it can go on, with Run or Advance. Steps that are late, because the
// computer was busy or asleep, are done at once and in their order. It fails as
// Advance does; that the tags changed is seen when the next step is due.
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
		err := p.by(from, time.Since(began))
		at, more := p.due()
		beyond := p.beyond
		p.mu.Unlock()
		switch {
		case err != nil:
			return err
		case beyond:
			return fmt.Errorf("%w: the next step is at no time a scenario can have", ethernetip.ErrInvalidOption)
		case !more:
			return nil
		}
		timer.Reset(at - from - time.Since(began))
	}
}
