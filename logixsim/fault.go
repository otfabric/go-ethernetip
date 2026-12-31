// SPDX-License-Identifier: MIT

package logixsim

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/logix"
	"github.com/otfabric/go-ethernetip/server"
)

// FaultKind is what a [Fault] does to a request. For a write the kinds differ
// in what is true afterwards, and in what a client can know of it.
type FaultKind uint8

// Kinds of faults.
const (
	// FaultRefuse answers with Fault.Status. Nothing is done.
	FaultRefuse FaultKind = iota + 1
	// FaultDelay waits for Fault.Delay, then carries the request out and
	// answers. The request was received, so a write whose client no longer waits
	// still takes effect: also when the client closed its TCP connection
	// meanwhile, which the server sees only after the request, and when the
	// Class 3 connection it came on timed out, on which no answer is sent then.
	// It does not when the server closed, or ended the TCP connection, or the
	// project was replaced meanwhile.
	FaultDelay
	// FaultLateAnswer carries the request out, and answers after Fault.Delay,
	// unless the TCP connection or the Class 3 connection has ended by then.
	FaultLateAnswer
	// FaultLostAnswer carries the request out and does not answer. The last
	// request of a Class 3 connection that is still open can be repeated with its
	// sequence count: it gets the answer and is not carried out again
	// (server.DropReply). Any other request sent again is a new one.
	FaultLostAnswer
	// FaultDisconnect does nothing and ends the TCP connection, with its session
	// and the Class 3 connections on it.
	FaultDisconnect
	// FaultDisconnectAfter carries the request out and ends the TCP connection,
	// as FaultDisconnect, in place of the answer.
	FaultDisconnectAfter
)

var faultNames = [...]string{"", "refuse", "delay", "late-answer", "lost-answer", "disconnect", "disconnect-after"}

// String returns the name of the kind, "lost-answer" for example.
func (k FaultKind) String() string {
	if k == 0 || int(k) >= len(faultNames) {
		return fmt.Sprintf("FaultKind(%d)", uint8(k))
	}
	return faultNames[k]
}

// Fault is something that goes wrong with reads and writes of tags. A tag list, a
// template and the change mark are served as ever.
type Fault struct {
	Kind FaultKind
	// Tag is the full name of a tag, without index or member; empty for every
	// tag. The name of an alias is for the requests that use it, that of its
	// target for all that reach it.
	Tag string
	// Reads and Writes say which requests; with neither, both.
	Reads, Writes bool
	// Skip lets that many requests pass first, and Times ends the fault after
	// that many; 0 is without an end. A fragment, and a request in a Multiple
	// Service Packet, counts as one. In such a packet the requests before and
	// after it are carried out, unless the connection ended, and a lost answer is that of
	// the whole packet.
	Skip, Times int
	// Status is the general status of FaultRefuse, and of no other kind. It is
	// one after which a client knows that nothing was written
	// (logix.OutcomeRefused): not 0x01, 0x06, 0x07, 0x11, 0x1B or 0x22, which a
	// device also answers when the write was done or may have been.
	Status cip.GeneralStatus
	// Delay is that of FaultDelay and FaultLateAnswer, and of no other kind, in
	// real time. The next requests of the same connection wait too.
	Delay time.Duration
}

// Injected is a fault that is set.
type Injected struct {
	c     *Controller
	fault Fault
	seen  int // requests it is for
	hits  int
}

// Inject sets a fault. When several are for one request, the first one set that has
// not ended counts. A fault stays when the project is replaced
// ([Controller.Load]).
func (c *Controller) Inject(f Fault) (*Injected, error) {
	waits := f.Kind == FaultDelay || f.Kind == FaultLateAnswer
	var why string
	switch {
	case f.Kind < FaultRefuse || f.Kind > FaultDisconnectAfter:
		why = "no such kind"
	case (f.Kind == FaultRefuse) != (f.Status != cip.StatusSuccess):
		why = "a status is for a refusal, which needs one"
	case f.Kind == FaultRefuse && logix.OutcomeOf(&ethernetip.CIPError{Status: f.Status}) != logix.OutcomeRefused:
		why = fmt.Sprintf("status %v (0x%02X) does not say that nothing was written", f.Status, uint8(f.Status))
	case waits != (f.Delay > 0) || f.Delay < 0:
		why = "a delay is for a fault that waits, which needs one"
	case f.Skip < 0 || f.Times < 0:
		why = "a negative number of requests"
	}
	if why != "" {
		return nil, fmt.Errorf("%w: fault %v: %s", ethernetip.ErrInvalidOption, f.Kind, why)
	}
	if f.Tag != "" {
		if _, err := c.tags.Get(f.Tag); err != nil {
			return nil, fmt.Errorf("fault %v: %w", f.Kind, err)
		}
	}
	if !f.Reads && !f.Writes {
		f.Reads, f.Writes = true, true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	i := &Injected{c: c, fault: f}
	c.faults = append(c.faults, i)
	return i, nil
}

// Hits returns how many requests the fault was applied to.
func (i *Injected) Hits() int {
	i.c.mu.Lock()
	defer i.c.mu.Unlock()
	return i.hits
}

// Remove ends the fault. A request that waits in it goes on as it began.
func (i *Injected) Remove() {
	i.c.mu.Lock()
	defer i.c.mu.Unlock()
	i.c.faults = slices.DeleteFunc(i.c.faults, func(x *Injected) bool { return x == i })
}

// pick counts a request and returns the fault for it.
func (c *Controller) pick(r logix.TagRequest) (Fault, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, i := range c.faults {
		f := &i.fault
		if r.Write() && !f.Writes || !r.Write() && !f.Reads || f.Tag != "" && !strings.EqualFold(f.Tag, r.Name) && !strings.EqualFold(f.Tag, r.Tag) {
			continue
		}
		if f.Times > 0 && i.hits == f.Times {
			continue
		}
		if i.seen++; i.seen > f.Skip {
			i.hits++
			return *f, true
		}
	}
	return Fault{}, false
}

// serve is the Intercept of the tags.
func (c *Controller) serve(ctx context.Context, r logix.TagRequest, serve func() cip.Response) cip.Response {
	f, ok := c.pick(r)
	if !ok {
		return serve()
	}
	switch f.Kind {
	case FaultRefuse:
		return cip.Response{Status: f.Status}
	case FaultDelay:
		wait(ctx, f.Delay)
		return serve()
	case FaultLateAnswer:
		resp := serve()
		wait(ctx, f.Delay)
		return resp
	case FaultLostAnswer:
		server.DropReply(ctx)
		return serve()
	case FaultDisconnect:
		server.EndConnection(ctx)
		return cip.Response{Status: cip.StatusDeviceStateConflict}
	default: // FaultDisconnectAfter
		resp := serve()
		server.EndConnection(ctx)
		return resp
	}
}

func wait(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
