// SPDX-License-Identifier: MIT

package implicit

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/appframe"
	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/closewait"
	"github.com/otfabric/go-ethernetip/internal/iohook"
	"github.com/otfabric/go-ethernetip/internal/latest"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

func init() {
	iohook.SetProducer = func(cfg any, f func() ([]byte, bool)) { cfg.(*Config).produce = f }
	iohook.SetConsumer = func(cfg any, f func([]byte, bool)) { cfg.(*Config).consume = f }
	iohook.CloseAll = func(ctx context.Context, conns []any) {
		var stopped []*Connection
		for _, c := range conns {
			if c := c.(*Connection); c.stop() {
				stopped = append(stopped, c)
			}
		}
		for _, c := range stopped {
			_, _ = c.finish(ctx, true)
		}
	}
}

// Config describes one I/O connection as seen from one end. "Produce" is
// the direction this end sends, "consume" the one it receives: for an
// originator O->T and T->O, for a target the reverse.
type Config struct {
	// Class is the transport class, 0 or 1.
	Class uint8

	// ProducedID is the connection ID of the datagrams this end sends;
	// zero when it sends none.
	ProducedID uint32
	// Destination is where the datagrams are sent: the peer's address and
	// I/O port, or a multicast group.
	Destination netip.AddrPort
	// ProduceRPI is the interval of production; required when ProducedID
	// is set.
	ProduceRPI time.Duration
	// ProduceFormat and ProduceSize are the real-time format and the size
	// of the application data produced (without sequence count and
	// header). Each production sends the data last given to
	// Connection.SetProduced, ProduceSize zero octets with run before the
	// first: no application code runs on the connection's goroutine.
	ProduceFormat Format
	ProduceSize   int
	// produce, set by the library's own packages (internal/iohook),
	// replaces the data of SetProduced.
	produce func() (data []byte, run bool)

	// ConsumedID is the connection ID of the datagrams this end receives;
	// zero when it receives none.
	ConsumedID uint32
	// Timeout is the inactivity timeout of consumption: without a valid
	// datagram for this long the connection times out. Zero disables it.
	Timeout time.Duration
	// FirstTimeout, when set, replaces Timeout until the first datagram
	// (some targets need longer to start producing).
	FirstTimeout time.Duration
	// ConsumeFormat and ConsumeSize are the format and the size of the
	// application data consumed; with ConsumeVariable the size is a
	// maximum.
	ConsumeFormat   Format
	ConsumeSize     int
	ConsumeVariable bool
	// Source, when valid, is the only address consumed datagrams are
	// accepted from (the port is not checked: originators send from any
	// port).
	Source netip.Addr
	// Group, when valid, is a multicast group to join for consumption,
	// on interface Interface (nil for the system's choice).
	Group     netip.Addr
	Interface *net.Interface
	// OnData is called with the latest consumed data that is new (a newer
	// Class 1 sequence count; every datagram for Class 0), and whether it
	// says run. It is never called on the endpoint's receiving goroutine:
	// the receiving goroutine stores the data in the connection's mailbox
	// and a goroutine of the connection's calls OnData, one call at a time,
	// so that a slow OnData delays neither the reception, nor the
	// connection's timeout, nor another connection. Data that a newer
	// datagram replaced before it was delivered is not delivered: missed
	// is the number of such datagrams since the previous call, and
	// Stats.Overwritten counts them all. data is only valid during the
	// call. Close and Shutdown, of the connection or of the endpoint,
	// still deliver data that waits when they begin, and wait for that
	// call and for one in progress within their bound (WithCloseTimeout);
	// past it they count the call as abandoned (Endpoint.Abandoned), and
	// data not delivered by then is counted (Stats.Discarded). A
	// connection that times out delivers the data that waits too. Nothing
	// is delivered once they returned. OnData may call them: called from
	// OnData, they count its goroutine as abandoned instead of waiting for
	// it. When OnData does not return normally, the failure is logged with
	// its stack, off the delivery goroutine (the logger never delays the
	// next delivery), and delivery goes on, on a new goroutine when OnData
	// ended its own (runtime.Goexit).
	OnData func(data []byte, run bool, missed uint64)
	// consume, set by the library's own packages (internal/iohook), is
	// called on the receiving goroutine instead of OnData.
	consume func(data []byte, run bool)
	// OnTimeout is called once when consumption times out, on the
	// connection's goroutine, after the connection stopped producing and
	// was closed: that goroutine has nothing else to do. Close and
	// Shutdown, of the connection or of the endpoint, wait for an OnTimeout
	// call in progress within their bound (WithCloseTimeout) and past it
	// count it as abandoned; called from OnTimeout, they count its
	// goroutine as abandoned instead of waiting for it. When it does not
	// return normally, the failure is logged with its stack.
	OnTimeout func()
}

// Stats are counters of a connection.
type Stats struct {
	Sent, Received, Dropped uint64
	// Duplicates are datagrams with an old sequence count: they keep the
	// connection alive but carry no new data.
	Duplicates   uint64
	LastReceived time.Time
	LastSent     time.Time
	// Overwritten counts the new data consumed that OnData was not called
	// with, because newer data replaced it first.
	Overwritten uint64
	// Repeated counts the productions that sent data not given since the
	// previous production (Connection.SetProduced was not called in
	// between): an application that gives data every ProduceRPI keeps it
	// at zero, and its growth shows late or absent updates. To tell the
	// consumer that the data is stale, give it with run false (idle).
	Repeated uint64
	// Discarded counts the new data consumed that OnData was not called
	// with because the connection closed first: data that waited when
	// Close or Shutdown began, or when the connection timed out, and was
	// not delivered within their bound.
	Discarded uint64
}

// Connection is one open I/O connection on an [Endpoint].
type Connection struct {
	e   *Endpoint
	cfg Config
	// member is the multicast membership the connection joins (when
	// cfg.Group is set), fixed when it is made.
	member membership

	kick    chan struct{} // a datagram was consumed: reset the watchdog
	trigger chan struct{} // produce now
	done    chan struct{}
	// wg counts the connection's goroutine and the goroutine of its lane,
	// and the application code they run (internal/workers); runW is the
	// worker of the connection's goroutine.
	wg   workers.Group
	runW atomic.Pointer[workers.Worker]
	// lane delivers consumed data to OnData (deliver) on a worker of wg;
	// nil without OnData.
	lane *latest.Lane

	mu        sync.Mutex
	stats     Stats
	encapSeq  uint32 // last produced
	seqCount  uint16 // last produced
	last      []byte // last produced data
	lastRun   bool   // last produced run/idle
	lastEncap uint32 // last consumed
	lastCount uint16 // last consumed
	consumed  bool   // a datagram was consumed
	closed    bool
	// closeDone is closed when the first close returns, or when a timeout
	// left the group.
	closeDone chan struct{}
	timedOut  bool
	// delivering is set while an OnData call runs; timeoutEnded once
	// OnTimeout returned. A connection that timed out stays among those
	// Endpoint.Close closes until both are over, and until data that
	// waited then was delivered (inWaiting).
	delivering   bool
	timeoutEnded bool
	// out and outRun are the data and run/idle of the next production
	// (SetProduced); outSet reports SetProduced since the previous one.
	out    []byte
	outRun bool
	outSet bool
	// in and inRun are the latest new data consumed for OnData; inWaiting
	// is set while it waits for delivery, and missed counts the data it
	// replaced meanwhile. delivered is the lane's copy.
	in        []byte
	inRun     bool
	inWaiting bool
	missed    uint64
	delivered []byte
}

// Open opens a connection on the endpoint: it registers ConsumedID,
// joins Group, and starts producing every ProduceRPI.
func (e *Endpoint) Open(cfg Config) (*Connection, error) {
	if cfg.Class > 1 {
		return nil, fmt.Errorf("%w: I/O transport class %d", ethernetip.ErrInvalidOption, cfg.Class)
	}
	if cfg.ProducedID != 0 && (cfg.ProduceRPI <= 0 || !cfg.Destination.IsValid()) {
		return nil, fmt.Errorf("%w: production without an interval or destination", ethernetip.ErrInvalidOption)
	}
	if cfg.ProduceSize < 0 || cfg.ConsumeSize < 0 || cfg.ProduceSize > 65000 || cfg.ConsumeSize > 65000 {
		return nil, fmt.Errorf("%w: I/O size", ethernetip.ErrInvalidOption)
	}
	c := &Connection{
		e:         e,
		cfg:       cfg,
		member:    e.membershipOf(cfg.Group, cfg.Interface),
		kick:      make(chan struct{}, 1),
		closeDone: make(chan struct{}),
		trigger:   make(chan struct{}, 1),
		done:      make(chan struct{}),
		out:       make([]byte, cfg.ProduceSize),
		outRun:    true,
	}
	if cfg.OnData != nil && cfg.consume == nil {
		c.lane = latest.NewIn(&c.wg, c.deliver)
	}
	// The sequence count of the first datagram is 1: a consumer that keeps
	// 0 as its starting point (OpENer) takes 0 for an old one.
	c.seqCount = 0
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil, ethernetip.ErrClosed
	}
	if cfg.ConsumedID != 0 {
		// Several connections may consume one multicast production (an
		// owner and listen-only connections of one scanner); a
		// point-to-point connection ID is the connection's alone.
		for _, o := range e.conns[cfg.ConsumedID] {
			if !cfg.Group.IsValid() || !o.cfg.Group.IsValid() {
				e.mu.Unlock()
				return nil, fmt.Errorf("%w: connection ID 0x%08X in use", ethernetip.ErrInvalidOption, cfg.ConsumedID)
			}
		}
		e.conns[cfg.ConsumedID] = append(e.conns[cfg.ConsumedID], c)
	}
	e.all[c] = struct{}{}
	e.mu.Unlock()
	if cfg.Group.IsValid() {
		if err := e.join(c.member); err != nil {
			// Data of a group that is already joined may have come in: the
			// delivery to OnData ends with the connection.
			first := c.stop()
			ctx, cancel := context.WithTimeout(context.Background(), e.closeTimeout)
			defer cancel()
			c.wait(ctx)
			if first { // otherwise the Close of the endpoint finishes it
				close(c.closeDone)
			}
			return nil, fmt.Errorf("join %s: %w", cfg.Group, err)
		}
	}
	w := c.wg.Add()
	go c.run(w)
	return c, nil
}

// SetProduced sets the data each production sends from the next one on,
// and whether it sends run (true) or idle; data is copied, and must be
// ProduceSize octets. It fails with ErrInvalidOption on a connection that
// produces nothing or with another size, and with ErrClosed once the
// connection is closed. See Stats.Repeated for updates that come late.
func (c *Connection) SetProduced(data []byte, run bool) error {
	if c.cfg.ProducedID == 0 || c.cfg.produce != nil {
		return fmt.Errorf("%w: the connection produces no data of the application's", ethernetip.ErrInvalidOption)
	}
	if len(data) != c.cfg.ProduceSize {
		return fmt.Errorf("%w: %d octets of produced data, the connection has %d", ethernetip.ErrInvalidOption, len(data), c.cfg.ProduceSize)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ethernetip.ErrClosed
	}
	copy(c.out, data)
	c.outRun, c.outSet = run, true
	return nil
}

func (c *Connection) unregister() {
	c.e.mu.Lock()
	defer c.e.mu.Unlock()
	delete(c.e.all, c)
	c.unconsume()
}

// leaveEndpoint removes c from the connections Endpoint.Close closes and
// waits for.
func (c *Connection) leaveEndpoint() {
	c.e.mu.Lock()
	defer c.e.mu.Unlock()
	delete(c.e.all, c)
}

// unconsume removes c from the consumers of its connection ID; c.e.mu is
// held.
func (c *Connection) unconsume() {
	if c.cfg.ConsumedID == 0 {
		return
	}
	list := c.e.conns[c.cfg.ConsumedID]
	for i, o := range list {
		if o == c {
			list = append(list[:i:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(c.e.conns, c.cfg.ConsumedID)
	} else {
		c.e.conns[c.cfg.ConsumedID] = list
	}
}

// Close stops the connection: production ends and consumed datagrams are
// no longer accepted. OnTimeout is not called. Close is Shutdown with no
// deadline of the caller's, bounded by the endpoint's WithCloseTimeout (5 s
// by default), except that goroutines abandoned inside application code are
// no error of Close: Abandoned counts them.
//
// Close is safe to call more than once and from multiple goroutines, and
// so is Shutdown: a later call waits for the first to return, within its
// own bound, and for an OnTimeout call still in progress, and then returns
// nil; past its bound it returns an error that matches ethernetip.ErrClosed
// and the error of the bound. Called from application code that the library
// runs, it does not wait for the first and returns nil.
func (c *Connection) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), c.e.closeTimeout)
	defer cancel()
	_, err := c.close(ctx)
	return err
}

// Shutdown stops the connection, as Close. It waits for the connection's
// goroutines until ctx ends or the endpoint's WithCloseTimeout (5 s by
// default) passed, whichever comes first. They run no application code
// but an OnTimeout call (on a connection that timed out) and an OnData
// call in progress; past the bound Shutdown stops waiting for these,
// counts them (Abandoned, Endpoint.Abandoned) and returns an error that
// matches ethernetip.ErrClosed and the error of the bound that ended, with
// their number. Called from application code (OnTimeout, OnData, or that
// of another connection or component), it does not wait for the one
// goroutine left inside application code, which may be its caller, and
// counts it as abandoned at once. Nothing is delivered once it returned,
// and it runs no application code on its caller. Shutdown returns nil
// otherwise.
func (c *Connection) Shutdown(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, c.e.closeTimeout)
	defer cancel()
	n, err := c.close(ctx)
	if n > 0 {
		return abandonedError(n, context.Cause(ctx))
	}
	return err
}

// Abandoned returns the number of the connection's goroutines that Close
// and Shutdown (of the connection or of its endpoint) stopped waiting for
// inside application code (OnTimeout, OnData). It is cumulative.
func (c *Connection) Abandoned() uint64 { return c.wg.Abandoned() }

// AbandonedRunning returns the number of the goroutines Abandoned counts
// whose application code has not returned yet.
func (c *Connection) AbandonedRunning() uint64 { return c.wg.AbandonedRunning() }

// close closes the connection within the bound ctx; it returns the number
// of goroutines it abandoned, which it also counts in the endpoint, and the
// error of a later close that the first one kept waiting past its bound.
func (c *Connection) close(ctx context.Context) (uint64, error) {
	return c.finish(ctx, c.stop())
}

// stop ends production and consumption, without waiting for anything. It
// reports whether this call did: a connection is closed, or times out,
// once.
func (c *Connection) stop() bool {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	c.closed = true
	c.mu.Unlock()
	c.unregister()
	close(c.done)
	c.closeLane()
	return true
}

// finish waits for what a connection that stopped leaves behind, within
// ctx; first is stop's result. Its results are close's.
func (c *Connection) finish(ctx context.Context, first bool) (uint64, error) {
	if !first {
		// The first close may still be leaving the group: it is waited for
		// within ctx. OnTimeout may be in progress on the connection's
		// goroutine, which is counted until it returns.
		err := closewait.Wait(ctx, c.closeDone, appframe.Inside())
		if err != nil {
			err = fmt.Errorf("%w: the first Shutdown has not returned: %w", ethernetip.ErrClosed, err)
		}
		return c.wait(ctx), err
	}
	defer close(c.closeDone)
	n := c.wait(ctx)
	if c.cfg.Group.IsValid() {
		c.e.leave(c.member)
	}
	return n, nil
}

// wait waits for the connection's goroutines within ctx and counts what it
// abandoned in the endpoint. Once a wait returned, what is left of them is
// abandoned and counted: a later one returns at once.
func (c *Connection) wait(ctx context.Context) uint64 {
	if c.wg.Stopped() {
		return 0
	}
	n := uint64(c.wg.Wait(ctx))
	if n > 0 {
		c.e.connAbandons(c, n)
	}
	return n
}

// app runs the application's code named name on the connection's
// goroutine (internal/workers): it reports false when the code did not
// return normally or Close abandoned it.
func (c *Connection) app(name string, f func()) bool {
	ok := false
	return c.runW.Load().App(func() { ok = callback.Do(c.e.log, name, f) }) && ok
}

// Done is closed when the connection is closed or has timed out.
func (c *Connection) Done() <-chan struct{} { return c.done }

// TimedOut reports whether the connection ended by timeout.
func (c *Connection) TimedOut() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.timedOut
}

// Stats returns the connection's counters.
func (c *Connection) Stats() Stats {
	c.mu.Lock()
	st := c.stats
	c.mu.Unlock()
	if c.lane != nil {
		st.Discarded = c.lane.Discarded()
	}
	return st
}

// Trigger produces a datagram now, in addition to the cyclic ones: a
// change of state or an application trigger.
func (c *Connection) Trigger() {
	select {
	case c.trigger <- struct{}{}:
	default:
	}
}

// run produces and watches the connection. It runs no application code but
// OnTimeout, after which it ends.
func (c *Connection) run(w *workers.Worker) {
	defer c.wg.Done(w)
	c.runW.Store(w)
	var tick <-chan time.Time
	if c.cfg.ProducedID != 0 {
		t := time.NewTicker(c.cfg.ProduceRPI)
		defer t.Stop()
		tick = t.C
		c.produce()
	}
	var watchdog <-chan time.Time
	var timer *time.Timer
	if c.cfg.ConsumedID != 0 && c.cfg.Timeout > 0 {
		first := c.cfg.Timeout
		if c.cfg.FirstTimeout > 0 {
			first = c.cfg.FirstTimeout
		}
		timer = time.NewTimer(first)
		defer timer.Stop()
		watchdog = timer.C
	}
	for {
		select {
		case <-c.done:
			return
		case <-tick:
			c.produce()
		case <-c.trigger:
			if c.cfg.ProducedID != 0 {
				c.produce()
			}
		case <-c.kick:
			if timer != nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(c.cfg.Timeout)
			}
		case <-watchdog:
			// A datagram may have been consumed since the timer was set,
			// and not have reset it yet: when this goroutine was held up,
			// both are ready at once.
			left := c.timeout()
			if left <= 0 {
				return
			}
			timer.Reset(left)
		}
	}
}

// timeout ends the connection, whose watchdog fired, unless a datagram was
// consumed less than Timeout ago: then it returns what is left of it.
func (c *Connection) timeout() time.Duration {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0
	}
	if c.consumed {
		if left := c.cfg.Timeout - time.Since(c.stats.LastReceived); left > 0 {
			c.mu.Unlock()
			return left
		}
	}
	c.closed, c.timedOut = true, true
	c.mu.Unlock()
	// No datagram is consumed any more, but the connection stays among
	// those Endpoint.Close waits for until OnTimeout returned, and an
	// OnData call in progress too.
	c.e.mu.Lock()
	c.unconsume()
	c.e.mu.Unlock()
	defer c.endTimeout()
	close(c.done)
	c.closeLane()
	if c.cfg.Group.IsValid() {
		c.e.leave(c.member)
	}
	// The timeout is the first close: a later one no longer waits for it
	// once the group is left, only for OnTimeout (Connection.wait).
	close(c.closeDone)
	if f := c.cfg.OnTimeout; f != nil {
		c.app("OnTimeout", f)
	}
	return 0
}

func (c *Connection) produce() {
	var data []byte
	run := true
	f := c.cfg.produce
	if f != nil {
		data, run = f()
	}
	c.mu.Lock()
	if f == nil {
		if !c.outSet {
			c.stats.Repeated++
		}
		data, run, c.outSet = c.out, c.outRun, false
	}
	c.encapSeq++
	// The sequence count follows new data (and a change of run/idle): a
	// consumer recognises a repeat by its count.
	if c.encapSeq == 1 || run != c.lastRun || !bytes.Equal(data, c.last) {
		c.seqCount++
		c.last = append(c.last[:0], data...)
		c.lastRun = run
	}
	var header uint32
	if run {
		header = RunBit
	}
	m := Message{ConnID: c.cfg.ProducedID, EncapSeq: c.encapSeq,
		Payload: AppendPayload(nil, c.cfg.Class, c.cfg.ProduceFormat, Payload{SeqCount: c.seqCount, Header: header, Data: data})}
	c.mu.Unlock()
	b, err := m.Encode()
	if err == nil {
		err = c.e.send(c.runW.Load(), c.cfg.Destination, b)
	}
	if err != nil {
		c.e.errs.add(faultSend, err)
		return
	}
	c.mu.Lock()
	c.stats.Sent++
	c.stats.LastSent = time.Now()
	c.mu.Unlock()
	if r := c.e.io; r != nil {
		r.add(c.cfg.ProducedID, len(b), true)
	}
}

// endTimeout is deferred by timeout: once OnTimeout returned and no OnData
// call is in progress, the connection leaves those Endpoint.Close closes.
func (c *Connection) endTimeout() {
	c.mu.Lock()
	c.timeoutEnded = true
	leave := !c.delivering && !c.inWaiting
	c.mu.Unlock()
	if leave {
		c.leaveEndpoint()
	}
}

// deliver calls OnData with the latest data consumed; on the lane's
// goroutine, inside its worker's App. Once the connection closed, it
// delivers only the data that waited then (latest.Lane.Close), within the
// bound of Close.
func (c *Connection) deliver() {
	c.mu.Lock()
	if c.closed && !c.inWaiting {
		c.mu.Unlock()
		return
	}
	c.delivering = true
	c.delivered = append(c.delivered[:0], c.in...)
	data, run, missed := c.delivered, c.inRun, c.missed
	c.inWaiting, c.missed = false, 0
	c.mu.Unlock()
	defer c.endDelivery()
	f := c.cfg.OnData
	callback.Do(c.e.laneLog, "OnData", func() { f(data, run, missed) })
}

// endDelivery is deferred by deliver, also when OnData ends the goroutine
// (runtime.Goexit): a connection that timed out meanwhile and whose
// OnTimeout returned leaves those Endpoint.Close closes.
func (c *Connection) endDelivery() {
	c.mu.Lock()
	c.delivering = false
	leave := c.timeoutEnded
	c.mu.Unlock()
	if leave {
		c.leaveEndpoint()
	}
}

// closeLane stops the delivery to OnData, but for the data that waits,
// without waiting for a call in progress: the wait of the connection's
// group waits for both, within its bound.
func (c *Connection) closeLane() {
	if c.lane != nil {
		c.lane.Close()
	}
}

// consume handles a datagram of size octets for this connection; it runs on the
// endpoint's receiving goroutine.
func (c *Connection) consume(from netip.AddrPort, m Message, size int) {
	if c.cfg.Source.IsValid() && from.Addr().Unmap() != c.cfg.Source.Unmap() {
		c.dropped(from, DropWrongSource)
		return
	}
	p, err := SplitPayload(m.Payload, c.cfg.Class, c.cfg.ConsumeFormat)
	if err != nil {
		c.dropped(from, DropMalformed)
		return
	}
	hasData := c.cfg.ConsumeFormat != FormatHeartbeat && c.cfg.ConsumeFormat != FormatZeroLength
	if hasData && (len(p.Data) > c.cfg.ConsumeSize || (!c.cfg.ConsumeVariable && len(p.Data) != c.cfg.ConsumeSize)) {
		c.dropped(from, DropWrongSize)
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if c.consumed && !SeqNewer(m.EncapSeq, c.lastEncap) {
		c.stats.Dropped++
		c.mu.Unlock()
		c.dropped(from, DropOldSequence)
		return
	}
	fresh := !c.consumed || c.cfg.Class == 0 || SeqNewer16(p.SeqCount, c.lastCount)
	c.consumed = true
	c.lastEncap = m.EncapSeq
	c.lastCount = p.SeqCount
	c.stats.Received++
	c.stats.LastReceived = time.Now()
	if !fresh {
		c.stats.Duplicates++
	}
	signal := fresh && c.lane != nil
	if signal {
		// The mailbox: the latest data replaces what waits for OnData.
		if c.inWaiting {
			c.missed++
			c.stats.Overwritten++
		}
		c.in = append(c.in[:0], p.Data...)
		c.inRun, c.inWaiting = p.Run(c.cfg.ConsumeFormat), true
		// Under c.mu: a Close that set closed after this sees the
		// signal, and delivers the data or counts it.
		c.lane.Signal()
	}
	c.mu.Unlock()
	select {
	case c.kick <- struct{}{}:
	default:
	}
	if r := c.e.io; r != nil {
		r.add(m.ConnID, size, false)
	}
	if f := c.cfg.consume; fresh && f != nil {
		f(p.Data, p.Run(c.cfg.ConsumeFormat))
	}
}

func (c *Connection) dropped(from netip.AddrPort, reason string) {
	if reason != DropOldSequence {
		c.mu.Lock()
		c.stats.Dropped++
		c.mu.Unlock()
	}
	c.e.drop(from, c.cfg.ConsumedID, reason)
}
