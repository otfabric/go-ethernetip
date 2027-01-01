// SPDX-License-Identifier: MIT

// Package scanner is the originator (scanner) of EtherNet/IP implicit I/O
// connections: it opens Class 1 (or Class 0) connections to a target's
// assemblies with Forward_Open over a client session, exchanges their data
// cyclically over UDP, detects their timeout and, when asked to, reopens
// them.
//
//	c, _ := client.Dial(ctx, "192.168.1.10")
//	s, _ := scanner.New(c)
//	io, _ := s.Open(ctx, scanner.IOConfig{
//		ConfigInstance: 151, OutputInstance: 150, InputInstance: 100,
//		OutputSize: 32, InputSize: 32, RPI: 10 * time.Millisecond,
//	})
//	io.SetOutput(out)
//	in, run, at := io.Input()
//
// The scanner's I/O endpoint listens on UDP port 2222 by default, the port
// targets send to; WithLocalAddr picks another, which Forward_Open then
// announces in a Sockaddr Info item (not every target honours it). O->T
// data goes to the target's address, at the port the target's Sockaddr
// Info O->T item names (2222 without one).
package scanner

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/appframe"
	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/closewait"
	"github.com/otfabric/go-ethernetip/internal/iohook"
	"github.com/otfabric/go-ethernetip/internal/latest"
	"github.com/otfabric/go-ethernetip/internal/logx"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// Scanner opens I/O connections to the target of a client. It is safe for
// concurrent use.
type Scanner struct {
	c     *client.Client
	ep    *implicit.Endpoint
	ownEP bool
	log   *logx.Logger

	mu     sync.Mutex
	ios    map[*IO]bool
	closed bool
	// closeDone is closed when the first Shutdown returns.
	closeDone chan struct{}

	// wg counts the goroutine of logLane, which writes the entries of
	// laneLog: the delivery lanes log an OnInput that did not return
	// normally through it, so that the application's logger never delays
	// their deliveries.
	wg      workers.Group
	logLane *logx.Lane
	laneLog *logx.Logger

	// closeTimeout bounds Close and Shutdown (WithCloseTimeout);
	// abandoned counts the goroutines Close or Shutdown stopped waiting
	// for, of the scanner and of its connections (with a shared endpoint,
	// those of their implicit connections too; with its own, the
	// endpoint counts those), and accounts are where they are counted,
	// for AbandonedRunning (under amu).
	closeTimeout time.Duration
	abandoned    atomic.Uint64
	amu          sync.Mutex
	accounts     map[account]struct{}

	// after and rnd are the timer and the random source of the reopen
	// delays (time.After and rand.Int64N; the tests replace them).
	after func(time.Duration) <-chan time.Time
	now   func() time.Time
	rnd   func(n int64) int64
}

// Option configures a [Scanner].
type Option func(*options) error

type options struct {
	ep           *implicit.Endpoint
	local        string
	mcast        *net.Interface
	logger       ethernetip.Logger
	metrics      ethernetip.Metrics
	closeTimeout time.Duration
}

// DefaultCloseTimeout is how long Scanner.Close and IO.Close wait for
// application code in progress without WithCloseTimeout.
const DefaultCloseTimeout = 5 * time.Second

// WithCloseTimeout sets how long Close and Shutdown, of the scanner or of
// a connection, wait for application code in progress (OnState, OnInput,
// the logger, the client's Dialer and TLS callbacks, metrics) before they
// abandon it: see Scanner.Shutdown. It bounds Shutdown whatever its
// context, and the Close of the scanner's own endpoint
// (implicit.WithCloseTimeout). d must be positive; the default is
// DefaultCloseTimeout.
func WithCloseTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return fmt.Errorf("%w: close timeout %v", ethernetip.ErrInvalidOption, d)
		}
		o.closeTimeout = d
		return nil
	}
}

// WithEndpoint makes the scanner use an I/O endpoint it does not own, for
// example one shared by the scanners of several targets. The scanner
// closes its own connections on it, within its own bound
// (WithCloseTimeout), and counts what that abandons of its connections'
// application code (OnState on the endpoint's goroutines) in
// Scanner.Abandoned, as well as in the endpoint's Abandoned; the
// endpoint's other application code is the endpoint's owner's.
func WithEndpoint(ep *implicit.Endpoint) Option {
	return func(o *options) error {
		if ep == nil {
			return fmt.Errorf("%w: nil endpoint", ethernetip.ErrInvalidOption)
		}
		o.ep = ep
		return nil
	}
}

// WithLocalAddr sets the UDP address of the scanner's own endpoint;
// default ":2222".
func WithLocalAddr(addr string) Option {
	return func(o *options) error { o.local = addr; return nil }
}

// WithMulticastInterface sets the interface the scanner's own endpoint
// joins multicast groups on (see [implicit.WithMulticastInterface]); by
// default the system chooses.
func WithMulticastInterface(ifi *net.Interface) Option {
	return func(o *options) error { o.mcast = ifi; return nil }
}

// WithLogger sets the logger.
func WithLogger(l ethernetip.Logger) Option {
	return func(o *options) error { o.logger = l; return nil }
}

// WithMetrics sets the metrics of the scanner's own endpoint (see
// [implicit.WithMetrics]): a value that implements [ethernetip.IOMetrics]
// gets its I/O counts and drops. With WithEndpoint, New fails with
// ErrInvalidOption: that endpoint's own metrics apply.
func WithMetrics(m ethernetip.Metrics) Option {
	return func(o *options) error { o.metrics = m; return nil }
}

// New returns a scanner of the target of c. Unless WithEndpoint is given,
// it opens its own I/O endpoint, which Close closes.
func New(c *client.Client, opts ...Option) (*Scanner, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil client", ethernetip.ErrInvalidOption)
	}
	o := options{local: fmt.Sprintf(":%d", encap.IOPort), closeTimeout: DefaultCloseTimeout}
	for _, opt := range opts {
		if err := opt(&o); err != nil {
			return nil, err
		}
	}
	s := &Scanner{c: c, ep: o.ep, log: logx.New(o.logger, "scanner", "remote", c.Addr()), ios: map[*IO]bool{},
		after: time.After, now: time.Now, rnd: rand.Int64N, closeTimeout: o.closeTimeout, accounts: map[account]struct{}{},
		closeDone: make(chan struct{})}
	s.logLane = logx.NewLane(&s.wg)
	s.laneLog = s.log.OnLane(s.logLane)
	if s.ep != nil && o.metrics != nil {
		return nil, fmt.Errorf("%w: WithMetrics with WithEndpoint: set the metrics on that endpoint", ethernetip.ErrInvalidOption)
	}
	if s.ep == nil {
		eo := []implicit.EndpointOption{implicit.WithLogger(o.logger), implicit.WithCloseTimeout(o.closeTimeout), implicit.WithMetrics(o.metrics)}
		if o.mcast != nil {
			eo = append(eo, implicit.WithMulticastInterface(o.mcast))
		}
		ep, err := implicit.Listen(o.local, eo...)
		if err != nil {
			return nil, fmt.Errorf("scanner: I/O endpoint: %w", err)
		}
		s.ep, s.ownEP = ep, true
	}
	return s, nil
}

// Endpoint returns the scanner's I/O endpoint.
func (s *Scanner) Endpoint() *implicit.Endpoint { return s.ep }

// Close closes every connection of the scanner (with Forward_Close) and its
// own endpoint: it is Shutdown(context.Background()), bounded by
// WithCloseTimeout (5 s by default), except that goroutines abandoned inside
// application code are no error of Close: Abandoned counts them. It returns
// the errors of the Forward_Closes that had no success and of closing its
// endpoint's socket.
func (s *Scanner) Close() error {
	_, _, err := s.shutdown(context.Background())
	return err
}

// Shutdown closes every connection of the scanner (with Forward_Close) and
// its own endpoint. It waits for the application code in
// progress on the goroutines of the scanner, of its connections and of its
// own endpoint (OnState and the logger on a connection's own goroutines,
// OnInput, the client's Dialer and TLS callbacks and metrics in a reopen
// attempt, the application code of the endpoint's other users) until ctx
// ends or WithCloseTimeout passed, whichever comes first: one deadline for
// all of them, and a ctx without a deadline is bounded too. Past it,
// Shutdown still waits for the library's own work, but no longer for
// application code: its goroutine is counted (Abandoned,
// AbandonedRunning), what it returns is not used (an abandoned reopen
// attempt opens no connection once it returns, and closes the target's
// again), nothing is delivered
// once Shutdown returned, and Shutdown returns an error that matches
// ethernetip.ErrClosed and the error of the bound that ended, when one
// did, with their number. Called from application code (OnState,
// OnInput), Shutdown does not wait for the one goroutine of a connection
// left inside application code, which may be its caller: it counts it as
// abandoned at once. Each connection reports StateDisconnected to OnState
// on a goroutine of its own, and sends its Forward_Close on another (the
// client's request code runs the client's hooks: its metrics, its Dialer
// and TLS callbacks); the Forward_Closes of all connections go out at
// once, and Shutdown waits for them and for the reports within the same
// deadline, past which it counts them as abandoned too, and the
// Forward_Closes are canceled. Shutdown runs no application code on its
// caller.
//
// Close is safe to call more than once and from multiple goroutines, and
// so is Shutdown. A later call waits for the first to return, within its
// own bound (ctx and WithCloseTimeout), and then returns nil; past its
// bound it returns an error that matches ethernetip.ErrClosed and ctx's
// error. Called from application code that the library runs, a later call
// returns nil at once: the first may be waiting for its goroutine.
func (s *Scanner) Shutdown(ctx context.Context) error {
	n, cause, err := s.shutdown(ctx)
	return errors.Join(abandonedError(n, cause), err)
}

// abandonedError is the error of a Shutdown that abandoned n goroutines inside
// application code, nil when there are none; cause is the error of the bound
// that ended, nil when none did.
func abandonedError(n uint64, cause error) error {
	switch {
	case n == 0:
		return nil
	case cause == nil:
		return fmt.Errorf("%w: %d goroutines abandoned in application code", ethernetip.ErrClosed, n)
	default:
		return fmt.Errorf("%w: %w: %d goroutines abandoned in application code", ethernetip.ErrClosed, cause, n)
	}
}

// shutdown closes the scanner: it waits, and sends the Forward_Closes,
// within ctx and the close timeout. It returns the number of goroutines
// abandoned, the error of the bound that ended (nil when none did) and the
// errors of the Forward_Closes and of closing its endpoint's socket.
func (s *Scanner) shutdown(ctx context.Context) (n uint64, cause, err error) {
	wctx, cancel := context.WithTimeout(ctx, s.closeTimeout)
	defer cancel()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if err := closewait.Wait(wctx, s.closeDone, appframe.Inside()); err != nil {
			return 0, nil, fmt.Errorf("%w: the first Shutdown has not returned: %w", ethernetip.ErrClosed, err)
		}
		return 0, nil, nil
	}
	s.closed = true
	defer close(s.closeDone)
	ios := make([]*IO, 0, len(s.ios))
	for io := range s.ios {
		ios = append(ios, io)
	}
	s.mu.Unlock()
	// The own endpoint counts what closing the connections abandons on its
	// goroutines, and what its own Shutdown does.
	var before uint64
	if s.ownEP {
		before = s.ep.Abandoned()
	}
	// Every connection reports StateDisconnected while the others close;
	// their Forward_Closes go out together, and one deadline bounds them
	// all.
	ks := make([]closing, len(ios))
	for i, io := range ios {
		ks[i] = io.beginClose()
	}
	// The connections that the targets hold are closed before anything is
	// waited for: an OnInput call that takes the whole bound costs no other
	// connection its Forward_Close.
	for i, io := range ios {
		if ks[i].ended && ks[i].state == ethernetip.StateConnected {
			ks[i] = io.sendClose(ks[i], wctx)
		}
	}
	for i, io := range ios {
		ks[i] = io.stopClose(ks[i], wctx)
	}
	var failed []error
	for i, io := range ios {
		m, ferr := io.finishClose(ks[i], wctx)
		n += m
		if ferr != nil {
			failed = append(failed, ferr)
		}
	}
	s.logLane.Close()
	n += s.count(&s.wg, s.wg.Wait(wctx))
	if s.ownEP {
		err = s.ep.Shutdown(wctx)
		if m := s.ep.Abandoned() - before; m > 0 {
			n += m
			err = nil // reported by the count
		}
	}
	return n, context.Cause(wctx), errors.Join(append(failed, err)...)
}

// account is where abandoned goroutines are counted: a workers.Group, or
// an implicit.Connection on a shared endpoint.
type account interface{ AbandonedRunning() uint64 }

// count counts n goroutines that a wait abandoned, from a, and returns n.
func (s *Scanner) count(a account, n int) uint64 {
	if n > 0 {
		s.abandoned.Add(uint64(n))
		s.amu.Lock()
		defer s.amu.Unlock()
		// Those whose application code returned since are not kept until
		// somebody asks (AbandonedRunning).
		for o := range s.accounts {
			if o.AbandonedRunning() == 0 {
				delete(s.accounts, o)
			}
		}
		s.accounts[a] = struct{}{}
	}
	return uint64(n)
}

// Abandoned returns the number of goroutines that Close and Shutdown, of
// the scanner and of its connections, stopped waiting for because they
// were inside application code past their bound, or because they were left
// inside application code when Close or Shutdown was called from
// application code: those of the scanner's connections (with a shared
// endpoint, those of their implicit connections too) and those of its own
// endpoint. It is cumulative.
func (s *Scanner) Abandoned() uint64 {
	n := s.abandoned.Load()
	if s.ownEP {
		n += s.ep.Abandoned()
	}
	return n
}

// AbandonedRunning returns the number of the goroutines Abandoned counts
// whose application code has not returned yet.
func (s *Scanner) AbandonedRunning() uint64 {
	var n uint64
	if s.ownEP {
		n = s.ep.AbandonedRunning()
	}
	s.amu.Lock()
	defer s.amu.Unlock()
	for a := range s.accounts {
		m := a.AbandonedRunning()
		if m == 0 {
			// Its goroutines start no application code any more.
			delete(s.accounts, a)
		}
		n += m
	}
	return n
}

// DroppedLogEntries returns the number of the scanner's log entries that
// were not written: the failures of OnInput, which its log lane writes off
// the delivery goroutines, when 256 entries waited for the logger, or when
// Close or Shutdown stopped the lane first. It is cumulative.
func (s *Scanner) DroppedLogEntries() uint64 { return s.logLane.Dropped() }

// Reconnect configures the reopening of a connection that timed out or
// whose Forward_Open failed transiently. Before each attempt the
// connection waits a delay drawn at random from [d/2, d] (equal jitter),
// so that scanners that lose a target at the same moment do not retry in
// step; d starts at MinDelay and doubles after each failed attempt, up to
// MaxDelay.
//
// The reopening is bounded by MaxAttempts and MaxElapsed when they are set,
// and ends at once on a failure that repeating the Forward_Open cannot
// change: one that matches ErrInvalidOption (the configuration does not
// encode), ErrRefused (an allow-list of the client refused it),
// ErrUnsupported (the target does not support the service or path),
// ErrProtocol (a reply the scanner refuses, such as an actual packet
// interval of 0) or ErrClosed (the client was closed). Other failures (the
// session lost or refused, no answer, a Forward_Open refused with a CIP
// status, such as a target that still holds the connection or is out of
// connections) are retried. When the reopening ends, the connection ends
// too: Done is closed, and Err returns an error that wraps the last failure.
type Reconnect struct {
	// MinDelay is d before the first attempt. Zero means 100 ms.
	MinDelay time.Duration
	// MaxDelay caps d. Zero means 10 seconds.
	MaxDelay time.Duration
	// MaxAttempts bounds the Forward_Open attempts; zero means no bound.
	MaxAttempts int
	// MaxElapsed bounds the time from the timeout to the start of the
	// last attempt: no attempt starts later; zero means no bound.
	MaxElapsed time.Duration
}

// permanent reports whether repeating a Forward_Open that failed with err
// cannot change the outcome (Reconnect).
func permanent(err error) bool {
	for _, e := range []error{ethernetip.ErrInvalidOption, ethernetip.ErrRefused, ethernetip.ErrUnsupported, ethernetip.ErrProtocol, ethernetip.ErrClosed} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// IOConfig describes an I/O connection.
type IOConfig struct {
	// ConfigInstance is the configuration assembly, 0 for none. The
	// connection path always names it (instance 0 when there is none), as
	// the other originators do; ConfigData, when set, is sent in the
	// connection path.
	ConfigInstance uint32
	ConfigData     []byte
	// OutputInstance is the O->T connection point (the target's output or
	// heartbeat assembly); InputInstance the T->O point (its input
	// assembly).
	OutputInstance uint32
	InputInstance  uint32
	// OutputSize and InputSize are the sizes of the application data,
	// without sequence count and header.
	OutputSize int
	InputSize  int
	// RPI is the requested packet interval of both directions; OTRPI and
	// TORPI, when set, replace it per direction.
	//
	// The target answers with the actual packet intervals (APIs), which
	// the connection then uses and [IO.Info] reports; they may differ from
	// the RPIs. Open refuses the reply with ErrProtocol, and closes the
	// connection again, when the T->O API is 0 (no consumption timeout)
	// or the O->T API is below a quarter of the O->T RPI or below 100 µs
	// (the O->T RPI itself when that is shorter), so that the scanner
	// never produces more than four times as often as asked.
	// OTAPIDivisor and MinOTAPI change these two floors; an O->T API of 0
	// is refused in any case.
	RPI   time.Duration
	OTRPI time.Duration
	TORPI time.Duration
	// OTAPIDivisor sets the first floor on the O->T API of the reply: the
	// O->T RPI divided by it. It bounds how much more often than asked the
	// scanner produces when the target answers a shorter interval: four
	// times with the default. Zero means 4; a larger value lowers the
	// floor, 1 to 3 raise it, a negative value disables it.
	OTAPIDivisor int
	// MinOTAPI sets the second floor on the O->T API of the reply: MinOTAPI,
	// or the O->T RPI when that is shorter. It bounds the rate of
	// production whatever the RPI, so that the interval a target names
	// cannot keep the connection's goroutine sending datagrams back to
	// back. Zero means 100 µs; a negative value disables it.
	MinOTAPI time.Duration
	// OutputFormat is the O->T real-time format: the zero value means the
	// 32-bit run/idle header, or heartbeat when OutputSize is 0.
	// InputFormat is the T->O format: the zero value is modeless.
	OutputFormat *implicit.Format
	InputFormat  implicit.Format
	// Class is the transport class, 1 (the zero value) or 0 (set
	// ClassZero).
	ClassZero bool
	// Multicast asks for the T->O data by multicast. MulticastInterface,
	// when set, is the interface this connection joins the group on (the
	// one facing the target), whatever its endpoint's own; nil keeps the
	// endpoint's choice. It lets one endpoint, shared by the scanners of
	// targets on different networks, join each group where its data
	// arrives.
	Multicast          bool
	MulticastInterface *net.Interface
	// TimeoutMultiplier: the connections time out after RPI × 4 << n.
	// Default 0 (×4); at most 7.
	TimeoutMultiplier uint8
	// Large uses Large_Forward_Open; it is chosen automatically when a
	// connection size exceeds 511.
	Large bool
	// Key is the electronic key to put in the path; nil sends none.
	Key *cip.KeySegment
	// Reconnect, when set, reopens the connection after a timeout.
	Reconnect *Reconnect
	// Output is the output data sent from the first datagram on, OutputSize
	// octets; nil sends zeros until SetOutput. Idle starts the connection
	// in idle (FormatHeader32 only), so that a device does not act on
	// outputs before the application sets them and calls SetRun(true).
	Output []byte
	Idle   bool
	// OnInput is called with new input (T->O) data and its run state on a
	// delivery goroutine of the IO, never on the endpoint's receiving
	// goroutine: the input is stored (Input) when the datagram arrives,
	// and OnInput is then called with the latest input. An input that
	// arrives while an earlier one waits for delivery replaces it: the
	// cyclic I/O it carries is a state, of which the latest is the one to
	// act on. The input replaced is not delivered: missed is the number of
	// such inputs since the previous call, so that each one is accounted
	// for at the delivery that follows it, and IO.Superseded counts them
	// all. A slow OnInput therefore delays no I/O connection and no
	// connection timeout; it only sees fewer inputs, and is told how many
	// it did not see. data is only valid during the call. Close and
	// Shutdown, of the IO or of its Scanner, still deliver an input that
	// waits when they begin, and wait for that call and for one in
	// progress within their bound (WithCloseTimeout); past it they count
	// the call as abandoned (Scanner.Abandoned), and an input not
	// delivered by then is counted (IO.Discarded). Nothing is delivered
	// once they returned. OnInput may call the methods of the IO and of its Scanner,
	// Close included: called from OnInput, Close counts its goroutine as
	// abandoned instead of waiting for it. When it does not return
	// normally, the failure is logged with its stack, off the delivery
	// goroutine (the logger never delays the next delivery), and the
	// connection goes on; when it calls runtime.Goexit, a new delivery
	// goroutine goes on.
	OnInput func(data []byte, run bool, missed uint64)
	// OnState is called when the connection's state changes, on the
	// goroutine that changes it: the caller of Open (StateConnecting,
	// StateConnected, and StateDisconnected when Open fails), and the
	// connection's own goroutines for a timeout, for reopening it, and for
	// Close (StateDisconnected: Close starts a goroutine for it when it
	// begins, and waits for it within its bound before it returns; the
	// Forward_Close may still be on its way). It must not block. It may call the methods of the IO and of
	// its Scanner, Close included: a Close called from OnState does not
	// wait for the one goroutine of the connection left inside application
	// code, which may be its caller, and counts it as abandoned
	// (Scanner.Abandoned). Calls on different goroutines are not ordered
	// with each other. Close and Shutdown wait for an OnState call in
	// progress on the connection's own goroutines within their bound
	// (WithCloseTimeout), and past it count it (Scanner.Abandoned); they
	// do not wait for one on an application goroutine (Open's caller).
	// Once the connection is closed, its own goroutines report nothing
	// more but StateDisconnected. When OnState does not return normally,
	// the failure is logged with its stack and the state change stands.
	OnState func(ethernetip.State, error)
}

func (c IOConfig) class() uint8 {
	if c.ClassZero {
		return 0
	}
	return 1
}

func (c IOConfig) outputFormat() implicit.Format {
	if c.OutputFormat != nil {
		return *c.OutputFormat
	}
	if c.OutputSize == 0 {
		return implicit.FormatHeartbeat
	}
	return implicit.FormatHeader32
}

func (c IOConfig) rpis() (ot, to time.Duration) {
	ot, to = c.RPI, c.RPI
	if c.OTRPI > 0 {
		ot = c.OTRPI
	}
	if c.TORPI > 0 {
		to = c.TORPI
	}
	return ot, to
}

func (c IOConfig) path() (cip.Path, error) {
	var p cip.Path
	if c.Key != nil {
		p = append(p, *c.Key)
	}
	// Class, configuration instance (0: none), then the two connection
	// points: EEIP.NET, eeip.py, python-ethernetip and cB-Sigma's enip send
	// the instance segment even without a configuration assembly, and some
	// targets (cB-Sigma's) refuse a path without it.
	p = append(p, cip.ClassSegment(cip.ClassAssembly), cip.InstanceSegment(c.ConfigInstance))
	p = append(p, cip.ConnectionPointSegment(c.OutputInstance), cip.ConnectionPointSegment(c.InputInstance))
	if len(c.ConfigData) > 0 {
		if len(c.ConfigData)%2 != 0 {
			return nil, fmt.Errorf("%w: configuration data of %d octets (must be even)", ethernetip.ErrInvalidOption, len(c.ConfigData))
		}
		p = append(p, cip.DataSegment{Data: c.ConfigData})
	}
	return p, nil
}

// maxRPI is the largest RPI Forward_Open carries: 2^32-1 microseconds.
const maxRPI = time.Duration(1<<32-1) * time.Microsecond

// rpiField is an RPI as the 32-bit microseconds of Forward_Open, and
// sizeField a connection size (data and overhead) as its 16-bit size.
// validate keeps both in range; the clamps only stop a field from ever
// wrapping.
func rpiField(d time.Duration) uint32 {
	return uint32(max(min(int64(d/time.Microsecond), math.MaxUint32), 0))
}

func sizeField(n int) uint16 { return uint16(max(min(n, 0xFFFF), 0)) }

func (c IOConfig) validate() error {
	ot, to := c.rpis()
	switch {
	case c.OutputInstance == 0 || c.InputInstance == 0:
		return fmt.Errorf("%w: output and input instances are required", ethernetip.ErrInvalidOption)
	case ot <= 0 || to <= 0:
		return fmt.Errorf("%w: RPI is required", ethernetip.ErrInvalidOption)
	case ot < time.Microsecond || to < time.Microsecond:
		return fmt.Errorf("%w: RPI below 1 µs", ethernetip.ErrInvalidOption)
	case ot > maxRPI || to > maxRPI:
		return fmt.Errorf("%w: RPI above %v", ethernetip.ErrInvalidOption, maxRPI)
	case c.OutputSize < 0 || c.InputSize < 0 || c.OutputSize > 65000 || c.InputSize > 65000:
		return fmt.Errorf("%w: I/O sizes", ethernetip.ErrInvalidOption)
	case c.Output != nil && len(c.Output) != c.OutputSize:
		return fmt.Errorf("%w: %d octets of initial output for size %d", ethernetip.ErrInvalidOption, len(c.Output), c.OutputSize)
	case c.TimeoutMultiplier > 7:
		return fmt.Errorf("%w: timeout multiplier %d", ethernetip.ErrInvalidOption, c.TimeoutMultiplier)
	}
	return nil
}

// IO is an open I/O connection. It is safe for concurrent use.
type IO struct {
	s   *Scanner
	cfg IOConfig

	mu    sync.Mutex
	conn  *implicit.Connection
	info  ethernetip.ConnectionInfo
	state ethernetip.State
	err   error
	out   []byte
	run   bool
	in    []byte
	inRun bool
	inAt  time.Time
	// inWaiting is set while an input waits for OnInput; missed counts the
	// inputs it replaced since the previous call, superseded all of them.
	inWaiting  bool
	missed     uint64
	superseded uint64
	// lane delivers the input to OnInput (deliver) on a worker of wg;
	// delivered is the copy it hands over, owned by the lane's goroutine.
	lane      *latest.Lane
	delivered []byte
	// delivering is set while an OnInput call runs: a connection that
	// ended by a timeout stays among those Scanner.Close closes until it
	// returned, and until an input that waited then was delivered.
	delivering bool
	closed     bool
	done       chan struct{}
	// stopping ends when the connection does (finish): a reopening waits
	// for the target no longer.
	stopping context.Context
	stop     context.CancelFunc
	// closeCalled is set by the first Close; closeDone is closed when it
	// returns.
	closeCalled bool
	closeDone   chan struct{}
	// wg counts the reopen goroutine and the lane's goroutine, and the
	// application code they run (internal/workers); rg counts the
	// goroutines of Close's report of StateDisconnected and of its
	// Forward_Close.
	wg, rg workers.Group
}

// Open opens an I/O connection with Forward_Open and starts exchanging
// data: the output is OutputSize zero octets with run until SetOutput. cfg
// is copied, with its slices and what it points to: the caller may reuse
// them. A connection that timed out before Open returned, without
// Reconnect, is an error: the one it ended with.
func (s *Scanner) Open(ctx context.Context, cfg IOConfig) (*IO, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	cfg = cfg.clone()
	io := &IO{s: s, cfg: cfg, out: make([]byte, cfg.OutputSize), run: !cfg.Idle, done: make(chan struct{}), closeDone: make(chan struct{})}
	io.stopping, io.stop = context.WithCancel(context.Background())
	io.lane = latest.NewIn(&io.wg, io.deliver)
	copy(io.out, cfg.Output)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		io.stop()
		return nil, ethernetip.ErrClosed
	}
	s.mu.Unlock()
	io.setState(ethernetip.StateConnecting, nil)
	if err := io.open(ctx); err != nil {
		io.stop()
		io.setState(ethernetip.StateDisconnected, err)
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		// Close ran while the connection was being opened: it did not
		// see this one.
		s.mu.Unlock()
		_ = io.Shutdown(ctx)
		return nil, ethernetip.ErrClosed
	}
	// Registered before the state is reported: when the state handler
	// ends this goroutine (runtime.Goexit), Scanner.Close still closes the
	// connection. One that already ended is not registered: nothing would
	// remove it.
	io.mu.Lock()
	ended, err := io.closed, io.err
	if !ended {
		s.ios[io] = true
	}
	io.mu.Unlock()
	s.mu.Unlock()
	if ended {
		return nil, err
	}
	_, report := io.connected()
	report()
	return io, nil
}

// clone returns c with copies of its slices and of what it points to.
func (c IOConfig) clone() IOConfig {
	c.ConfigData = slices.Clone(c.ConfigData)
	c.Output = slices.Clone(c.Output)
	if c.Key != nil {
		c.Key = new(*c.Key)
	}
	if c.OutputFormat != nil {
		c.OutputFormat = new(*c.OutputFormat)
	}
	if c.Reconnect != nil {
		c.Reconnect = new(*c.Reconnect)
	}
	return c
}

// connected changes the state of a connection that was opened to
// connected, as changeOpen, unless it timed out since: then its state says
// so, and another goroutine reopens or ends it.
func (io *IO) connected() (bool, func()) {
	io.mu.Lock()
	still := io.state == ethernetip.StateConnecting
	if !still || io.closed {
		open := !io.closed
		io.mu.Unlock()
		return open, func() {}
	}
	io.state, io.err = ethernetip.StateConnected, nil
	f := io.cfg.OnState
	io.mu.Unlock()
	return true, func() {
		if f != nil {
			callback.Do(io.s.log, "OnState", func() { f(ethernetip.StateConnected, nil) })
		}
	}
}

func (io *IO) setState(st ethernetip.State, err error) {
	io.mu.Lock()
	changed := io.state != st
	io.state, io.err = st, err
	f := io.cfg.OnState
	io.mu.Unlock()
	if changed && f != nil {
		callback.Do(io.s.log, "OnState", func() { f(st, err) })
	}
}

// changeOpen changes the state on the connection's own goroutines, and
// returns whether the connection is open and the function that reports the
// change.
func (io *IO) changeOpen(st ethernetip.State, err error) (bool, func()) {
	io.mu.Lock()
	if io.closed {
		io.mu.Unlock()
		return false, func() {}
	}
	changed := io.state != st
	io.state, io.err = st, err
	f := io.cfg.OnState
	io.mu.Unlock()
	return true, func() {
		if changed && f != nil {
			callback.Do(io.s.log, "OnState", func() { f(st, err) })
		}
	}
}

// open sends the Forward_Open and starts the implicit connection; the
// caller reports StateConnected.
func (io *IO) open(ctx context.Context) error {
	cfg := io.cfg
	class := cfg.class()
	otFmt, toFmt := cfg.outputFormat(), cfg.InputFormat
	otRPI, toRPI := cfg.rpis()
	otSize := cfg.OutputSize + otFmt.Overhead(class)
	toSize := cfg.InputSize + toFmt.Overhead(class)
	if otFmt == implicit.FormatHeartbeat || otFmt == implicit.FormatZeroLength {
		otSize = otFmt.Overhead(class)
	}
	large := cfg.Large || otSize > 0x1FF || toSize > 0x1FF
	path, err := cfg.path()
	if err != nil {
		return err
	}
	otUS, toUS := rpiField(otRPI), rpiField(toRPI)
	otSize16, toSize16 := sizeField(otSize), sizeField(toSize)
	toType := cip.ConnectionPointToPoint
	if cfg.Multicast {
		toType = cip.ConnectionMulticast
	}
	c := io.s.c
	// A connection that is closed waits for no target that is silent. The
	// Forward_Open itself is not canceled: a target that answers it late
	// gets its Forward_Close.
	cctx, cancel := context.WithCancel(ctx)
	defer context.AfterFunc(io.stopping, cancel)()
	defer cancel()
	if err := c.Connect(cctx); err != nil {
		return err
	}
	if io.isClosed() {
		// A reopen attempt that Close abandoned: it opens nothing.
		return ethernetip.ErrClosed
	}
	toID := client.NewConnectionID()
	fo := cip.ForwardOpen{
		Large:             large,
		TOConnID:          toID,
		Triad:             c.NewTriad(),
		TimeoutMultiplier: cfg.TimeoutMultiplier,
		OTRPI:             otUS,
		OTParams:          cip.NetworkParams{Type: cip.ConnectionPointToPoint, Priority: cip.PriorityScheduled, Size: otSize16},
		TORPI:             toUS,
		TOParams:          cip.NetworkParams{Type: toType, Priority: cip.PriorityScheduled, Size: toSize16},
		Transport:         cip.NewTransportTrigger(class, cip.TriggerCyclic, false),
		Path:              path,
	}
	ep := io.s.ep
	var items []encap.Item
	local := ep.LocalAddr()
	if local.Port() != encap.IOPort {
		items = append(items, encap.Item{Type: encap.ItemSockaddrTO,
			Data: encap.SockaddrOf(netip.AddrPortFrom(netip.IPv4Unspecified(), local.Port())).Encode()})
	}
	reply, rItems, err := c.ForwardOpen(ctx, fo, items...)
	if err != nil {
		return err
	}
	if io.isClosed() {
		_ = c.ForwardClose(ctx, cip.ForwardClose{Triad: fo.Triad, Path: path})
		return ethernetip.ErrClosed
	}
	if err := checkAPIs(reply, otRPI, cfg.otAPIFloor(otRPI)); err != nil {
		_ = c.ForwardClose(ctx, cip.ForwardClose{Triad: fo.Triad, Path: path})
		return err
	}
	target := targetIP(remoteAddr(c))
	if !target.IsValid() {
		// The session ended after the reply: the I/O connection has no
		// target to send to or accept from. That is a connection error, not
		// an invalid option; the Forward_Close goes out if the client
		// reconnects in time, else the target's connection times out.
		_ = c.ForwardClose(ctx, cip.ForwardClose{Triad: fo.Triad, Path: path})
		return fmt.Errorf("%w: the session ended after the Forward_Open reply", ethernetip.ErrNotConnected)
	}
	dst := netip.AddrPortFrom(target, encap.IOPort)
	var group netip.Addr
	for _, it := range rItems {
		sa, derr := encap.DecodeSockaddr(it.Data)
		if derr != nil {
			continue
		}
		switch it.Type {
		case encap.ItemSockaddrOT:
			// The O->T connection is point-to-point: its data goes to
			// the target this session talks to, at the port the target
			// names. An address other than the target's is not used.
			if sa.Port != 0 {
				dst = netip.AddrPortFrom(dst.Addr(), sa.Port)
			}
			if a := netip.AddrFrom4(sa.Addr); !a.IsUnspecified() && a != target {
				io.s.log.Debug("O->T Sockaddr Info address ignored", "addr", a, "target", target)
			}
		case encap.ItemSockaddrTO:
			if a := netip.AddrFrom4(sa.Addr); a.IsMulticast() {
				group = a
			}
		default:
			// Other items carry nothing for the I/O connection.
		}
	}
	var perr error
	switch {
	case reply.OTConnID == 0:
		// The O->T data would go out without a connection ID.
		perr = fmt.Errorf("%w: Forward_Open reply with O->T connection ID 0", ethernetip.ErrProtocol)
	case cfg.Multicast && !group.IsValid():
		perr = fmt.Errorf("%w: multicast connection without a T->O multicast address", ethernetip.ErrProtocol)
	}
	if perr != nil {
		_ = c.ForwardClose(ctx, cip.ForwardClose{Triad: fo.Triad, Path: path})
		return perr
	}
	timeout := cip.ConnectionTimeout(time.Duration(reply.TOAPI)*time.Microsecond, cfg.TimeoutMultiplier)
	cfgIO := implicit.Config{
		Class:         class,
		ProducedID:    reply.OTConnID,
		Destination:   dst,
		ProduceRPI:    time.Duration(reply.OTAPI) * time.Microsecond,
		ProduceFormat: otFmt,
		ProduceSize:   cfg.OutputSize,
		ConsumedID:    reply.TOConnID,
		Timeout:       timeout,
		ConsumeFormat: toFmt,
		ConsumeSize:   cfg.InputSize,
		Source:        target,
		Group:         group,
		Interface:     cfg.MulticastInterface,
		OnTimeout:     io.timedOut,
	}
	// The scanner's own code on the cyclic goroutines: it copies the data
	// under the IO's lock, and signals the delivery lane (OnInput).
	iohook.SetProducer(&cfgIO, io.output)
	iohook.SetConsumer(&cfgIO, io.input)
	conn, err := ep.Open(cfgIO)
	if err != nil {
		_ = c.ForwardClose(ctx, cip.ForwardClose{Triad: fo.Triad, Path: path})
		return err
	}
	io.mu.Lock()
	if io.closed {
		// Closed while the connection was being opened: Close did not see
		// this one.
		io.mu.Unlock()
		_ = conn.Close()
		_ = c.ForwardClose(ctx, cip.ForwardClose{Triad: fo.Triad, Path: path})
		return ethernetip.ErrClosed
	}
	io.conn = conn
	io.info = ethernetip.ConnectionInfo{
		Class: class, OTConnID: reply.OTConnID, TOConnID: reply.TOConnID,
		Serial: fo.Serial, VendorID: fo.VendorID, OriginatorSerial: fo.OriginatorSerial,
		OTRPI: time.Duration(reply.OTAPI) * time.Microsecond, TORPI: time.Duration(reply.TOAPI) * time.Microsecond,
		Path: path, Group: group,
	}
	io.mu.Unlock()
	io.s.log.Info("I/O connection opened", "ot", reply.OTConnID, "to", reply.TOConnID, "rpi", otRPI)
	return nil
}

// isClosed reports whether the connection was closed.
func (io *IO) isClosed() bool {
	io.mu.Lock()
	defer io.mu.Unlock()
	return io.closed
}

// The defaults of the two floors on the O->T actual packet interval the
// scanner accepts from a Forward_Open reply; see [IOConfig.RPI].
const (
	defaultOTAPIDivisor = 4
	minAPI              = 100 * time.Microsecond
)

// otAPIFloor returns the smallest O->T actual packet interval accepted for
// the requested O->T RPI: the larger of the two floors, the requested RPI
// divided by OTAPIDivisor and MinOTAPI (or the requested RPI itself when
// that is shorter); a floor that is disabled counts as 0.
func (c IOConfig) otAPIFloor(requested time.Duration) time.Duration {
	var ratio, fixed time.Duration
	switch d := c.OTAPIDivisor; {
	case d == 0:
		ratio = requested / defaultOTAPIDivisor
	case d > 0:
		ratio = requested / time.Duration(d)
	}
	switch m := c.MinOTAPI; {
	case m == 0:
		fixed = min(requested, minAPI)
	case m > 0:
		fixed = min(requested, m)
	}
	return max(ratio, fixed)
}

// checkAPIs refuses a Forward_Open reply whose actual packet intervals
// would make the scanner produce faster than floor allows, or at an
// interval of 0, or consume without a timeout.
func checkAPIs(reply cip.ForwardOpenReply, otRPI, floor time.Duration) error {
	ot := time.Duration(reply.OTAPI) * time.Microsecond
	switch {
	case reply.TOAPI == 0:
		return fmt.Errorf("%w: Forward_Open reply with T->O API 0", ethernetip.ErrProtocol)
	case ot < floor:
		return fmt.Errorf("%w: Forward_Open reply with O->T API %v for RPI %v (minimum %v)", ethernetip.ErrProtocol, ot, otRPI, floor)
	case ot == 0:
		// Both floors disabled: the connection cannot produce at an
		// interval of 0.
		return fmt.Errorf("%w: Forward_Open reply with O->T API 0", ethernetip.ErrProtocol)
	}
	return nil
}

// remoteAddr is the target's end of the client's session, or nil when the
// client has none. A test replaces it to end the session at a given step.
var remoteAddr = (*client.Client).RemoteAddr

func targetIP(a net.Addr) netip.Addr {
	if ta, ok := a.(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			return ip.Unmap()
		}
	}
	return netip.Addr{}
}

func (io *IO) output() ([]byte, bool) {
	io.mu.Lock()
	defer io.mu.Unlock()
	return append([]byte(nil), io.out...), io.run
}

// input stores an input and signals its delivery to OnInput; on the
// endpoint's receiving goroutine, which it never blocks.
func (io *IO) input(data []byte, run bool) {
	signal := io.cfg.OnInput != nil
	io.mu.Lock()
	io.in = append(io.in[:0], data...)
	io.inRun, io.inAt = run, time.Now()
	// After the connection ended, the lane counts the input as discarded.
	if signal && !io.closed {
		if io.inWaiting {
			io.missed++
			io.superseded++
		}
		io.inWaiting = true
	}
	if signal {
		// Under io.mu, with the input: a Close after this delivers it or
		// counts it.
		io.lane.Signal()
	}
	io.mu.Unlock()
}

// deliver calls OnInput with the latest input; on the lane's goroutine,
// inside its worker's App. Once the connection ended, it delivers only the
// input that waited then (latest.Lane.Close), within the bound of Close.
func (io *IO) deliver() {
	io.mu.Lock()
	if io.closed && !io.inWaiting {
		io.mu.Unlock()
		return
	}
	io.delivering = true
	io.delivered = append(io.delivered[:0], io.in...)
	data, run, missed := io.delivered, io.inRun, io.missed
	io.inWaiting, io.missed = false, 0
	io.mu.Unlock()
	defer io.endDelivery()
	f := io.cfg.OnInput
	callback.Do(io.s.laneLog, "OnInput", func() { f(data, run, missed) })
}

// endDelivery is deferred by deliver, also when OnInput ends the goroutine
// (runtime.Goexit): a connection that ended meanwhile leaves those
// Scanner.Close closes.
func (io *IO) endDelivery() {
	io.mu.Lock()
	io.delivering = false
	ended := io.closed
	io.mu.Unlock()
	if ended {
		io.unlist()
	}
}

// unlist removes the connection from those Scanner.Close closes.
func (io *IO) unlist() {
	io.s.mu.Lock()
	delete(io.s.ios, io)
	io.s.mu.Unlock()
}

// Superseded returns the number of inputs OnInput was not called for
// because a later input replaced them before they were delivered: the sum
// of the missed counts OnInput was called with, and of those of an input
// not delivered (Discarded). It is cumulative.
func (io *IO) Superseded() uint64 {
	io.mu.Lock()
	defer io.mu.Unlock()
	return io.superseded
}

// Discarded returns the number of inputs OnInput was not called for
// because the connection closed first: an input that waited when Close or
// Shutdown began and was not delivered within their bound, or that
// arrived after the connection ended. It is cumulative.
func (io *IO) Discarded() uint64 { return io.lane.Discarded() }

func (io *IO) timedOut() {
	err := fmt.Errorf("%w: no input for the connection timeout", ethernetip.ErrTimeout)
	io.s.log.Warn("I/O connection timed out")
	open, report := io.changeOpen(ethernetip.StateTimedOut, err)
	if !open {
		return
	}
	// What follows the report runs when OnState ends this goroutine
	// (runtime.Goexit) too: the connection is finished or reopened.
	defer io.afterTimeout(err)
	report()
}

// afterTimeout finishes the timed-out connection, or starts reopening it.
func (io *IO) afterTimeout(err error) {
	if io.cfg.Reconnect == nil {
		io.finish(err)
		return
	}
	// Counted after OnState, so that a handler that calls Close does not
	// wait for this goroutine, and under the lock that Close takes before
	// it waits.
	io.mu.Lock()
	defer io.mu.Unlock()
	if io.closed {
		return
	}
	r := *io.cfg.Reconnect
	go io.reopen(io.wg.Add(), &reopening{r: r, b: newBackoff(r, io.s.rnd), start: io.s.now(), last: err})
}

// reopening is the state of one reopening: kept across the goroutines that
// run it, so that a goroutine ended by application code does not restart
// its bounds.
type reopening struct {
	r        Reconnect
	b        *backoff
	start    time.Time
	attempts int
	last     error // why the connection failed last
}

// spent reports whether the reopening may not start another attempt after
// a wait of d, and why.
func (st *reopening) spent(now time.Time, d time.Duration) (bool, string) {
	if st.r.MaxAttempts > 0 && st.attempts >= st.r.MaxAttempts {
		return true, fmt.Sprintf("%d attempts", st.attempts)
	}
	if st.r.MaxElapsed > 0 && now.Add(d).Sub(st.start) > st.r.MaxElapsed {
		return true, fmt.Sprintf("no attempt within %v", st.r.MaxElapsed)
	}
	return false, ""
}

// reopen retries Forward_Open with backoff until it succeeds or the
// connection is closed. It runs counted in io.wg with its worker w, which
// Close waits for within its bound. The application's code it runs (OnState,
// the logger, and the client's code: Connect, its Dialer and TLS callbacks,
// metrics) is accounted as such (Worker.App): Close abandons it past its
// bound and counts it (Scanner.Abandoned), and closes what an abandoned
// attempt opens. Close called from its OnState counts it as abandoned
// instead of waiting for it.
//
// When application code it calls (OnState, the client's Metrics) ends its
// goroutine with runtime.Goexit, a new goroutine goes on reopening unless
// the connection was reopened or closed.
func (io *IO) reopen(w *workers.Worker, st *reopening) {
	connected, returned := false, false
	defer callback.Resume(&returned, func() {
		io.mu.Lock()
		defer io.mu.Unlock()
		if connected || io.closed {
			io.wg.Done(w)
			return
		}
		go io.reopen(w, st)
	})
	// giveUp ends the connection with the last failure (Reconnect).
	giveUp := func(why string) {
		err := fmt.Errorf("reconnect gave up (%s): %w", why, st.last)
		w.App(func() { io.s.log.Warn("I/O reconnect gave up", "reason", why, "error", st.last) })
		io.finish(err)
		returned = true
		io.wg.Done(w)
	}
	for {
		d := st.b.next()
		if spent, why := st.spent(io.s.now(), d); spent {
			giveUp(why)
			return
		}
		select {
		case <-io.stopping.Done():
			returned = true
			io.wg.Done(w)
			return
		case <-io.s.after(d):
		}
		// The target may still hold the timed-out connection: close it
		// first, ignoring the outcome.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		io.mu.Lock()
		old := io.info
		io.mu.Unlock()
		w.App(func() {
			ctx, cancel := context.WithTimeout(io.stopping, 5*time.Second)
			defer cancel()
			_ = io.s.c.ForwardClose(ctx, cip.ForwardClose{Triad: cip.Triad{Serial: old.Serial, VendorID: old.VendorID, OriginatorSerial: old.OriginatorSerial}, Path: old.Path})
		})
		if !io.report(ethernetip.StateConnecting, nil, w) {
			cancel()
			returned = true
			io.wg.Done(w)
			return
		}
		err := ethernetip.ErrClosed
		valid := w.App(func() { err = io.open(ctx) })
		cancel()
		st.attempts++
		if !valid {
			// Abandoned by Close past its bound, or after it: the attempt
			// opened nothing once the connection was closed (open), and
			// Close closed what it opened before.
			returned = true
			io.wg.Done(w)
			return
		}
		if err == nil {
			connected = true
			_, report := io.connected()
			w.App(report)
			returned = true
			io.wg.Done(w)
			return
		}
		st.last = err
		w.App(func() { io.s.log.Warn("I/O reconnect failed", "error", err) })
		if !io.report(ethernetip.StateTimedOut, err, w) {
			returned = true
			io.wg.Done(w)
			return
		}
		if permanent(err) {
			giveUp("a failure that repeating cannot change")
			return
		}
	}
}

// report reports a state of the reopen loop on its worker w, counted in
// io.wg (Worker.App). It returns whether the connection is still open.
func (io *IO) report(st ethernetip.State, err error, w *workers.Worker) bool {
	open, report := io.changeOpen(st, err)
	if !open {
		return false
	}
	w.App(report)
	io.mu.Lock()
	defer io.mu.Unlock()
	return !io.closed
}

// backoff yields the waits of the reopen loop: d starts at MinDelay and
// doubles after each wait up to MaxDelay; each wait is drawn from [d/2, d]
// (equal jitter) with rnd, which returns a number in [0, n).
type backoff struct {
	d, max time.Duration
	rnd    func(n int64) int64
}

func newBackoff(r Reconnect, rnd func(int64) int64) *backoff {
	b := &backoff{d: r.MinDelay, max: r.MaxDelay, rnd: rnd}
	if b.d <= 0 {
		b.d = 100 * time.Millisecond
	}
	if b.max <= 0 {
		b.max = 10 * time.Second
	}
	b.d = min(b.d, b.max)
	return b
}

func (b *backoff) next() time.Duration {
	d := b.d
	if b.d > b.max/2 {
		b.d = b.max
	} else {
		b.d *= 2
	}
	half := d / 2
	return half + time.Duration(b.rnd(int64(d-half)+1))
}

// finish ends the connection, and reports whether this call ended it.
func (io *IO) finish(err error) bool {
	io.mu.Lock()
	if io.closed {
		io.mu.Unlock()
		return false
	}
	io.closed = true
	io.err = err
	io.stop()
	busy := io.delivering || io.inWaiting
	io.mu.Unlock()
	// Nothing is delivered from now on but an input that waits; that
	// delivery and an OnInput call in progress are waited for by Close,
	// within its bound, which the connection stays listed for.
	io.lane.Close()
	close(io.done)
	if !busy {
		io.unlist()
	}
	return true
}

// SetOutput sets the output (O->T) data, sent from the next interval on.
// It must be exactly OutputSize octets. data is copied: the caller may
// reuse it. It fails with ethernetip.ErrClosed once the connection has ended
// for good (Done is closed); while Reconnect opens it again, the data is kept
// for the connection to come.
func (io *IO) SetOutput(data []byte) error {
	if len(data) != io.cfg.OutputSize {
		return fmt.Errorf("%w: %d octets of output, the connection has %d", ethernetip.ErrInvalidOption, len(data), io.cfg.OutputSize)
	}
	io.mu.Lock()
	defer io.mu.Unlock()
	if io.closed {
		return ethernetip.ErrClosed
	}
	copy(io.out, data)
	return nil
}

// SetRun sets the run/idle state the output carries (formats with the
// 32-bit header). New connections start in run.
func (io *IO) SetRun(run bool) {
	io.mu.Lock()
	io.run = run
	io.mu.Unlock()
}

// Input returns a copy of the last input (T->O) data, whether it said run,
// and when it arrived; zero time before the first.
func (io *IO) Input() ([]byte, bool, time.Time) {
	io.mu.Lock()
	defer io.mu.Unlock()
	return append([]byte(nil), io.in...), io.inRun, io.inAt
}

// State returns the connection's state.
func (io *IO) State() ethernetip.State {
	io.mu.Lock()
	defer io.mu.Unlock()
	return io.state
}

// Err returns why the connection ended or last failed, or nil.
func (io *IO) Err() error {
	io.mu.Lock()
	defer io.mu.Unlock()
	return io.err
}

// Done is closed when the connection ends: by Close, by a timeout without
// Reconnect, or when Reconnect gives up.
func (io *IO) Done() <-chan struct{} { return io.done }

// Info returns the connection's IDs, triad and actual intervals.
func (io *IO) Info() ethernetip.ConnectionInfo {
	io.mu.Lock()
	defer io.mu.Unlock()
	return io.info
}

// Stats returns the counters of the current implicit connection.
func (io *IO) Stats() implicit.Stats {
	io.mu.Lock()
	c := io.conn
	io.mu.Unlock()
	if c == nil {
		return implicit.Stats{}
	}
	return c.Stats()
}

// Close stops the exchange and closes the connection as Shutdown does, within
// the scanner's WithCloseTimeout (5 s by default), except that goroutines
// abandoned inside application code are no error of Close: Scanner.Abandoned
// counts them. It returns the error of the Forward_Close.
func (io *IO) Close() error {
	_, _, err := io.shutdown(context.Background())
	return err
}

// Shutdown stops the exchange and closes the connection with Forward_Close.
// It waits for the application code in progress on the connection's
// goroutines (a reopen attempt, OnInput, OnState) within ctx and the
// scanner's WithCloseTimeout, whichever ends first: past that it abandons
// and counts it (see Scanner.Shutdown). It reports StateDisconnected to
// OnState on a goroutine of the connection's, and sends the Forward_Close
// on another (the client's request code runs the client's hooks), which
// it waits for within the same bound; past it, it counts them as
// abandoned too, and the Forward_Close is canceled. Shutdown runs no
// application code on its caller. On a connection that ended by a
// timeout, Shutdown sends nothing and only waits for an OnInput call still in
// progress, likewise. It returns the error of the Forward_Close and, when it
// abandoned goroutines, one that matches ethernetip.ErrClosed and the error of
// the bound that ended, with their number.
//
// Close is safe to call more than once and from multiple goroutines, and so
// is Shutdown. A later call waits for the first to return, within its own bound (ctx and
// WithCloseTimeout), and then returns nil; past its bound it returns an
// error that matches ethernetip.ErrClosed and ctx's error. Called from
// application code that the library runs (OnState, OnInput), a later call
// returns nil at once: the first may be waiting for its goroutine.
func (io *IO) Shutdown(ctx context.Context) error {
	n, cause, err := io.shutdown(ctx)
	return errors.Join(abandonedError(n, cause), err)
}

// shutdown is Shutdown: it returns the number of goroutines abandoned, the
// error of the bound that ended (nil when none did), and the error of the
// Forward_Close or, for a later call, of its own wait.
func (io *IO) shutdown(ctx context.Context) (n uint64, cause, err error) {
	wctx, cancel := context.WithTimeout(ctx, io.s.closeTimeout)
	defer cancel()
	io.mu.Lock()
	later := io.closeCalled
	io.closeCalled = true
	io.mu.Unlock()
	if later {
		if err := closewait.Wait(wctx, io.closeDone, appframe.Inside()); err != nil {
			return 0, nil, fmt.Errorf("%w: the first Shutdown has not returned: %w", ethernetip.ErrClosed, err)
		}
		return 0, nil, nil
	}
	defer close(io.closeDone)
	n, err = io.finishClose(io.stopClose(io.beginClose(), wctx), wctx)
	return n, context.Cause(wctx), err
}

// closing is what beginClose hands to stopClose, and stopClose to
// finishClose: whether this call ended the connection, the state the
// connection had then, the goroutines abandoned so far and the outcome of
// the Forward_Close, nil when none was sent.
type closing struct {
	ended bool
	state ethernetip.State
	n     uint64
	fc    <-chan error
}

// beginClose ends the connection, unless it already ended, and starts
// reporting StateDisconnected on a goroutine of the connection's (rg): the
// report runs while Close waits for the rest, so that it has the bound to
// itself even when application code it waits for first takes all of it.
func (io *IO) beginClose() closing {
	if !io.finish(ethernetip.ErrClosed) {
		return closing{}
	}
	io.mu.Lock()
	k := closing{ended: true, state: io.state}
	io.state, io.err = ethernetip.StateDisconnected, nil
	f := io.cfg.OnState
	io.mu.Unlock()
	if k.state != ethernetip.StateDisconnected && f != nil {
		io.goReport(func() { callback.Do(io.s.log, "OnState", func() { f(ethernetip.StateDisconnected, nil) }) })
	}
	return k
}

// goReport runs f, application code, on a goroutine of rg.
func (io *IO) goReport(f func()) {
	w := io.rg.Add()
	go func() {
		defer io.rg.Done(w)
		w.App(f)
	}()
}

// stopClose continues what beginClose began: it waits for the application
// code of the connection's goroutines within wctx, closes the implicit
// connection and starts the Forward_Close of the target's on a goroutine
// of rg, bounded by wctx. A connection that was connected has its
// connection and triad settled: its Forward_Close goes out first, so that
// application code that takes the whole bound does not keep it from the
// target.
func (io *IO) stopClose(k closing, wctx context.Context) closing {
	if !k.ended {
		// Ended by a timeout, or closed by another call: an OnInput call
		// still in progress is waited for, once.
		if !io.wg.Stopped() {
			k.n = io.s.count(&io.wg, io.wg.Wait(wctx))
		}
		return k
	}
	if k.state == ethernetip.StateConnected {
		if k.fc == nil {
			k = io.sendClose(k, wctx)
		}
		k.n += io.s.count(&io.wg, io.wg.Wait(wctx))
		return k
	}
	// A reopen attempt in progress ends first; what it opened is closed
	// below, or by the attempt itself when it is abandoned (open).
	k.n = io.s.count(&io.wg, io.wg.Wait(wctx))
	return io.sendClose(k, wctx)
}

// sendClose closes the implicit connection, and starts the Forward_Close
// of the target's on a goroutine of rg, bounded by wctx, when the target
// holds it.
func (io *IO) sendClose(k closing, wctx context.Context) closing {
	io.mu.Lock()
	c, info := io.conn, io.info // set: Open returns no IO without it
	io.mu.Unlock()
	_ = c.Shutdown(wctx)
	if !io.s.ownEP {
		// The endpoint is another's: the OnState calls of the
		// connection's goroutine it abandoned are counted here too.
		k.n += io.s.count(c, int(c.Abandoned()))
	}
	// The target holds the connection when it was reported connected, or
	// when a reopen attempt opened it just before Close.
	if k.state == ethernetip.StateConnected || !c.TimedOut() {
		fc := make(chan error, 1)
		k.fc = fc
		io.goReport(func() {
			fc <- io.s.c.ForwardClose(wctx, cip.ForwardClose{
				Triad: cip.Triad{Serial: info.Serial, VendorID: info.VendorID, OriginatorSerial: info.OriginatorSerial},
				Path:  info.Path,
			})
		})
	}
	return k
}

// finishClose waits for the goroutines of rg (the report of
// StateDisconnected and the Forward_Close) within wctx, and returns the
// number of goroutines the close abandoned, which it counts in the
// scanner, and the outcome of the Forward_Close.
func (io *IO) finishClose(k closing, wctx context.Context) (uint64, error) {
	if !k.ended {
		return k.n, nil
	}
	// Waited for on a goroutine of the library's: the reporting goroutine
	// is never the caller's, also when the caller runs application code,
	// for which Wait would not wait for the one goroutine left inside it.
	got := make(chan int, 1)
	go func() { got <- io.rg.Wait(wctx) }()
	n := k.n + io.s.count(&io.rg, <-got)
	var err error
	if k.fc != nil {
		select {
		case err = <-k.fc:
		default:
			err = fmt.Errorf("Forward_Close: %w", context.Cause(wctx))
		}
	}
	return n, err
}
