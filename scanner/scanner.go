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
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/client"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/callback"
	"github.com/otfabric/go-ethernetip/internal/goid"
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

	// closeTimeout bounds Close (WithCloseTimeout); abandoned counts the
	// reopen attempts Close or Shutdown stopped waiting for.
	closeTimeout time.Duration
	abandoned    atomic.Uint64

	// after and rnd are the timer and the random source of the reopen
	// delays (time.After and rand.Int64N; the tests replace them).
	after func(time.Duration) <-chan time.Time
	rnd   func(n int64) int64
}

// Option configures a [Scanner].
type Option func(*options) error

type options struct {
	ep           *implicit.Endpoint
	local        string
	mcast        *net.Interface
	logger       ethernetip.Logger
	closeTimeout time.Duration
}

// DefaultCloseTimeout is how long Scanner.Close and IO.Close wait for
// application code in progress without WithCloseTimeout.
const DefaultCloseTimeout = 5 * time.Second

// WithCloseTimeout sets how long Scanner.Close and IO.Close wait for the
// application code a connection's reopen attempt runs (the client's
// Dialer and TLS callbacks, metrics) before they abandon it: see
// Scanner.Shutdown. It also bounds the Close of the scanner's own
// endpoint (implicit.WithCloseTimeout). d must be positive; the default is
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
// example one shared by the scanners of several targets.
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
		after: time.After, rnd: rand.Int64N, closeTimeout: o.closeTimeout}
	if s.ep == nil {
		eo := []implicit.EndpointOption{implicit.WithLogger(o.logger), implicit.WithCloseTimeout(o.closeTimeout)}
		if o.mcast != nil {
			eo = append(eo, implicit.WithMulticastInterface(o.mcast))
		}
		ep, err := implicit.Listen(o.local, eo...)
		if err != nil {
			return nil, fmt.Errorf("I/O endpoint: %w", err)
		}
		s.ep, s.ownEP = ep, true
	}
	return s, nil
}

// Endpoint returns the scanner's I/O endpoint.
func (s *Scanner) Endpoint() *implicit.Endpoint { return s.ep }

// Close closes every connection of the scanner (with Forward_Close, within
// ctx) and its own endpoint. It waits for the application code in progress
// within ctx and WithCloseTimeout, whichever ends first: see Shutdown. It
// returns nil, or the error of closing its endpoint's socket; Abandoned
// counts the goroutines it stopped waiting for.
func (s *Scanner) Close(ctx context.Context) error {
	wctx, cancel := context.WithTimeout(ctx, s.closeTimeout)
	defer cancel()
	_, err := s.shutdown(ctx, wctx)
	return err
}

// Shutdown closes every connection of the scanner (with Forward_Close) and
// its own endpoint, within ctx. It waits for a reopen attempt in progress
// (Reconnect), and for the goroutines of its own endpoint, until ctx ends.
// Past the bound it still waits for the library's own work, but no longer
// for a goroutine inside application code (OnState and the logger on a
// connection's own goroutines, the client's Dialer and TLS callbacks,
// metrics, the application code of the endpoint's other users): it is
// counted (Abandoned), what it returns is not used (a connection an
// abandoned reopen attempt opens is closed again), and Shutdown returns an
// error that matches ethernetip.ErrClosed and ctx's error. An OnInput call
// in progress is not waited for, as for Close. Shutdown and Close are
// idempotent.
func (s *Scanner) Shutdown(ctx context.Context) error {
	n, err := s.shutdown(ctx, ctx)
	if n > 0 {
		s.log.Warn("shutdown abandoned application code", "goroutines", n)
		return fmt.Errorf("%w: %w: %d goroutines abandoned in application code", ethernetip.ErrClosed, context.Cause(ctx), n)
	}
	return err
}

// shutdown closes the scanner: Forward_Close within ctx, waits within
// wctx. It returns the number of goroutines abandoned and the error of
// closing its endpoint's socket.
func (s *Scanner) shutdown(ctx, wctx context.Context) (uint64, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, nil
	}
	s.closed = true
	ios := make([]*IO, 0, len(s.ios))
	for io := range s.ios {
		ios = append(ios, io)
	}
	s.mu.Unlock()
	var n uint64
	for _, io := range ios {
		m, _ := io.close(ctx, wctx)
		n += m
	}
	if !s.ownEP {
		return n, nil
	}
	before := s.ep.Abandoned()
	err := s.ep.Shutdown(wctx)
	if m := s.ep.Abandoned() - before; m > 0 {
		n += m
		err = nil // reported by the count
	}
	return n, err
}

// Abandoned returns the number of goroutines that Close and Shutdown, of
// the scanner and of its connections, stopped waiting for because they
// were inside application code past their bound, its own endpoint's
// included.
func (s *Scanner) Abandoned() uint64 {
	n := s.abandoned.Load()
	if s.ownEP {
		n += s.ep.Abandoned()
	}
	return n
}

// Reconnect configures the reopening of a connection that timed out or
// whose Forward_Open failed transiently. Before each attempt the
// connection waits a delay drawn at random from [d/2, d] (equal jitter),
// so that scanners that lose a target at the same moment do not retry in
// step; d starts at MinDelay and doubles after each failed attempt, up to
// MaxDelay.
type Reconnect struct {
	// MinDelay is d before the first attempt. Zero means 100 ms.
	MinDelay time.Duration
	// MaxDelay caps d. Zero means 10 seconds.
	MaxDelay time.Duration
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
	// arrives while an earlier one waits for delivery replaces it: that
	// input is not delivered and is counted (Superseded). A slow OnInput
	// therefore delays no I/O connection and no connection timeout; it
	// only sees fewer inputs. data is only valid during the call. It may
	// call the methods of the IO and of its Scanner, Close included; Close
	// does not wait for an OnInput call in progress, on any goroutine, and
	// nothing is delivered once that call returned. When it does not
	// return normally, the failure is logged with its stack and the
	// connection goes on; when it calls runtime.Goexit, a new delivery
	// goroutine goes on.
	OnInput func(data []byte, run bool)
	// OnState is called when the connection's state changes, on the
	// goroutine that changes it: the caller of Open (StateConnecting,
	// StateConnected), the connection's own goroutines for a timeout and
	// for reopening it, and the caller of Close (StateDisconnected). It
	// must not block. It may call the methods of the IO and of its
	// Scanner, Close included: a Close called from OnState does not wait
	// for the goroutine it is called on, and reports StateDisconnected
	// before it returns, in a nested OnState call. Calls on different
	// goroutines are not ordered with each other. A Close on another
	// goroutine waits for an OnState call in progress on the connection's
	// own goroutines within its bound (WithCloseTimeout), and past it
	// counts it (Scanner.Abandoned); it does not wait for one on an
	// application goroutine (Open's or Close's caller). Once the
	// connection is closed, its own goroutines report nothing more. When
	// OnState does not return normally, the failure is logged with its
	// stack and the state change stands.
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
	// lane delivers the input to OnInput (deliver); delivered is the copy
	// it hands over, owned by the lane's goroutine.
	lane      *latest.Lane
	delivered []byte
	closed    bool
	done      chan struct{}
	stopping  chan struct{}
	// wg counts the reopen goroutine and the application code it runs
	// (internal/workers); reopenID is the identifier (internal/goid) of the
	// reopen goroutine and reopenW its worker, so that Close called from
	// its OnState does not wait for itself.
	wg       workers.Group
	reopenID atomic.Uint64
	reopenW  atomic.Pointer[workers.Worker]
}

// Open opens an I/O connection with Forward_Open and starts exchanging
// data: the output is OutputSize zero octets with run until SetOutput.
func (s *Scanner) Open(ctx context.Context, cfg IOConfig) (*IO, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	io := &IO{s: s, cfg: cfg, out: make([]byte, cfg.OutputSize), run: !cfg.Idle, done: make(chan struct{}), stopping: make(chan struct{})}
	io.lane = latest.New(io.deliver)
	copy(io.out, cfg.Output)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ethernetip.ErrClosed
	}
	s.mu.Unlock()
	io.setState(ethernetip.StateConnecting, nil)
	if err := io.open(ctx); err != nil {
		io.setState(ethernetip.StateDisconnected, err)
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		// Close ran while the connection was being opened: it did not
		// see this one.
		s.mu.Unlock()
		_ = io.Close(ctx)
		return nil, ethernetip.ErrClosed
	}
	// Registered before the state is reported: when the state handler
	// ends this goroutine (runtime.Goexit), Scanner.Close still closes the
	// connection.
	s.ios[io] = true
	s.mu.Unlock()
	io.setState(ethernetip.StateConnected, nil)
	return io, nil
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

// setStateOpen is setState for the connection's own goroutines: once the
// connection is closed it changes and reports nothing, and returns false.
func (io *IO) setStateOpen(st ethernetip.State, err error) bool {
	open, report := io.changeOpen(st, err)
	report()
	return open
}

// changeOpen is setStateOpen in two steps: it changes the state, and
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
	if err := c.Connect(ctx); err != nil {
		return err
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
	io.mu.Lock()
	io.in = append(io.in[:0], data...)
	io.inRun, io.inAt = run, time.Now()
	io.mu.Unlock()
	if io.cfg.OnInput != nil {
		io.lane.Signal()
	}
}

// deliver calls OnInput with the latest input; on the lane's goroutine.
func (io *IO) deliver() {
	io.mu.Lock()
	io.delivered = append(io.delivered[:0], io.in...)
	data, run := io.delivered, io.inRun
	io.mu.Unlock()
	f := io.cfg.OnInput
	callback.Do(io.s.log, "OnInput", func() { f(data, run) })
}

// Superseded returns the number of inputs OnInput was not called for
// because a later input replaced them before they were delivered.
func (io *IO) Superseded() uint64 { return io.lane.Superseded() }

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
	go io.reopen(io.wg.Add())
}

// reopen retries Forward_Open with backoff until it succeeds or the
// connection is closed. It runs counted in io.wg with its worker w, which
// Close waits for within its bound. The application's code it runs (OnState,
// the logger, and the client's code: Connect, its Dialer and TLS callbacks,
// metrics) is accounted as such (Worker.App): Close abandons it past its
// bound and counts it (Scanner.Abandoned), and closes what an abandoned
// attempt opens. Close called from its OnState does not wait for it.
//
// When application code it calls (OnState, the client's Metrics) ends its
// goroutine with runtime.Goexit, a new goroutine goes on reopening unless
// the connection was reopened or closed.
func (io *IO) reopen(w *workers.Worker) {
	io.reopenW.Store(w)
	io.reopenID.Store(goid.ID())
	connected, returned := false, false
	defer callback.Resume(&returned, func() {
		io.mu.Lock()
		defer io.mu.Unlock()
		if connected || io.closed {
			io.wg.Done(w)
			return
		}
		go io.reopen(w)
	})
	b := newBackoff(*io.cfg.Reconnect, io.s.rnd)
	for {
		select {
		case <-io.stopping:
			returned = true
			io.wg.Done(w)
			return
		case <-io.s.after(b.next()):
		}
		// The target may still hold the timed-out connection: close it
		// first, ignoring the outcome.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		io.mu.Lock()
		old := io.info
		io.mu.Unlock()
		w.App(func() {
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
		if !valid {
			// Abandoned by Close past its bound, or after it: what the
			// attempt opened is closed again.
			if err == nil {
				io.discard()
			}
			returned = true
			io.wg.Done(w)
			return
		}
		if err == nil {
			connected = true
			io.report(ethernetip.StateConnected, nil, w)
			returned = true
			io.wg.Done(w)
			return
		}
		w.App(func() { io.s.log.Warn("I/O reconnect failed", "error", err) })
		if !io.report(ethernetip.StateTimedOut, err, w) {
			returned = true
			io.wg.Done(w)
			return
		}
	}
}

// discard closes the connection a reopen attempt opened after Close
// abandoned it, with Forward_Close.
func (io *IO) discard() {
	io.mu.Lock()
	c, info := io.conn, io.info
	io.mu.Unlock()
	c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = io.s.c.ForwardClose(ctx, cip.ForwardClose{
		Triad: cip.Triad{Serial: info.Serial, VendorID: info.VendorID, OriginatorSerial: info.OriginatorSerial},
		Path:  info.Path,
	})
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
	close(io.stopping)
	io.mu.Unlock()
	// Nothing is delivered from now on; an OnInput call in progress is not
	// waited for.
	io.lane.Close()
	close(io.done)
	io.s.mu.Lock()
	delete(io.s.ios, io)
	io.s.mu.Unlock()
	return true
}

// SetOutput sets the output (O->T) data, sent from the next interval on.
// It must be exactly OutputSize octets.
func (io *IO) SetOutput(data []byte) error {
	if len(data) != io.cfg.OutputSize {
		return fmt.Errorf("%w: %d octets of output, the connection has %d", ethernetip.ErrInvalidOption, len(data), io.cfg.OutputSize)
	}
	io.mu.Lock()
	copy(io.out, data)
	io.mu.Unlock()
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

// Done is closed when the connection ends: by Close, or by a timeout
// without Reconnect.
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

// Close stops the exchange and closes the connection with Forward_Close
// (bounded by ctx). It waits for a reopen attempt in progress within ctx
// and the scanner's WithCloseTimeout, whichever ends first: past that it
// abandons the application code the attempt runs (OnState, the logger, the
// client's code; see Scanner.Shutdown). Close
// is idempotent: of concurrent calls, one closes the connection and the
// others return nil.
func (io *IO) Close(ctx context.Context) error {
	wctx, cancel := context.WithTimeout(ctx, io.s.closeTimeout)
	defer cancel()
	_, err := io.close(ctx, wctx)
	return err
}

// close is Close with Forward_Close bounded by ctx and the wait for a
// reopen attempt bounded by wctx; it returns the number of goroutines it
// abandoned, which it counts in the scanner.
func (io *IO) close(ctx, wctx context.Context) (uint64, error) {
	if !io.finish(ethernetip.ErrClosed) {
		return 0, nil
	}
	if id := goid.ID(); id != 0 && id == io.reopenID.Load() {
		// Called from OnState on the reopen goroutine: it ends when
		// OnState returns.
		io.wg.Done(io.reopenW.Load())
	}
	// A reopen attempt in progress ends first; what it opened is closed
	// below, or by the attempt itself when it is abandoned.
	n := uint64(io.wg.Wait(wctx))
	io.s.abandoned.Add(n)
	io.mu.Lock()
	c, info, state := io.conn, io.info, io.state
	io.mu.Unlock()
	if c != nil {
		c.Close()
	}
	// Reported after the Forward_Close: when the state handler ends the
	// goroutine (runtime.Goexit), the target's connection is closed
	// anyway.
	defer io.setState(ethernetip.StateDisconnected, nil)
	// The target holds the connection when it was reported connected, or
	// when a reopen attempt opened it just before Close.
	if c == nil || (state != ethernetip.StateConnected && c.TimedOut()) {
		return n, nil
	}
	return n, io.s.c.ForwardClose(ctx, cip.ForwardClose{
		Triad: cip.Triad{Serial: info.Serial, VendorID: info.VendorID, OriginatorSerial: info.OriginatorSerial},
		Path:  info.Path,
	})
}
