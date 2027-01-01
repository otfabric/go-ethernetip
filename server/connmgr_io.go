// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/iohook"
)

// ioConn is a Class 0 or 1 connection the server is the target of: it
// consumes O->T (output data or heartbeats) and produces T->O, point to
// point itself or through a shared multicast production.
type ioConn struct {
	cm   *connectionManager
	info ethernetip.ConnectionInfo
	orig netip.Addr
	src  netip.Prefix // orig's source (connectionManager.full)
	peer Peer         // the peer whose Forward_Open opened it
	out  *Assembly    // the O->T point
	in   *Assembly    // the T->O point
	// consumer consumes O->T; for point-to-point T->O it produces too.
	consumer *implicit.Connection
	prod     *production // multicast T->O, shared
	listen   bool        // a listen-only connection

	mu     sync.Mutex
	closed bool
}

// production is a multicast T->O production shared by the connections of
// one T->O point.
type production struct {
	point  uint32
	class  uint8 // the transport class of the connections that share it
	toID   uint32
	group  netip.Addr
	port   uint16
	rpi    uint32
	conn   *implicit.Connection
	owners map[*ioConn]bool // connections that are not listen-only
	listen map[*ioConn]bool
}

func (c *ioConn) connInfo() ethernetip.ConnectionInfo { return c.info }
func (c *ioConn) originator() netip.Addr              { return c.orig }
func (c *ioConn) source() netip.Prefix                { return c.src }
func (c *ioConn) opener() Peer                        { return c.peer }

func (c *ioConn) shutdown(error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	consumer := c.consumer
	c.mu.Unlock()
	// A consumer that timed out stopped already; it ends once its
	// OnTimeout (cm.removeLater, which may be this call) returned. Closing
	// it from there would count that goroutine as abandoned.
	if consumer != nil && !consumer.TimedOut() {
		_ = consumer.Close()
	}
	c.releaseOutput()
	if c.in != nil {
		c.in.removeProducer(consumer)
	}
	if c.prod != nil {
		c.cm.leaveProduction(c)
	}
}

// releaseOutput frees the output assembly c owns, if any: another
// connection may own it next, and what c consumes later is not stored.
// It is called with cm.mu held when c leaves the registry (detach), so that
// a Forward_Open that no longer finds c finds its output free.
func (c *ioConn) releaseOutput() {
	// out is never nil: Forward_Open refuses a connection without one.
	c.out.mu.Lock()
	if c.out.owner == c {
		c.out.owner = nil
		c.out.run = false
	}
	c.out.mu.Unlock()
}

// formats returns the real-time formats the server uses for an O->T point
// of kind k and for T->O.
func (s *Server) formats(k AssemblyKind) (ot, to implicit.Format) {
	ot, to = implicit.FormatModeless, implicit.FormatModeless
	switch {
	case k == AssemblyInputOnly || k == AssemblyListenOnly:
		ot = implicit.FormatHeartbeat
	case s.opts.runIdleOT:
		ot = implicit.FormatHeader32
	}
	if s.opts.runIdleTO {
		to = implicit.FormatHeader32
	}
	return ot, to
}

func (cm *connectionManager) openIO(ctx context.Context, ex *exchange, r *Request, fo cip.ForwardOpen, parts openParts) (cip.ForwardOpenReply, []encap.Item, *failure) {
	var reply cip.ForwardOpenReply
	if parts.class != cip.ClassAssembly {
		return reply, nil, connFailure(cip.ConnStatusInvalidApplicationPath)
	}
	var cfgInst, otPoint, toPoint uint32
	switch len(parts.points) {
	case 3:
		cfgInst, otPoint, toPoint = parts.points[0], parts.points[1], parts.points[2]
	case 2:
		otPoint, toPoint = parts.points[0], parts.points[1]
	default:
		return reply, nil, connFailure(cip.ConnStatusInvalidApplicationPath)
	}
	asm := cm.s.assemblies
	out, in := asm.get(otPoint), asm.get(toPoint)
	if out == nil || (out.kind != AssemblyOutput && out.kind != AssemblyInputOnly && out.kind != AssemblyListenOnly) {
		return reply, nil, connFailure(cip.ConnStatusInvalidConsumingPath)
	}
	if in == nil || in.kind != AssemblyInput {
		return reply, nil, connFailure(cip.ConnStatusInvalidProducingPath)
	}
	var cfg *Assembly
	if cfgInst != 0 {
		cfg = asm.get(cfgInst)
	}
	if parts.hasData {
		if cfg == nil || cfg.kind != AssemblyConfig {
			return reply, nil, connFailure(cip.ConnStatusInvalidConfigurationAppPath)
		}
		if len(parts.config) != cfg.size {
			return reply, nil, connFailure(cip.ConnStatusInvalidConfigurationSize, saturate16(cfg.size/2))
		}
	}
	class := fo.Transport.Class()
	if t := fo.Transport.Trigger(); t != cip.TriggerCyclic && t != cip.TriggerChangeOfState {
		return reply, nil, connFailure(cip.ConnStatusTriggerNotSupported)
	}
	if fo.OTParams.Type != cip.ConnectionPointToPoint {
		return reply, nil, connFailure(cip.ConnStatusInvalidOTType)
	}
	if fo.TOParams.Type != cip.ConnectionPointToPoint && fo.TOParams.Type != cip.ConnectionMulticast {
		return reply, nil, connFailure(cip.ConnStatusInvalidTOType)
	}
	otFmt, toFmt := cm.s.formats(out.kind)
	if want := out.size + otFmt.Overhead(class); !sizeOK(fo.OTParams, want) {
		return reply, nil, connFailure(cip.ConnStatusInvalidOTSize, saturate16(want))
	}
	if want := in.size + toFmt.Overhead(class); !sizeOK(fo.TOParams, want) {
		return reply, nil, connFailure(cip.ConnStatusInvalidTOSize, saturate16(want))
	}
	listenOnly := out.kind == AssemblyListenOnly
	if listenOnly && fo.TOParams.Type != cip.ConnectionMulticast {
		return reply, nil, connFailure(cip.ConnStatusNonListenOnlyNotOpened)
	}
	orig := remoteIP(r.Remote)
	if !orig.IsValid() {
		return reply, nil, connFailure(cip.ConnStatusMiscellaneous)
	}
	// Where the originator wants its T->O datagrams: its address, at the
	// port of a Sockaddr Info T->O item, 2222 otherwise.
	toPort := uint16(encap.IOPort)
	if it, ok := encap.Find(ex.items, encap.ItemSockaddrTO); ok {
		if sa, err := encap.DecodeSockaddr(it.Data); err == nil && sa.Port != 0 {
			toPort = sa.Port
		}
	}
	cr := &ConnectionRequest{ForwardOpen: fo, Class: class, Ownership: OwnershipExclusive,
		Config: cfgInst, Consumed: otPoint, Produced: toPoint, Multicast: fo.TOParams.Type == cip.ConnectionMulticast,
		OTRPI: time.Duration(fo.OTRPI) * time.Microsecond, TORPI: time.Duration(fo.TORPI) * time.Microsecond}
	switch out.kind {
	case AssemblyInputOnly:
		cr.Ownership = OwnershipInputOnly
	case AssemblyListenOnly:
		cr.Ownership = OwnershipListenOnly
	default:
	}
	if parts.hasData {
		cr.ConfigData = parts.config
	}
	if f := cm.decideOpen(ctx, ex, r, cr); f != nil {
		return reply, nil, f
	}

	cm.mu.Lock()
	if _, dup := cm.conns[fo.Triad]; dup {
		cm.mu.Unlock()
		return reply, nil, connFailure(cip.ConnStatusInUse)
	}
	if cm.closed {
		cm.mu.Unlock()
		return reply, nil, connFailure(cip.ConnStatusMiscellaneous)
	}
	src := cm.s.source(r.Remote)
	if l := cm.full(src); l != 0 {
		cm.mu.Unlock()
		return reply, nil, limitFailure(l)
	}
	prod := cm.productions[toPoint]
	if fo.TOParams.Type == cip.ConnectionMulticast && prod != nil && prod.class != class {
		// Class 1 data starts with a sequence count that Class 0 data does
		// not have: one production cannot serve both.
		cm.mu.Unlock()
		return reply, nil, connFailure(cip.ConnStatusInconsistentProduceFormat)
	}
	if listenOnly && (prod == nil || len(prod.owners) == 0) {
		cm.mu.Unlock()
		return reply, nil, connFailure(cip.ConnStatusNonListenOnlyNotOpened)
	}
	c := &ioConn{cm: cm, orig: orig, src: src, peer: r.Peer, out: out, in: in, listen: listenOnly}
	if out.kind == AssemblyOutput {
		// The output is claimed in the same critical section as the check,
		// so that concurrent Forward_Opens cannot both own it.
		out.mu.Lock()
		owned := out.owner != nil
		if !owned {
			out.owner = c
		}
		out.mu.Unlock()
		if owned {
			cm.mu.Unlock()
			return reply, nil, connFailure(cip.ConnStatusOwnershipConflict)
		}
	}
	otID := cm.newID()
	toID := fo.TOConnID
	multicast := fo.TOParams.Type == cip.ConnectionMulticast
	toRPI := fo.TORPI
	var group netip.Addr
	if multicast {
		if prod == nil {
			prod = &production{point: toPoint, class: class, toID: cm.newID(), group: cm.s.multicastGroup(cm.nextGroup), port: toPort,
				rpi: fo.TORPI, owners: map[*ioConn]bool{}, listen: map[*ioConn]bool{}}
			cm.nextGroup++
			cm.productions[toPoint] = prod
		}
		if listenOnly {
			prod.listen[c] = true
		} else {
			prod.owners[c] = true
		}
		c.prod = prod
		toID, toRPI, group = prod.toID, prod.rpi, prod.group
	}
	c.info = ethernetip.ConnectionInfo{
		Class: class, OTConnID: otID, TOConnID: toID,
		Serial: fo.Serial, VendorID: fo.VendorID, OriginatorSerial: fo.OriginatorSerial,
		OTRPI: time.Duration(fo.OTRPI) * time.Microsecond, TORPI: time.Duration(toRPI) * time.Microsecond,
		Path: fo.Path,
	}
	cm.conns[fo.Triad] = c
	cm.mu.Unlock()

	if parts.hasData && !cm.writeConfig(c, cfg, parts.config) {
		cm.remove(c, errHandlerFailed)
		return reply, nil, &failure{status: statusHandlerFailed}
	}
	ep := cm.s.io
	timeout := cip.ConnectionTimeout(c.info.OTRPI, fo.TimeoutMultiplier)
	cfgIO := implicit.Config{
		Class:         class,
		ConsumedID:    otID,
		Timeout:       timeout,
		FirstTimeout:  max(timeout, 10*time.Second),
		ConsumeFormat: otFmt,
		ConsumeSize:   out.size,
		Source:        orig,
		OnTimeout:     func() { cm.removeLater(c, ethernetip.ErrTimeout) },
	}
	// The server's own code on the cyclic goroutines: it copies the data
	// and signals the assembly's delivery lane (OnWrite).
	iohook.SetConsumer(&cfgIO, func(data []byte, run bool) {
		if out.kind == AssemblyOutput {
			out.writeIO(c, data, run)
		}
	})
	if !multicast {
		cfgIO.ProducedID = toID
		cfgIO.Destination = netip.AddrPortFrom(orig, toPort)
		cfgIO.ProduceRPI = c.info.TORPI
		cfgIO.ProduceFormat = toFmt
		cfgIO.ProduceSize = in.size
		iohook.SetProducer(&cfgIO, func() ([]byte, bool) { return in.Data(), true })
	}
	consumer, err := ep.Open(cfgIO)
	if err == nil && multicast {
		err = cm.startProduction(prod, in, toFmt)
	}
	if err != nil {
		if consumer != nil {
			_ = consumer.Close()
		}
		cm.remove(c, err)
		if errors.Is(err, errProductionEnded) {
			// The connection was closed while it opened.
			return reply, nil, connFailure(cip.ConnStatusMiscellaneous)
		}
		return reply, nil, connFailure(cip.ConnStatusNoBufferMemory)
	}
	// The consumer is installed, and registered as a change-of-state
	// producer, in one critical section with the check: a shutdown either
	// ran before (and the consumer is closed here) or finds and removes it.
	c.mu.Lock()
	c.consumer = consumer
	closed := c.closed
	if !closed && !multicast && fo.Transport.Trigger() == cip.TriggerChangeOfState {
		in.addProducer(consumer)
	}
	c.mu.Unlock()
	if closed {
		_ = consumer.Close()
		return reply, nil, connFailure(cip.ConnStatusMiscellaneous)
	}
	cm.opened(r.Peer, c.info)

	var items []encap.Item
	if p := ep.LocalAddr().Port(); p != encap.IOPort {
		local := cm.s.localIP(ex.sess.local)
		items = append(items, encap.Item{Type: encap.ItemSockaddrOT, Data: encap.SockaddrOf(netip.AddrPortFrom(local, p)).Encode()})
	}
	if multicast {
		items = append(items, encap.Item{Type: encap.ItemSockaddrTO, Data: encap.SockaddrOf(netip.AddrPortFrom(group, prod.port)).Encode()})
	}
	return cip.ForwardOpenReply{
		OTConnID: otID, TOConnID: toID, Triad: fo.Triad,
		OTAPI: fo.OTRPI, TOAPI: toRPI,
	}, items, nil
}

// writeConfig writes the configuration data of the connection c, which is
// registered and owns its output, and reports whether OnWrite returned
// normally. When OnWrite ends the goroutine (runtime.Goexit), c is removed:
// it would otherwise hold its output and its place with nothing to time it
// out.
func (cm *connectionManager) writeConfig(c *ioConn, cfg *Assembly, data []byte) bool {
	exited := true
	defer func() {
		if exited {
			cm.remove(c, ethernetip.ErrCallbackExited)
		}
	}()
	ok := cfg.write(data)
	exited = false
	return ok
}

// sizeOK checks a requested connection size against the one the server
// needs: equal for fixed sizes, at least for variable sizes.
func sizeOK(p cip.NetworkParams, want int) bool {
	if p.Variable {
		return int(p.Size) >= want
	}
	return int(p.Size) == want
}

// errProductionEnded reports that a multicast production ended (its last
// connection closed) before it started.
var errProductionEnded = errors.New("production ended")

// errHandlerFailed ends a connection whose opening ran application code
// that did not return normally.
var errHandlerFailed = errors.New("application code did not return normally")

// startProduction starts the multicast production of prod unless it runs.
// The producer is installed under cm.mu only while prod is still the
// registered production of its point and has an owner: leaveProduction,
// which ends it, then finds and stops it; otherwise it is closed here.
func (cm *connectionManager) startProduction(prod *production, in *Assembly, f implicit.Format) error {
	cm.mu.Lock()
	running := prod.conn != nil
	cm.mu.Unlock()
	if running {
		return nil
	}
	cfgIO := implicit.Config{
		Class:         prod.class,
		ProducedID:    prod.toID,
		Destination:   netip.AddrPortFrom(prod.group, prod.port),
		ProduceRPI:    time.Duration(prod.rpi) * time.Microsecond,
		ProduceFormat: f,
		ProduceSize:   in.size,
	}
	iohook.SetProducer(&cfgIO, func() ([]byte, bool) { return in.Data(), true })
	pc, err := cm.s.io.Open(cfgIO)
	if err != nil {
		return err
	}
	cm.mu.Lock()
	live := cm.productions[prod.point] == prod && len(prod.owners) > 0
	if prod.conn != nil || !live {
		cm.mu.Unlock()
		_ = pc.Close()
		if !live {
			return errProductionEnded
		}
		return nil
	}
	prod.conn = pc
	// Under cm.mu: leaveProduction cannot run between the two.
	in.addProducer(pc)
	cm.mu.Unlock()
	return nil
}

// leaveProduction removes c from its multicast production; the last
// connection that is not listen-only takes the listen-only ones and the
// production with it.
func (cm *connectionManager) leaveProduction(c *ioConn) {
	cm.mu.Lock()
	p := c.prod
	delete(p.owners, c)
	delete(p.listen, c)
	var orphans []conn
	var stop *implicit.Connection
	if len(p.owners) == 0 {
		for l := range p.listen {
			orphans = append(orphans, l)
		}
		if len(p.listen) == 0 || len(orphans) > 0 {
			stop = p.conn
			p.conn = nil
			if cm.productions[p.point] == p {
				delete(cm.productions, p.point)
				delete(cm.ids, p.toID)
			}
		}
	}
	cm.mu.Unlock()
	if stop != nil {
		c.in.removeProducer(stop)
		_ = stop.Close()
	}
	// The orphans are reported by the report lane: their owner may end on
	// a goroutine of the server's (its watchdog) and this goroutine runs no
	// application code for them.
	for _, o := range orphans {
		cm.removeLater(o, ethernetip.ErrConnectionLost)
	}
}

// addProducer registers a connection that produces the assembly with a
// change-of-state trigger: SetData triggers it.
func (a *Assembly) addProducer(c *implicit.Connection) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.producers == nil {
		a.producers = map[*implicit.Connection]bool{}
	}
	a.producers[c] = true
}

func (a *Assembly) removeProducer(c *implicit.Connection) {
	if c == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.producers, c)
}
