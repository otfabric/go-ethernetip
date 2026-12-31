// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/iohook"
)

// Counters of the Connection Manager instance, attributes 1 to 8.
const (
	cntOpenRequests = iota
	cntOpenFormatRejects
	cntOpenResourceRejects
	cntOpenOtherRejects
	cntCloseRequests
	cntCloseFormatRejects
	cntCloseOtherRejects
	cntTimeouts
	numCounters
)

// connectionManager is the Connection Manager (class 0x06), instance 1,
// and the registry of the server's connections.
type connectionManager struct {
	*StandardObject
	s *Server

	mu          sync.Mutex
	conns       map[cip.Triad]conn
	explicit    map[uint32]*explicitConn // by O->T connection ID
	productions map[uint32]*production   // multicast productions, by T->O point
	ids         map[uint32]bool          // connection IDs in use
	counters    [numCounters]uint16
	nextGroup   uint32
	closed      bool // closeAll ran: no connection is added
	// shutdown is set when Server.Shutdown begins: the connections it
	// ends are reported by the report lane (removeAll).
	shutdown atomic.Bool
	// replaced is set once the application set its own handler of a
	// service the Connection Manager decides itself (HandleService).
	replaced [3]atomic.Bool
}

// conn is an open connection of the registry.
type conn interface {
	connInfo() ethernetip.ConnectionInfo
	originator() netip.Addr
	// source is the originator's source, whose share it counts in
	// (connectionManager.full).
	source() netip.Prefix
	// opener is the peer whose Forward_Open opened the connection.
	opener() Peer
	// shutdown stops the connection; the registry entry is removed by the
	// caller.
	shutdown(err error)
}

func newConnectionManager(s *Server) *connectionManager {
	cm := &connectionManager{
		StandardObject: NewObject(cip.ClassConnectionManager, 1),
		s:              s,
		conns:          map[cip.Triad]conn{},
		explicit:       map[uint32]*explicitConn{},
		productions:    map[uint32]*production{},
		ids:            map[uint32]bool{},
	}
	in := cm.AddInstance(1)
	for i := range numCounters {
		in.SetAttribute(uint16(i+1), Attribute{Get: func() []byte {
			cm.mu.Lock()
			defer cm.mu.Unlock()
			return cip.AppendUint16(nil, cm.counters[i])
		}, InGetAll: true})
	}
	cm.StandardObject.HandleService(cip.ServiceForwardOpen, cm.forwardOpen)
	cm.StandardObject.HandleService(cip.ServiceLargeForwardOpen, cm.forwardOpen)
	cm.StandardObject.HandleService(cip.ServiceForwardClose, cm.forwardClose)
	cm.StandardObject.HandleService(cip.ServiceUnconnectedSend, cm.unconnectedSend)
	return cm
}

// connectionServiceIndex numbers the services the Connection Manager
// decides itself (OpForwardOpen, OpForwardClose); -1 for another.
func connectionServiceIndex(svc cip.Service) int {
	switch svc {
	case cip.ServiceForwardOpen:
		return 0
	case cip.ServiceLargeForwardOpen:
		return 1
	case cip.ServiceForwardClose:
		return 2
	default:
		return -1
	}
}

// HandleService sets the handler of service s, as StandardObject's does. A
// handler of Forward_Open, Large_Forward_Open or Forward_Close replaces the
// Connection Manager's own: the Authorizer is then asked about its requests
// as OpRequest, since no connection is opened or closed by the server.
func (cm *connectionManager) HandleService(s cip.Service, f ServiceFunc) {
	if i := connectionServiceIndex(s); i >= 0 {
		cm.replaced[i].Store(true)
	}
	cm.StandardObject.HandleService(s, f)
}

// decides reports whether the Connection Manager decides the requests of
// service svc itself (with OpForwardOpen or OpForwardClose).
func (cm *connectionManager) decides(svc cip.Service) bool {
	i := connectionServiceIndex(svc)
	return i >= 0 && !cm.replaced[i].Load()
}

// closeID closes the connection with O->T connection ID id.
func (cm *connectionManager) closeID(id uint32) bool {
	cm.mu.Lock()
	var found conn
	for _, c := range cm.conns {
		if c.connInfo().OTConnID == id {
			found = c
			break
		}
	}
	cm.mu.Unlock()
	if found == nil {
		return false
	}
	cm.remove(found, ethernetip.ErrClosed)
	return true
}

// ioStats returns the counters of the I/O connection with O->T connection
// ID id.
func (cm *connectionManager) ioStats(id uint32) (implicit.Stats, bool) {
	cm.mu.Lock()
	var found *ioConn
	for _, c := range cm.conns {
		if ic, ok := c.(*ioConn); ok && ic.info.OTConnID == id {
			found = ic
			break
		}
	}
	cm.mu.Unlock()
	if found == nil {
		return implicit.Stats{}, false
	}
	found.mu.Lock()
	consumer := found.consumer
	found.mu.Unlock()
	if consumer == nil {
		return implicit.Stats{}, true
	}
	return consumer.Stats(), true
}

func (cm *connectionManager) count(i int) {
	cm.mu.Lock()
	cm.counters[i]++
	cm.mu.Unlock()
}

// newID returns an unused connection ID; cm.mu is held.
func (cm *connectionManager) newID() uint32 {
	for {
		var b [4]byte
		_, _ = rand.Read(b[:])
		id := binary.LittleEndian.Uint32(b[:])
		if id != 0 && !cm.ids[id] {
			cm.ids[id] = true
			return id
		}
	}
}

func (cm *connectionManager) list() []ethernetip.ConnectionInfo {
	cm.mu.Lock()
	out := make([]ethernetip.ConnectionInfo, 0, len(cm.conns))
	for _, c := range cm.conns {
		out = append(out, c.connInfo())
	}
	cm.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].OTConnID < out[j].OTConnID })
	return out
}

// closeAll closes every connection, and refuses those opened from now on.
// The I/O connections all stop before the first is waited for, within ctx:
// what one leaves behind in the endpoint costs the others nothing.
func (cm *connectionManager) closeAll(ctx context.Context, err error) {
	cm.mu.Lock()
	cm.closed = true
	all := make([]conn, 0, len(cm.conns))
	var ios []any
	for _, c := range cm.conns {
		all = append(all, c)
		if ic, ok := c.(*ioConn); ok {
			ic.mu.Lock()
			if ic.consumer != nil {
				ios = append(ios, ic.consumer)
			}
			ic.mu.Unlock()
		}
	}
	for _, p := range cm.productions {
		if p.conn != nil {
			ios = append(ios, p.conn)
		}
	}
	cm.mu.Unlock()
	iohook.CloseAll(ctx, ios)
	cm.removeAll(all, err)
}

// removeAll removes the connections cs. Once Shutdown began, their
// reports go to the report lane: Shutdown runs no application code on its
// caller's goroutine. When a hook called for one of them ends the
// goroutine (runtime.Goexit), the rest are removed before it ends.
func (cm *connectionManager) removeAll(cs []conn, err error) {
	i := 0
	defer func() {
		if i < len(cs) {
			// A hook ended the goroutine while cs[i] was removed.
			cm.removeAll(cs[i+1:], err)
		}
	}()
	for ; i < len(cs); i++ {
		if cm.shutdown.Load() {
			cm.removeLater(cs[i], err)
		} else {
			cm.remove(cs[i], err)
		}
	}
}

// remove closes c and removes it from the registry, once, and reports it
// on the calling goroutine.
func (cm *connectionManager) remove(c conn, err error) {
	if r, ok := cm.detach(c, err); ok {
		cm.reportClosed(r, true)
	}
}

// removeLater is remove for the server's own goroutines that detect a
// timeout (a Class 3 inactivity timer, an I/O connection's watchdog): the
// report goes to the report lane, so that no application code runs on
// them and a consumer that blocks holds one goroutine of the lane, not one
// per connection that ends.
func (cm *connectionManager) removeLater(c conn, err error) {
	if r, ok := cm.detach(c, err); ok {
		cm.s.reports.push(r)
	}
}

// detach closes c and removes it from the registry, once; it returns the
// report to make, and false when c was not registered.
func (cm *connectionManager) detach(c conn, err error) (closedReport, bool) {
	info := c.connInfo()
	triad := cip.Triad{Serial: info.Serial, VendorID: info.VendorID, OriginatorSerial: info.OriginatorSerial}
	cm.mu.Lock()
	if cm.conns[triad] != c {
		cm.mu.Unlock()
		return closedReport{}, false
	}
	delete(cm.conns, triad)
	if ec, ok := c.(*explicitConn); ok {
		delete(cm.explicit, ec.info.OTConnID)
	}
	delete(cm.ids, info.OTConnID)
	if ic, ok := c.(*ioConn); ok {
		// Freed with the registry entry: a Forward_Open that no longer
		// finds c finds its output free.
		ic.releaseOutput()
	}
	cm.mu.Unlock()
	c.shutdown(err)
	if errors.Is(err, ethernetip.ErrTimeout) {
		cm.count(cntTimeouts)
	}
	var remote net.Addr
	if a := c.originator(); a.IsValid() {
		remote = &net.IPAddr{IP: a.AsSlice()}
	}
	return closedReport{peer: c.opener(), remote: remote, info: info, err: err}, true
}

// reportClosed reports the connection that ended: log, security event
// (when event is set; the report lane's go to Server.connEvents),
// ServerMetrics.OnConnectionClosed.
func (cm *connectionManager) reportClosed(r closedReport, event bool) {
	info := r.info
	cm.s.log.Info("connection closed", "ot", info.OTConnID, "to", info.TOConnID, "class", info.Class, "error", r.err)
	if event {
		cm.s.observe(r.event())
	}
	if m := cm.s.sm; m != nil {
		cm.s.call("ServerMetrics.OnConnectionClosed", func() { m.OnConnectionClosed(r.remote, info, r.err) })
	}
}

// sessionClosed closes the Class 3 connections of a session. Their reports
// go to the report lane: the session goroutine has given its TCP place
// back, so a consumer that blocks holds the lane, not one goroutine per
// TCP connection that ends.
func (cm *connectionManager) sessionClosed(ss *session) {
	cm.mu.Lock()
	var mine []conn
	for _, ec := range cm.explicit {
		if ec.sess == ss {
			mine = append(mine, ec)
		}
	}
	cm.mu.Unlock()
	for _, c := range mine {
		cm.removeLater(c, ethernetip.ErrConnectionLost)
	}
}

// explicitConn returns the Class 3 connection with O->T ID id opened on
// session ss.
func (cm *connectionManager) explicitConn(id uint32, ss *session) *explicitConn {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	ec := cm.explicit[id]
	if ec == nil || ec.sess != ss {
		return nil
	}
	return ec
}

// failure is a refused Forward_Open or Forward_Close.
type failure struct {
	status   cip.GeneralStatus
	extended []uint16
	// err is the reason, for the security events; limit the limit reached,
	// if one was.
	err   error
	limit Limit
}

// refused is the failure of a Forward_Open or Forward_Close the Authorizer
// refused with err.
func refused(err error) *failure {
	st, ext := refusalStatus(err)
	return &failure{status: st, extended: ext, err: err}
}

// limitFailure is the failure of a Forward_Open beyond limit l.
func limitFailure(l Limit) *failure {
	f := connFailure(cip.ConnStatusOutOfConnections)
	f.err, f.limit = ethernetip.ErrBusy, l
	return f
}

func connFailure(ext cip.ConnectionStatus, more ...uint16) *failure {
	return &failure{status: cip.StatusConnectionFailure, extended: append([]uint16{uint16(ext)}, more...)}
}

func (f *failure) response(t cip.Triad) cip.Response {
	return cip.Response{Status: f.status, Extended: f.extended, Data: cip.ConnectionFailure{Triad: t}.Encode()}
}

func (cm *connectionManager) forwardOpen(ctx context.Context, r *Request) cip.Response {
	if r.Instance != 1 {
		return cip.Response{Status: cip.StatusServiceNotSupported}
	}
	cm.count(cntOpenRequests)
	fo, err := cip.DecodeForwardOpen(r.Data, r.Service == cip.ServiceLargeForwardOpen)
	if err != nil {
		cm.count(cntOpenFormatRejects)
		if errors.Is(err, cip.ErrTruncated) {
			return cip.Response{Status: cip.StatusNotEnoughData}
		}
		return connFailure(cip.ConnStatusInvalidSegment).response(fo.Triad)
	}
	ex := exchangeOf(ctx)
	if ex == nil {
		return cip.Response{Status: cip.StatusDeviceStateConflict}
	}
	reply, items, f := cm.open(ctx, ex, r, fo)
	if f != nil {
		cm.refusedOpen(ctx, r, fo, f)
	}
	if f != nil && f.status != cip.StatusConnectionFailure && f.err == nil {
		// The configuration data's OnWrite did not return normally.
		cm.count(cntOpenOtherRejects)
		return cip.Response{Status: f.status}
	}
	if f != nil {
		var ext uint16
		if len(f.extended) > 0 {
			ext = f.extended[0]
		}
		switch {
		case f.status != cip.StatusConnectionFailure:
			cm.count(cntOpenOtherRejects)
		case ext == uint16(cip.ConnStatusOutOfConnections), ext == uint16(cip.ConnStatusTargetOutOfConnections):
			cm.count(cntOpenResourceRejects)
		case ext == uint16(cip.ConnStatusInvalidSegment), ext == uint16(cip.ConnStatusInvalidNetworkParameter):
			cm.count(cntOpenFormatRejects)
		default:
			cm.count(cntOpenOtherRejects)
		}
		cm.s.log.Info("Forward_Open refused", "remote", addrString(r.Remote), "status", f.status.String(), "extended", cip.ConnectionStatus(ext).String())
		return f.response(fo.Triad)
	}
	ex.addItems = append(ex.addItems, items...)
	b, err := reply.Encode()
	if err != nil {
		return cip.Response{Status: cip.StatusReplyDataTooLarge}
	}
	return cip.Response{Data: b}
}

// refusedOpen reports a refused Forward_Open.
func (cm *connectionManager) refusedOpen(ctx context.Context, r *Request, fo cip.ForwardOpen, f *failure) {
	if cm.s.opts.events == nil {
		return
	}
	info := ethernetip.ConnectionInfo{Class: fo.Transport.Class(), Serial: fo.Serial, VendorID: fo.VendorID, OriginatorSerial: fo.OriginatorSerial,
		OTRPI: time.Duration(fo.OTRPI) * time.Microsecond, TORPI: time.Duration(fo.TORPI) * time.Microsecond, Path: copyPath(fo.Path)}
	base := SecurityEvent{Service: r.Service, Class: cip.ClassConnectionManager, Instance: 1, Connection: info}
	if f.limit != 0 {
		e := base
		e.Kind, e.Limit, e.Err = EventLimit, f.limit, f.err
		cm.s.observeCtx(ctx, e)
	}
	e := base
	e.Kind, e.Status, e.Extended, e.Err = EventForwardOpenRefused, f.status, append([]uint16(nil), f.extended...), f.err
	if e.Err == nil {
		e.Err = fmt.Errorf("%w: Forward_Open refused with %s", ethernetip.ErrConnectFailed, f.status)
	}
	cm.s.observeCtx(ctx, e)
}

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}

func remoteIP(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.TCPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	case *net.UDPAddr:
		ip, _ := netip.AddrFromSlice(v.IP)
		return ip.Unmap()
	}
	return netip.Addr{}
}

// localPath removes the route prefix that addresses this server: port 1
// with the server's slot. Any other port segment cannot be routed.
func (cm *connectionManager) localPath(p cip.Path) (cip.Path, *failure) {
	for len(p) > 0 {
		ps, ok := p[0].(cip.PortSegment)
		if !ok {
			break
		}
		if ps.Port != 1 || len(ps.Link) != 1 || int(ps.Link[0]) != cm.s.opts.slot {
			return nil, connFailure(cip.ConnStatusPortNotAvailable)
		}
		p = p[1:]
	}
	return p, nil
}

// openParts is a connection path taken apart.
type openParts struct {
	class   cip.Class
	points  []uint32
	kinds   []cip.LogicalType // of points
	config  []byte
	hasData bool
}

// router tells whether the path is that of the Message Router's instance, @2/1, or the same
// with the connection point 1 after it, which a recorded originator sends and a Logix
// controller accepts (testdata/captures, logix-discovery). Another point has no source.
func (op openParts) router() bool {
	if op.class != cip.ClassMessageRouter || op.hasData || len(op.points) == 0 || op.points[0] != 1 {
		return false
	}
	return len(op.points) == 1 ||
		len(op.points) == 2 && op.points[1] == 1 && op.kinds[0] == cip.LogicalInstance && op.kinds[1] == cip.LogicalConnectionPoint
}

func (cm *connectionManager) parsePath(p cip.Path) (openParts, *failure) {
	var op openParts
	id := cm.s.identity.get()
	gotClass := false
	for _, seg := range p {
		switch s := seg.(type) {
		case cip.KeySegment:
			if s.VendorID != 0 && s.VendorID != id.VendorID || s.ProductCode != 0 && s.ProductCode != id.ProductCode {
				return op, connFailure(cip.ConnStatusVendorMismatch)
			}
			if s.DeviceType != 0 && s.DeviceType != uint16(id.DeviceType) {
				return op, connFailure(cip.ConnStatusDeviceTypeMismatch)
			}
			if s.Major != 0 {
				ok := s.Major == id.Revision.Major && (s.Minor == 0 || s.Minor == id.Revision.Minor || s.Compatible && s.Minor <= id.Revision.Minor)
				if !ok {
					return op, connFailure(cip.ConnStatusRevisionMismatch)
				}
			}
		case cip.NetworkSegment:
			// Production inhibit time and the like: the server produces at
			// the RPI, which satisfies any inhibit time below it.
		case cip.DataSegment:
			op.config, op.hasData = s.Data, true
		case cip.LogicalSegment:
			switch s.Type {
			case cip.LogicalClass:
				if gotClass {
					return op, connFailure(cip.ConnStatusInvalidSegment)
				}
				if s.Value > math.MaxUint16 {
					// A class beyond the 16-bit codes is not one of ours;
					// truncating it would address another class.
					return op, connFailure(cip.ConnStatusInvalidSegment)
				}
				op.class, gotClass = cip.Class(s.Value), true
			case cip.LogicalInstance, cip.LogicalConnectionPoint:
				if !gotClass {
					return op, connFailure(cip.ConnStatusInvalidSegment)
				}
				op.points, op.kinds = append(op.points, s.Value), append(op.kinds, s.Type)
			default:
				return op, connFailure(cip.ConnStatusInvalidSegment)
			}
		default:
			return op, connFailure(cip.ConnStatusInvalidSegment)
		}
	}
	if !gotClass {
		return op, connFailure(cip.ConnStatusInvalidSegment)
	}
	return op, nil
}

func (cm *connectionManager) open(ctx context.Context, ex *exchange, r *Request, fo cip.ForwardOpen) (cip.ForwardOpenReply, []encap.Item, *failure) {
	var reply cip.ForwardOpenReply
	if fo.TimeoutMultiplier > 7 {
		return reply, nil, connFailure(cip.ConnStatusTimeoutMultiplierNotAcceptable)
	}
	// The connection limits are checked where the connection is added,
	// under the lock: an earlier check would race with Forward_Opens on
	// other sessions anyway.
	cm.mu.Lock()
	_, dup := cm.conns[fo.Triad]
	cm.mu.Unlock()
	if dup {
		return reply, nil, connFailure(cip.ConnStatusInUse)
	}
	path, f := cm.localPath(fo.Path)
	if f != nil {
		return reply, nil, f
	}
	parts, f := cm.parsePath(path)
	if f != nil {
		return reply, nil, f
	}
	for _, rpi := range []uint32{fo.OTRPI, fo.TORPI} {
		d := time.Duration(rpi) * time.Microsecond
		if d < cm.s.opts.minRPI || d > cm.s.opts.maxRPI {
			return reply, nil, connFailure(cip.ConnStatusRPINotAcceptable)
		}
	}
	switch fo.Transport.Class() {
	case 3:
		return cm.openExplicit(ctx, ex, r, fo, parts)
	case 0, 1:
		return cm.openIO(ctx, ex, r, fo, parts)
	default:
		return reply, nil, connFailure(cip.ConnStatusTransportClassNotSupported)
	}
}

// The smallest Class 3 connection sizes: the sequence count and a request
// of a service and its path size (O->T), or a reply header (T->O).
const (
	minClass3OT = 2 + 2
	minClass3TO = 2 + 4
)

// full returns the connection limit that leaves no room for another
// connection from the source src (sourceOf: an IPv4 address or the /64 of
// an IPv6 address; the originators without an address share one), 0 when
// there is room. cm.mu is held.
func (cm *connectionManager) full(src netip.Prefix) Limit {
	if len(cm.conns) >= cm.s.opts.maxConnections {
		return LimitConnections
	}
	n := 0
	for _, c := range cm.conns {
		if c.source() == src {
			n++
		}
	}
	if n >= cm.s.shares.cip {
		return LimitConnectionsPerOriginator
	}
	return 0
}

// decideOpen asks the Authorizer about a Forward_Open the Connection
// Manager is about to open as cr.
func (cm *connectionManager) decideOpen(ctx context.Context, ex *exchange, r *Request, cr *ConnectionRequest) *failure {
	if cm.s.opts.authorizer == nil {
		return nil
	}
	cr.ForwardOpen.Path = copyPath(cr.ForwardOpen.Path)
	cr.ConfigData = clone(cr.ConfigData)
	op := Operation{Kind: OpForwardOpen, Peer: r.Peer, Command: encap.CommandSendRRData, Packet: ex.packet,
		Request: cip.Request{Service: r.Service, Path: copyPath(r.Path), Data: clone(r.Data)},
		Class:   cip.ClassConnectionManager, Instance: r.Instance, Connected: r.Connected, ConnID: ex.connID, Open: cr}
	if ex.connID != 0 {
		op.Command = encap.CommandSendUnitData
	}
	if via, ok := ctx.Value(viaKey{}).([]cip.Service); ok {
		op.Via = append([]cip.Service(nil), via...)
	}
	if err := cm.s.authorize(ctx, &op); err != nil {
		return refused(err)
	}
	return nil
}

// explicitConn is a Class 3 connection: requests in SendUnitData on the
// session that opened it, with duplicate detection by sequence count and an
// inactivity timeout.
type explicitConn struct {
	cm      *connectionManager
	info    ethernetip.ConnectionInfo
	sess    *session
	orig    netip.Addr
	src     netip.Prefix
	peer    Peer
	timeout time.Duration
	toSize  int // the T->O connection size

	mu        sync.Mutex
	timer     *time.Timer
	last      time.Time // the last request, or the opening
	have      bool
	lastSeq   uint16
	lastReply []byte
	closed    bool
}

func (cm *connectionManager) openExplicit(ctx context.Context, ex *exchange, r *Request, fo cip.ForwardOpen, parts openParts) (cip.ForwardOpenReply, []encap.Item, *failure) {
	remote := r.Remote
	if !parts.router() {
		return cip.ForwardOpenReply{}, nil, connFailure(cip.ConnStatusInvalidSegment)
	}
	if fo.OTParams.Type != cip.ConnectionPointToPoint || fo.TOParams.Type != cip.ConnectionPointToPoint {
		return cip.ForwardOpenReply{}, nil, connFailure(cip.ConnStatusInvalidNetworkParameter)
	}
	if fo.Transport.Trigger() != cip.TriggerApplication && fo.Transport.Trigger() != cip.TriggerCyclic {
		return cip.ForwardOpenReply{}, nil, connFailure(cip.ConnStatusTriggerNotSupported)
	}
	// Each Class 3 message carries the 16-bit sequence count: a connection
	// smaller than that plus the smallest request (service and path size)
	// or the smallest reply (its four-octet header) cannot carry one. The
	// additional status of 0x0127 and 0x0128 is the largest size accepted
	// (IEC 61158-6-2:2019 Table 186): any the service's size field holds.
	largest := uint16(0x1FF)
	if fo.Large {
		largest = 0xFFFF
	}
	if int(fo.OTParams.Size) < minClass3OT {
		return cip.ForwardOpenReply{}, nil, connFailure(cip.ConnStatusInvalidOTSize, largest)
	}
	if int(fo.TOParams.Size) < minClass3TO {
		return cip.ForwardOpenReply{}, nil, connFailure(cip.ConnStatusInvalidTOSize, largest)
	}
	if ex.sess == nil {
		return cip.ForwardOpenReply{}, nil, connFailure(cip.ConnStatusMiscellaneous)
	}
	if f := cm.decideOpen(ctx, ex, r, &ConnectionRequest{ForwardOpen: fo, Class: 3, Ownership: OwnershipExplicit,
		OTRPI: time.Duration(fo.OTRPI) * time.Microsecond, TORPI: time.Duration(fo.TORPI) * time.Microsecond}); f != nil {
		return cip.ForwardOpenReply{}, nil, f
	}
	ec := &explicitConn{
		cm:      cm,
		sess:    ex.sess,
		peer:    r.Peer,
		orig:    remoteIP(remote),
		src:     cm.s.source(remote),
		timeout: cip.ConnectionTimeout(time.Duration(fo.OTRPI)*time.Microsecond, fo.TimeoutMultiplier),
		toSize:  int(fo.TOParams.Size),
	}
	cm.mu.Lock()
	if _, dup := cm.conns[fo.Triad]; dup {
		cm.mu.Unlock()
		return cip.ForwardOpenReply{}, nil, connFailure(cip.ConnStatusInUse)
	}
	if cm.closed {
		cm.mu.Unlock()
		return cip.ForwardOpenReply{}, nil, connFailure(cip.ConnStatusMiscellaneous)
	}
	// The session may have ended while the Forward_Open was decided: its
	// context is canceled before sessionClosed takes cm.mu, so a connection
	// committed after that would outlive its session until its timer.
	if ex.sess.ctx.Err() != nil {
		cm.mu.Unlock()
		f := connFailure(cip.ConnStatusMiscellaneous)
		f.err = ethernetip.ErrConnectionLost
		return cip.ForwardOpenReply{}, nil, f
	}
	if l := cm.full(ec.src); l != 0 {
		cm.mu.Unlock()
		return cip.ForwardOpenReply{}, nil, limitFailure(l)
	}
	ot := cm.newID()
	ec.info = ethernetip.ConnectionInfo{
		Class: 3, OTConnID: ot, TOConnID: fo.TOConnID,
		Serial: fo.Serial, VendorID: fo.VendorID, OriginatorSerial: fo.OriginatorSerial,
		OTRPI: time.Duration(fo.OTRPI) * time.Microsecond, TORPI: time.Duration(fo.TORPI) * time.Microsecond,
		Path: fo.Path,
	}
	// The inactivity timer exists before the connection is published: a
	// shutdown (Forward_Close, the session or the server closing) always
	// finds it to stop.
	ec.last = time.Now()
	ec.timer = time.AfterFunc(ec.timeout, func() { cm.timedOut(ec) })
	cm.conns[fo.Triad] = ec
	cm.explicit[ot] = ec
	cm.mu.Unlock()
	cm.opened(r.Peer, ec.info)
	return cip.ForwardOpenReply{
		OTConnID: ot, TOConnID: fo.TOConnID, Triad: fo.Triad,
		OTAPI: fo.OTRPI, TOAPI: fo.TORPI,
	}, nil, nil
}

// timedOut removes ec, whose inactivity timer fired, unless the server is
// closing: closeAll then removes it. The timer's goroutine runs no
// application code: the timeout is reported by the report lane.
func (cm *connectionManager) timedOut(ec *explicitConn) {
	cm.mu.Lock()
	closed := cm.closed
	cm.mu.Unlock()
	if closed {
		return
	}
	// A request may have come in since the timer fired, or while the
	// process stood still: the connection goes on.
	ec.mu.Lock()
	left := ec.timeout - time.Since(ec.last)
	if left > 0 && !ec.closed {
		ec.timer.Reset(left)
	}
	ec.mu.Unlock()
	if left > 0 {
		return
	}
	cm.removeLater(ec, ethernetip.ErrTimeout)
}

func (cm *connectionManager) opened(p Peer, info ethernetip.ConnectionInfo) {
	remote := p.Remote
	cm.s.log.Info("connection opened", "remote", addrString(remote), "class", info.Class, "ot", info.OTConnID, "to", info.TOConnID)
	cm.s.observe(SecurityEvent{Kind: EventCIPConnectionOpened, Peer: p, Connection: info})
	if m := cm.s.sm; m != nil {
		cm.s.call("ServerMetrics.OnConnectionOpened", func() { m.OnConnectionOpened(remote, info) })
	}
}

func (ec *explicitConn) connInfo() ethernetip.ConnectionInfo { return ec.info }
func (ec *explicitConn) originator() netip.Addr              { return ec.orig }
func (ec *explicitConn) source() netip.Prefix                { return ec.src }
func (ec *explicitConn) opener() Peer                        { return ec.peer }

func (ec *explicitConn) shutdown(error) {
	ec.mu.Lock()
	defer ec.mu.Unlock()
	ec.closed = true
	if ec.timer != nil {
		ec.timer.Stop()
	}
}

// request handles a request with sequence count seq: a new one is
// handled by handle, a repeat of the last one is answered with the last
// reply. It returns false when there is nothing to answer, also when the
// connection closed while handle ran.
func (ec *explicitConn) request(seq uint16, handle func() []byte) ([]byte, bool) {
	ec.mu.Lock()
	if ec.closed {
		ec.mu.Unlock()
		return nil, false
	}
	ec.last = time.Now()
	ec.timer.Reset(ec.timeout)
	if ec.have && seq == ec.lastSeq {
		r := ec.lastReply
		ec.mu.Unlock()
		return r, r != nil
	}
	ec.mu.Unlock()
	r := handle()
	ec.mu.Lock()
	defer ec.mu.Unlock()
	if ec.closed {
		// The connection timed out or was closed while the handler ran:
		// its reply is not sent on it.
		return nil, false
	}
	ec.have, ec.lastSeq, ec.lastReply = true, seq, r
	return r, r != nil
}

func (cm *connectionManager) forwardClose(ctx context.Context, r *Request) cip.Response {
	if r.Instance != 1 {
		return cip.Response{Status: cip.StatusServiceNotSupported}
	}
	cm.count(cntCloseRequests)
	fc, err := cip.DecodeForwardClose(r.Data)
	if err != nil {
		cm.count(cntCloseFormatRejects)
		if errors.Is(err, cip.ErrTruncated) {
			return cip.Response{Status: cip.StatusNotEnoughData}
		}
		return connFailure(cip.ConnStatusForwardClosePathError).response(fc.Triad)
	}
	cm.mu.Lock()
	c := cm.conns[fc.Triad]
	cm.mu.Unlock()
	if c == nil || (c.originator().IsValid() && remoteIP(r.Remote).IsValid() && c.originator() != remoteIP(r.Remote)) {
		cm.count(cntCloseOtherRejects)
		return connFailure(cip.ConnStatusNotFound).response(fc.Triad)
	}
	if cm.s.opts.authorizer != nil {
		op := Operation{Kind: OpForwardClose, Peer: r.Peer, Command: encap.CommandSendRRData,
			Request: cip.Request{Service: r.Service, Path: copyPath(r.Path), Data: clone(r.Data)},
			Class:   cip.ClassConnectionManager, Instance: r.Instance, Connected: r.Connected, Connection: c.connInfo()}
		op.Connection.Path = copyPath(op.Connection.Path)
		if ex := exchangeOf(ctx); ex != nil {
			op.Packet = ex.packet
			if ex.connID != 0 {
				op.Command, op.ConnID = encap.CommandSendUnitData, ex.connID
			}
		}
		if via, ok := ctx.Value(viaKey{}).([]cip.Service); ok {
			op.Via = append([]cip.Service(nil), via...)
		}
		if err := cm.s.authorize(ctx, &op); err != nil {
			cm.count(cntCloseOtherRejects)
			return refused(err).response(fc.Triad)
		}
	}
	cm.remove(c, nil)
	b, _ := cip.ForwardCloseReply{Triad: fc.Triad}.Encode()
	return cip.Response{Data: b}
}

func (cm *connectionManager) unconnectedSend(ctx context.Context, r *Request) cip.Response {
	if r.Instance != 1 {
		return cip.Response{Status: cip.StatusServiceNotSupported}
	}
	us, err := cip.DecodeUnconnectedSend(r.Data)
	if err != nil {
		if errors.Is(err, cip.ErrTruncated) {
			return cip.Response{Status: cip.StatusNotEnoughData}
		}
		return cip.Response{Status: cip.StatusConnectionFailure, Extended: []uint16{uint16(cip.ConnStatusUnconnectedParameterError)}}
	}
	route, f := cm.localPath(us.Route)
	if f != nil || len(route) != 0 {
		// The remaining path size, in words (a USINT; Words fails, giving
		// 0, for a route that does not fit one).
		words, _ := us.Route.Words()
		return cip.Response{Status: cip.StatusConnectionFailure, Extended: []uint16{uint16(cip.ConnStatusPortNotAvailable)}, Data: []byte{saturate8(words), 0}}
	}
	if c, _ := us.Request.Path.Class(); us.Request.Service == cip.ServiceUnconnectedSend && c == cip.ClassConnectionManager {
		return cip.Response{Status: cip.StatusConnectionFailure, Extended: []uint16{uint16(cip.ConnStatusUnconnectedParameterError)}}
	}
	// The reply of an Unconnected_Send is the embedded request's reply,
	// with its service.
	resp := cm.s.route(cm.s.withVia(ctx, cip.ServiceUnconnectedSend), us.Request, r.Remote, r.Connected)
	resp.Service = us.Request.Service
	return resp
}
