// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// session is one TCP connection of an originator, with its registered
// session handle. Its goroutine reads the packets and handles them in
// order.
type session struct {
	s      *Server
	conn   net.Conn
	remote net.Addr
	local  net.Addr

	// src is the source of remote (sourceOf), whose shares it counts in.
	src netip.Prefix

	// id numbers the connection (Peer.Conn); tls is its TLS state, nil
	// without TLS, set before it is served.
	id  uint64
	tls *tls.ConnectionState
	// ctx is canceled when the session ends or the server closes: the
	// context of its requests and decisions.
	ctx    context.Context
	cancel context.CancelFunc

	handle uint32 // owned by the session goroutine; 0 until registered
	// packets counts the packets read (Operation.Packet); owned by the
	// session goroutine.
	packets uint64
	// w is the session goroutine's worker in s.wg: the application code
	// it runs is accounted there (callIn), and ctx carries it. A goroutine
	// that takes over from one ended by runtime.Goexit keeps it.
	w *workers.Worker
	// byApp is set when the application ended the connection
	// (Server.Disconnect): its end is reported without an error.
	byApp atomic.Bool
	// ext is set for a connection of an application's listener
	// (UseListeners): its methods are the application's code (connCall).
	// The session goroutine is the only one that reads and writes it.
	ext bool

	once       sync.Once
	connClosed sync.Once // closeConn
}

// peer returns the session's peer; on the session goroutine.
func (ss *session) peer() Peer {
	return Peer{Conn: ss.id, Remote: ss.remote, Session: ss.handle, TLS: ss.tls}
}

// exchange is what a request handler needs of the encapsulation that
// carried its request: the CPF items besides the message, and the items to
// add to the reply. It travels in the context.
type exchange struct {
	sess     *session
	items    []encap.Item
	addItems []encap.Item
	// maxReply is the reply data a Class 3 connection carries: its T->O
	// size less the sequence count and the reply header; 0 off a
	// connection.
	maxReply int
	// packet is the number of the packet on its connection; connID the
	// O->T connection ID of a Class 3 request, 0 for SendRRData.
	packet uint64
	connID uint32
	// noReply is set by DropReply.
	noReply atomic.Bool
}

type exchangeKey struct{}

func exchangeOf(ctx context.Context) *exchange {
	e, _ := ctx.Value(exchangeKey{}).(*exchange)
	return e
}

// serveConn serves c on the goroutine of the worker w; ext is set for a
// connection of an application's listener.
func (s *Server) serveConn(c net.Conn, w *workers.Worker, ext bool) {
	ss := &session{s: s, conn: c, id: s.connSeq.Add(1), w: w, ext: ext}
	ss.ctx, ss.cancel = context.WithCancel(workers.With(s.ctx, w))
	// Until the session is served, this goroutine releases it: on every
	// return and when application code ends it (runtime.Goexit).
	served := false
	defer func() {
		if !served {
			ss.close()
			s.wg.Done(ss.w)
		}
	}()
	addrs := func() { ss.remote, ss.local = c.RemoteAddr(), c.LocalAddr() }
	if ext {
		addrs = func() { ss.remote, ss.local = ownAddr(c.RemoteAddr()), ownAddr(c.LocalAddr()) }
	}
	if !ss.connCall("RemoteAddr", addrs) {
		return
	}
	// The connection takes a place, of the server's and of its source's,
	// before the TLS handshake, the Authorizer and RegisterSession.
	ss.src = s.source(ss.remote)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if l := s.takeTCPLocked(ss.src); l != 0 {
		s.mu.Unlock()
		s.refuseOverLimit(ss, l)
		return
	}
	s.conns[ss] = true
	s.mu.Unlock()
	if m := s.opts.metrics; m != nil {
		ss.call("Metrics.OnConnect", func() { m.OnConnect(ss.remote) })
	}
	if tc, ok := c.(*tls.Conn); ok {
		ss.connCall("SetDeadline", func() { _ = tc.SetDeadline(time.Now().Add(10 * time.Second)) })
		if err := ss.handshake(tc); err != nil {
			s.log.Warn("TLS handshake failed", "remote", ss.remote.String(), "error", err)
			// The connection's slot is released with it.
			ss.close()
			ss.reportEnd(EventHandshakeFailed, Peer{Conn: ss.id, Remote: ss.remote}, err)
			return
		}
		ss.connCall("SetDeadline", func() { _ = tc.SetDeadline(time.Time{}) })
		st := tc.ConnectionState()
		ss.tls = &st
	}
	if err := s.authorize(ss.ctx, &Operation{Kind: OpConnection, Peer: ss.peer()}); err != nil {
		ss.close()
		ss.reportEnd(EventConnectionRefused, ss.peer(), err)
		return
	}
	ss.observe(SecurityEvent{Kind: EventConnectionOpened, Peer: ss.peer()})
	s.log.Debug("connection accepted", "remote", ss.remote.String())
	served = true
	ss.run()
}

// TCP limits whose refusals are counted and reported together
// (refuseOverLimit), as indexes of s.limitRefused and s.limitRemote.
const (
	tcpLimitTotal  = iota // LimitTCPConnections
	tcpLimitSource        // LimitTCPConnectionsPerSource
	tcpLimits
)

// tcpLimitOf returns the index of l, LimitTCPConnections or
// LimitTCPConnectionsPerSource.
func tcpLimitOf(l Limit) int {
	if l == LimitTCPConnectionsPerSource {
		return tcpLimitSource
	}
	return tcpLimitTotal
}

// refuseOverLimit refuses ss, a TCP connection over l
// (LimitTCPConnections or LimitTCPConnectionsPerSource), and reports the
// connections refused so far (s.limitRefused) on its goroutine, a worker of
// s.wg: Close waits for a report in progress within its bound and counts it
// as abandoned past it. At most one goroutine reports at a time, for both
// limits, holding s.limitReporting until it returns; those refused
// meanwhile only raise the count of their limit, which its next report
// carries, and end at once. Nothing is reported once the server is
// closing.
func (s *Server) refuseOverLimit(ss *session, l Limit) {
	// Counted and closed before it is reported.
	i := tcpLimitOf(l)
	s.limitRemote[i].Store(&ss.remote)
	s.limitRefused[i].Add(1)
	ss.close()
	for s.limitReporting.CompareAndSwap(false, true) {
		s.reportLimit(ss.w)
		if s.limitRefused[tcpLimitTotal].Load()+s.limitRefused[tcpLimitSource].Load() == 0 || s.ctx.Err() != nil {
			return
		}
	}
}

// reportLimit reports the refusals counted so far, for each limit as one
// log line and one EventLimit and EventConnectionRefused carrying their
// number, on the goroutine of the worker w, and releases s.limitReporting,
// also when application code ends the goroutine (runtime.Goexit).
func (s *Server) reportLimit(w *workers.Worker) {
	defer s.limitReporting.Store(false)
	for i := range tcpLimits {
		if n := s.limitRefused[i].Swap(0); n > 0 && s.ctx.Err() == nil {
			s.observeLimit(w, i, n)
		}
	}
}

// observeLimit reports n refusals at the TCP limit i on the goroutine of
// the worker w.
func (s *Server) observeLimit(w *workers.Worker, i int, n uint64) {
	p := Peer{Remote: *s.limitRemote[i].Load()}
	l, msg, limit := LimitTCPConnections, "too many TCP connections: connections closed", s.maxTCPConns()
	if i == tcpLimitSource {
		l, msg, limit = LimitTCPConnectionsPerSource, "too many TCP connections from one source: connections closed", s.shares.tcp
	}
	s.log.Warn(msg, "remote", p.Remote.String(), "count", n, "limit", limit)
	for _, kind := range []SecurityEventKind{EventLimit, EventConnectionRefused} {
		if s.ctx.Err() == nil {
			s.observeIn(w, SecurityEvent{Kind: kind, Peer: p, Limit: l, Count: n, Err: ethernetip.ErrBusy})
		}
	}
}

// run serves the session on the calling goroutine, which counts in s.wg
// (ss.w). When application code ends the goroutine with runtime.Goexit,
// the packet in hand is not answered and a new goroutine, which takes over
// the count, serves the session from the next packet on, unless the server
// is closing.
func (ss *session) run() {
	s := ss.s
	returned := false
	defer func() {
		if !returned {
			ss.observe(SecurityEvent{Kind: EventCallbackExited, Peer: ss.peer(), Packet: ss.packets, Err: ethernetip.ErrCallbackExited})
			if s.takeOver(ss) {
				return
			}
			ss.finish(ethernetip.ErrCallbackExited)
		}
		s.wg.Done(ss.w)
	}()
	err := ss.serve()
	returned = true
	ss.finish(err)
}

// takeOver starts a goroutine that serves ss in place of one that
// application code ended, unless the server or the session is closing.
func (s *Server) takeOver(ss *session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || ss.ctx.Err() != nil {
		return false
	}
	go ss.run()
	return true
}

// finish ends the served session and reports its end; err is what ended
// its serving.
func (ss *session) finish(err error) {
	s := ss.s
	ss.close()
	if errors.Is(err, io.EOF) || s.ctx.Err() != nil || ss.byApp.Load() {
		err = nil
	}
	ss.reportEnd(EventConnectionClosed, ss.peer(), err)
}

// reportEnd reports the end of the TCP connection, which has given its
// place back (s.conns): the security event kind and Metrics.OnDisconnect.
// While the server serves, they go to the report lane, so that a consumer
// that blocks holds the lane, not one goroutine per TCP connection that
// ends. Once Shutdown began, no connection is accepted any more: they are
// reported on the session goroutine, which Shutdown waits for within its
// bound.
func (ss *session) reportEnd(kind SecurityEventKind, p Peer, err error) {
	s := ss.s
	if s.opts.events == nil && s.opts.metrics == nil {
		return
	}
	if s.ctx.Err() == nil {
		s.reports.push(closedReport{end: kind, peer: p, remote: ss.remote, err: err})
		return
	}
	ss.observe(SecurityEvent{Kind: kind, Peer: p, Err: err})
	if m := s.opts.metrics; m != nil {
		ss.call("Metrics.OnDisconnect", func() { m.OnDisconnect(ss.remote, err) })
	}
}

// reportEnd makes the report r of a TCP connection's end on the report
// lane: Metrics.OnDisconnect. Its security event went to Server.connEvents
// (reportLane.push).
func (s *Server) reportEnd(r closedReport) {
	if m := s.opts.metrics; m != nil {
		s.call("Metrics.OnDisconnect", func() { m.OnDisconnect(r.remote, r.err) })
	}
}

// call runs the application's code named name on the session goroutine
// (Server.callIn).
func (ss *session) call(name string, f func()) bool { return ss.s.callIn(ss.w, name, f) }

// observe reports e to WithSecurityEvents on the session goroutine.
func (ss *session) observe(e SecurityEvent) { ss.s.observeIn(ss.w, e) }

// handshake runs the TLS handshake of tc, which calls the application's
// TLS callbacks (certificates, verification): it is accounted as
// application code, and fails when Shutdown abandoned it past its bound.
func (ss *session) handshake(tc *tls.Conn) error {
	var err error
	if !ss.w.App(func() { err = tc.HandshakeContext(ss.s.ctx) }) {
		return net.ErrClosed
	}
	return err
}

// close ends the session: it is unregistered, its Class 3 connections are
// closed and the TCP connection is closed.
func (ss *session) close() {
	ss.once.Do(func() {
		ss.cancel()
		ss.closeConn()
		ss.s.mu.Lock()
		tcp, sessions := 0, 0
		if ss.s.conns[ss] {
			delete(ss.s.conns, ss)
			tcp = 1
		}
		for h, x := range ss.s.sessions {
			if x == ss {
				delete(ss.s.sessions, h)
				sessions++
			}
		}
		ss.s.releaseLocked(ss.src, tcp, sessions)
		ss.s.mu.Unlock()
		ss.s.cm.sessionClosed(ss)
	})
}

func (ss *session) serve() error {
	var buf []byte
	var r io.Reader = ss.conn
	if ss.ext {
		r = connReader{ss}
	}
	for {
		// The timeout can become 0 at run time (attribute 13): the
		// deadline set before then no longer applies.
		var dl time.Time
		if d := ss.s.inactivityTimeout(); d > 0 {
			dl = time.Now().Add(d)
		}
		if ss.ext {
			ss.connCall("SetReadDeadline", func() { _ = ss.conn.SetReadDeadline(dl) })
		} else {
			_ = ss.conn.SetReadDeadline(dl)
		}
		pkt, nb, err := encap.ReadPacket(r, buf, ss.s.opts.maxPacket)
		buf = nb
		if err != nil {
			if errors.Is(err, encap.ErrTooLarge) {
				ss.reply(pkt.Header, encap.StatusInvalidLength, nil)
				ss.s.log.Warn("packet too large: session closed", "remote", ss.remote.String(), "length", pkt.Length)
				ss.observe(SecurityEvent{Kind: EventLimit, Peer: ss.peer(), Command: pkt.Command, Packet: ss.packets + 1,
					Limit: LimitPacketSize, EncapStatus: encap.StatusInvalidLength, Err: err})
			}
			return err
		}
		ss.packets++
		if m := ss.s.opts.metrics; m != nil {
			ss.call("Metrics.OnPacketReceived", func() { m.OnPacketReceived(ss.remote, pkt.Command, encap.HeaderSize+len(pkt.Data)) })
		}
		if pkt.Options != 0 {
			// Encapsulation packets with options set are discarded.
			ss.s.log.Debug("packet with options discarded", "command", pkt.Command)
			ss.malformed(pkt, 0, errOptions)
			continue
		}
		if !ss.handle0(pkt) {
			return nil
		}
	}
}

func (s *Server) inactivityTimeout() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inactivity
}

// handle0 handles one packet; false ends the session.
func (ss *session) handle0(pkt encap.Packet) bool {
	switch pkt.Command {
	case encap.CommandNOP:
		return true
	case encap.CommandRegisterSession:
		ss.register(pkt)
		return true
	case encap.CommandUnRegisterSession:
		if pkt.Session == ss.handle && ss.handle != 0 {
			return false
		}
		ss.malformed(pkt, encap.StatusInvalidSessionHandle, errSessionHandle)
		ss.reply(pkt.Header, encap.StatusInvalidSessionHandle, nil)
		return true
	case encap.CommandListIdentity, encap.CommandListServices, encap.CommandListInterfaces:
		if err := ss.s.authorize(ss.ctx, &Operation{Kind: OpDiscovery, Peer: ss.peer(), Command: pkt.Command, Packet: ss.packets}); err != nil {
			ss.reply(pkt.Header, refusalEncap(err, encap.StatusInvalidCommand), nil)
			return true
		}
		ss.replyData(pkt.Header, ss.s.discovery(pkt.Command, ss.local))
		return true
	case encap.CommandSendRRData:
		if !ss.checkSession(pkt) {
			return true
		}
		ss.sendRRData(pkt)
		return true
	case encap.CommandSendUnitData:
		if !ss.checkSession(pkt) {
			return true
		}
		ss.sendUnitData(pkt)
		return true
	default:
		ss.malformed(pkt, encap.StatusInvalidCommand, errCommand)
		ss.reply(pkt.Header, encap.StatusInvalidCommand, nil)
		return true
	}
}

// Reasons of EventMalformed.
var (
	errOptions       = fmt.Errorf("%w: encapsulation options set", ethernetip.ErrProtocol)
	errCommand       = fmt.Errorf("%w: unsupported encapsulation command", ethernetip.ErrProtocol)
	errSessionHandle = fmt.Errorf("%w: invalid session handle", ethernetip.ErrSession)
	errNoConnection  = fmt.Errorf("%w: SendUnitData for no connection of the session", ethernetip.ErrProtocol)
	errItems         = fmt.Errorf("%w: items missing or invalid", ethernetip.ErrProtocol)
)

// malformed reports a packet that breaks the encapsulation protocol, and
// the status it is answered with (0 for none).
func (ss *session) malformed(pkt encap.Packet, st encap.Status, err error) {
	ss.observe(SecurityEvent{Kind: EventMalformed, Peer: ss.peer(), Command: pkt.Command, Packet: ss.packets, EncapStatus: st, Err: err})
}

// sessionRefused reports a refused RegisterSession.
func (ss *session) sessionRefused(st encap.Status, err error) {
	ss.observe(SecurityEvent{Kind: EventSessionRefused, Peer: ss.peer(), Command: encap.CommandRegisterSession, Packet: ss.packets, EncapStatus: st, Err: err})
}

func (ss *session) checkSession(pkt encap.Packet) bool {
	if ss.handle == 0 || pkt.Session != ss.handle {
		ss.malformed(pkt, encap.StatusInvalidSessionHandle, errSessionHandle)
		ss.reply(pkt.Header, encap.StatusInvalidSessionHandle, nil)
		return false
	}
	return true
}

func (ss *session) register(pkt encap.Packet) {
	r, err := encap.DecodeRegister(pkt.Data)
	if err != nil || len(pkt.Data) != 4 {
		ss.malformed(pkt, encap.StatusInvalidLength, fmt.Errorf("%w: RegisterSession of %d octets", ethernetip.ErrProtocol, len(pkt.Data)))
		ss.sessionRefused(encap.StatusInvalidLength, errItems)
		ss.reply(pkt.Header, encap.StatusInvalidLength, nil)
		return
	}
	if r.ProtocolVersion != encap.ProtocolVersion || r.Options != 0 {
		ss.sessionRefused(encap.StatusUnsupportedProtocol, fmt.Errorf("%w: protocol version %d, options 0x%04X", ethernetip.ErrUnsupported, r.ProtocolVersion, r.Options))
		ss.reply(pkt.Header, encap.StatusUnsupportedProtocol,
			encap.Register{ProtocolVersion: encap.ProtocolVersion}.Encode())
		return
	}
	if ss.handle != 0 {
		ss.sessionRefused(encap.StatusInvalidCommand, fmt.Errorf("%w: the connection has a session", ethernetip.ErrSession))
		ss.reply(pkt.Header, encap.StatusInvalidCommand, pkt.Data)
		return
	}
	s := ss.s
	if s.sessionsFull(ss, pkt) {
		return
	}
	if err := s.authorize(ss.ctx, &Operation{Kind: OpRegisterSession, Peer: ss.peer(), Command: pkt.Command, Packet: ss.packets}); err != nil {
		st := refusalEncap(err, encap.StatusInsufficientMemory)
		ss.sessionRefused(st, err)
		ss.reply(pkt.Header, st, pkt.Data)
		return
	}
	s.mu.Lock()
	// A connection ended meanwhile (Disconnect, also from the Authorizer
	// or the security events) has released its places: it registers none.
	if !s.conns[ss] {
		s.mu.Unlock()
		if s.ctx.Err() == nil {
			ss.sessionRefused(encap.StatusInsufficientMemory, ErrDecisionEnded)
		}
		return
	}
	if l := s.sessionLimitLocked(ss.src); s.closed || l != 0 {
		s.mu.Unlock()
		s.refuseFull(ss, pkt, l)
		return
	}
	var h uint32
	for h == 0 || s.sessions[h] != nil {
		var b [4]byte
		_, _ = rand.Read(b[:])
		h = binary.LittleEndian.Uint32(b[:])
	}
	s.sessions[h] = ss
	s.countSessionLocked(ss.src)
	s.mu.Unlock()
	ss.handle = h
	ss.observe(SecurityEvent{Kind: EventSessionRegistered, Peer: ss.peer(), Command: pkt.Command, Packet: ss.packets})
	hd := pkt.Header
	hd.Session = h
	ss.reply(hd, encap.StatusSuccess, pkt.Data)
	s.log.Debug("session registered", "remote", ss.remote.String(), "session", h)
}

// sessionsFull refuses a RegisterSession when the session table, or the
// share of the session's source of it, is full or the server closing, and
// reports whether it did.
func (s *Server) sessionsFull(ss *session, pkt encap.Packet) bool {
	s.mu.Lock()
	l := s.sessionLimitLocked(ss.src)
	full := s.closed || l != 0
	s.mu.Unlock()
	if full {
		s.refuseFull(ss, pkt, l)
	}
	return full
}

// refuseFull answers a RegisterSession the session table, or the share of
// the session's source, has no room for (l; 0 when the server closes).
func (s *Server) refuseFull(ss *session, pkt encap.Packet, l Limit) {
	if s.ctx.Err() == nil {
		ss.observe(SecurityEvent{Kind: EventLimit, Peer: ss.peer(), Command: pkt.Command, Packet: ss.packets, Limit: l,
			EncapStatus: encap.StatusInsufficientMemory, Err: ethernetip.ErrBusy})
		ss.sessionRefused(encap.StatusInsufficientMemory, ethernetip.ErrBusy)
	}
	ss.reply(pkt.Header, encap.StatusInsufficientMemory, pkt.Data)
}

// reply writes a reply to the request with header h.
func (ss *session) reply(h encap.Header, st encap.Status, data []byte) {
	h.Status = st
	h.Options = 0
	b, err := encap.Packet{Header: h, Data: data}.AppendTo(make([]byte, 0, encap.HeaderSize+len(data)))
	if err != nil {
		ss.s.log.Warn("reply not encoded", "command", h.Command, "error", err)
		return
	}
	if err = ss.write(b); err != nil {
		ss.s.log.Debug("reply not written", "remote", ss.remote.String(), "error", err)
		ss.closeConn()
		return
	}
	if m := ss.s.opts.metrics; m != nil {
		ss.call("Metrics.OnPacketSent", func() { m.OnPacketSent(ss.remote, h.Command, len(b)) })
	}
}

func (ss *session) replyData(h encap.Header, data []byte) { ss.reply(h, encap.StatusSuccess, data) }

// write writes b to the connection, with a deadline of 10 seconds; on the
// session goroutine, the only writer.
func (ss *session) write(b []byte) error {
	dl := time.Now().Add(10 * time.Second)
	if !ss.ext {
		_ = ss.conn.SetWriteDeadline(dl)
		_, err := ss.conn.Write(b)
		return err
	}
	var err error
	if !ss.connCall("Write", func() {
		_ = ss.conn.SetWriteDeadline(dl)
		_, err = ss.conn.Write(b)
	}) {
		return errConnMethod
	}
	return err
}

func (ss *session) decodeError(err error) {
	if m := ss.s.opts.metrics; m != nil {
		ss.call("Metrics.OnDecodeError", func() { m.OnDecodeError(ss.remote, err) })
	}
}

func (ss *session) sendRRData(pkt encap.Packet) {
	rr, err := encap.DecodeRRData(pkt.Data)
	if err != nil {
		ss.decodeError(err)
		ss.malformed(pkt, encap.StatusIncorrectData, err)
		ss.reply(pkt.Header, encap.StatusIncorrectData, nil)
		return
	}
	null, ok1 := encap.Find(rr.Items, encap.ItemNullAddress)
	msg, ok2 := encap.Find(rr.Items, encap.ItemUnconnectedData)
	if rr.InterfaceHandle != 0 || !ok1 || !ok2 || len(null.Data) != 0 {
		ss.malformed(pkt, encap.StatusIncorrectData, errItems)
		ss.reply(pkt.Header, encap.StatusIncorrectData, nil)
		return
	}
	ex := &exchange{sess: ss, items: rr.Items, packet: ss.packets}
	ctx := context.WithValue(ss.ctx, exchangeKey{}, ex)
	resp := ss.s.handleMessage(ctx, msg.Data, ss.remote, false)
	if ex.noReply.Load() {
		return
	}
	b, err := resp.Encode()
	if err == nil {
		items := append([]encap.Item{{Type: encap.ItemNullAddress}, {Type: encap.ItemUnconnectedData, Data: b}}, ex.addItems...)
		var data []byte
		// The reply carries the request's timeout, as the recorded
		// ControlLogix module and Logix-like targets answer
		// (testdata/captures; a Micro850 and a MicroLogix answer a
		// constant instead, which originators ignore).
		if data, err = (encap.RRData{Timeout: rr.Timeout, Items: items}).Encode(); err == nil && len(data) <= encap.MaxData {
			ss.replyData(pkt.Header, data)
			return
		}
	}
	// The reply does not fit an encapsulation packet: the originator is
	// told so rather than left to time out.
	ss.s.log.Warn("reply too large", "error", err, "octets", len(b))
	b, _ = tooLarge(resp.Service).Encode()
	data, _ := encap.RRData{Timeout: rr.Timeout, Items: []encap.Item{{Type: encap.ItemNullAddress}, {Type: encap.ItemUnconnectedData, Data: b}}}.Encode()
	ss.replyData(pkt.Header, data)
}

// tooLarge is the response of service svc whose reply does not fit.
func tooLarge(svc cip.Service) cip.Response {
	return cip.Response{Service: svc, Status: cip.StatusReplyDataTooLarge}
}

// handleMessage decodes and dispatches a message; a message that does not
// decode is answered with an error status.
func (s *Server) handleMessage(ctx context.Context, b []byte, remote net.Addr, connected bool) cip.Response {
	req, err := cip.DecodeRequest(b)
	if err != nil {
		if m := s.opts.metrics; m != nil {
			s.callCtx(ctx, "Metrics.OnDecodeError", func() { m.OnDecodeError(remote, err) })
		}
		s.observeCtx(ctx, SecurityEvent{Kind: EventMalformed, Err: err})
		var svc cip.Service
		if len(b) > 0 {
			svc = cip.Service(b[0]) &^ cip.ReplyBit
		}
		st := cip.StatusPathSegmentError
		if errors.Is(err, cip.ErrTruncated) && len(b) < 2 {
			st = cip.StatusNotEnoughData
		} else if errors.Is(err, cip.ErrTruncated) {
			st = cip.StatusPathSizeInvalid
		}
		return cip.Response{Service: svc, Status: st}
	}
	return s.dispatch(ctx, req, remote, connected)
}

// maxConnectedReply is the largest reply a SendUnitData carries: the
// encapsulation data less the interface handle (4), timeout (2), item
// count (2), the connected address item (4 + 4), the data item header (4)
// and the sequence count (2).
const maxConnectedReply = encap.MaxData - 4 - 2 - 2 - 8 - 4 - 2

func (ss *session) sendUnitData(pkt encap.Packet) {
	rr, err := encap.DecodeRRData(pkt.Data)
	if err != nil {
		ss.decodeError(err)
		ss.malformed(pkt, encap.StatusIncorrectData, err)
		ss.reply(pkt.Header, encap.StatusIncorrectData, nil)
		return
	}
	addr, ok1 := encap.Find(rr.Items, encap.ItemConnectedAddress)
	data, ok2 := encap.Find(rr.Items, encap.ItemConnectedData)
	id, err := encap.DecodeConnectedAddress(addr)
	if !ok1 || !ok2 || err != nil || len(data.Data) < 2 {
		ss.malformed(pkt, encap.StatusIncorrectData, errItems)
		ss.reply(pkt.Header, encap.StatusIncorrectData, nil)
		return
	}
	cn := ss.s.cm.explicitConn(id, ss)
	if cn == nil {
		// No reply: the connection is unknown (closed or timed out); the
		// originator times out and reopens it.
		ss.s.log.Debug("SendUnitData for an unknown connection", "connection", id)
		ss.malformed(pkt, 0, errNoConnection)
		return
	}
	seq := binary.LittleEndian.Uint16(data.Data)
	ex := &exchange{sess: ss, items: rr.Items, maxReply: max(cn.toSize-6, 0), packet: ss.packets, connID: id}
	resp, ok := cn.request(seq, func() []byte {
		ctx := context.WithValue(ss.ctx, exchangeKey{}, ex)
		r := ss.s.handleMessage(ctx, data.Data[2:], ss.remote, true)
		b, err := r.Encode()
		// The T->O connection size bounds what the target sends on the
		// connection, sequence count included: a reply beyond it is
		// answered with 0x11 (reply data too large), which always fits
		// (Forward_Open accepts no smaller size).
		if err == nil && len(b) <= min(cn.toSize-2, maxConnectedReply) {
			return b
		}
		ss.s.log.Warn("response not sent", "error", err, "octets", len(b), "connection size", cn.toSize)
		b, _ = tooLarge(r.Service).Encode()
		return b
	})
	if !ok || ex.noReply.Load() {
		return
	}
	payload := binary.LittleEndian.AppendUint16(make([]byte, 0, 2+len(resp)), seq)
	payload = append(payload, resp...)
	out, err := encap.RRData{Items: []encap.Item{encap.ConnectedAddress(cn.info.TOConnID), {Type: encap.ItemConnectedData, Data: payload}}}.Encode()
	if err != nil {
		return
	}
	ss.replyData(pkt.Header, out)
}

// listIdentity returns the data of a ListIdentity reply; local is the
// address the request arrived on.
func (s *Server) listIdentity(local net.Addr) []byte {
	id := s.identity.get()
	port := uint16(encap.TCPPort)
	s.mu.Lock()
	if s.tcpAddr != nil {
		if ta, ok := s.tcpAddr.(*net.TCPAddr); ok {
			port = ta.AddrPort().Port()
		}
	}
	s.mu.Unlock()
	item := encap.IdentityItem{
		ProtocolVersion: encap.ProtocolVersion,
		Socket:          encap.SockaddrOf(netip.AddrPortFrom(s.localIP(local), port)),
		Identity:        id,
	}
	b, err := item.Encode()
	if err != nil {
		s.log.Warn("identity item not encoded", "error", err)
		b = nil
	}
	out, _ := encap.AppendCPF(nil, []encap.Item{{Type: encap.ItemListIdentity, Data: b}})
	return out
}

// discovery returns the data of the reply to a ListIdentity, ListServices
// or ListInterfaces that arrived on local.
func (s *Server) discovery(cmd encap.Command, local net.Addr) []byte {
	switch cmd {
	case encap.CommandListIdentity:
		return s.listIdentity(local)
	case encap.CommandListServices:
		return listServices()
	default:
		return []byte{0, 0}
	}
}

func listServices() []byte {
	b, _ := encap.ServiceItem{Version: 1, Capabilities: encap.CapabilityTCP | encap.CapabilityUDP, Name: "Communications"}.Encode()
	out, _ := encap.AppendCPF(nil, []encap.Item{{Type: encap.ItemListServices, Data: b}})
	return out
}

// serveUDP serves the UDP explicit socket. It runs no application code:
// its security events go to s.udpEvents, which never blocks, and each
// Authorizer decision runs on a goroutine of its own in s.wg
// (decideDiscovery), at
// most maxUDPDecisions at a time and maxUDPDecisionsPerSender for one
// sender; a request that finds them in progress is not answered, and is
// reported as LimitDiscoveryDecisions or LimitDiscoveryDecisionsPerSender,
// counted and logged off this goroutine (udpRefusals). A slow decision or
// event consumer, or a sender whose decisions stall, therefore delays no
// other sender's discovery.
func (s *Server) serveUDP(c *net.UDPConn, w *workers.Worker) {
	defer s.wg.Done(w)
	buf := make([]byte, 1500)
	failed := 0
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// An error that stays, such as a read deadline the application
			// left on its socket, does not keep this goroutine spinning.
			if failed++; failed%64 == 0 {
				s.pause(time.Millisecond)
			}
			continue
		}
		failed = 0
		s.serveDatagram(c, buf[:n], from)
	}
}

// serveDatagram serves the datagram b that arrived from from on the UDP
// explicit socket c; on the socket's goroutine.
func (s *Server) serveDatagram(c *net.UDPConn, b []byte, from netip.AddrPort) {
	pkt, err := encap.Decode(b)
	if err != nil || pkt.Options != 0 {
		if err == nil {
			err = errOptions
		}
		s.udpEvents.push(SecurityEvent{Kind: EventMalformed, Peer: Peer{Remote: net.UDPAddrFromAddrPort(from)}, Command: pkt.Command, Err: err})
		return
	}
	switch pkt.Command {
	case encap.CommandListIdentity, encap.CommandListServices, encap.CommandListInterfaces:
	default:
		s.udpEvents.push(SecurityEvent{Kind: EventMalformed, Peer: Peer{Remote: net.UDPAddrFromAddrPort(from)}, Command: pkt.Command, Err: errCommand})
		return
	}
	if s.opts.authorizer == nil {
		s.answerDiscovery(c, pkt.Header, from)
		return
	}
	sender := discoverySender(from.Addr())
	if limit, ok := s.udpPlaces.admit(sender, &s.udpDecisions); !ok {
		reason := refusedDecisions
		if limit == LimitDiscoveryDecisionsPerSender {
			reason = refusedSenderShare
		}
		s.udpRefused.add(reason, from)
		s.udpEvents.push(SecurityEvent{Kind: EventLimit, Peer: Peer{Remote: net.UDPAddrFromAddrPort(from)}, Command: pkt.Command, Limit: limit, Err: ethernetip.ErrBusy})
		return
	}
	w := s.wg.Add()
	go s.decideDiscovery(c, pkt.Header, from, sender, w)
}

// maxUDPDecisions bounds the Authorizer's decisions on UDP discovery
// requests in progress, maxUDPDecisionsPerSender of them for one sender;
// requests beyond them are not answered.
const maxUDPDecisions = 32

// decideDiscovery asks the Authorizer about a UDP discovery request and
// answers it when allowed, on a goroutine of its own counted in
// s.udpDecisions and in its sender's share, whose worker in s.wg is w:
// Close waits for a decision within its bound and counts it as abandoned
// past it; a decision that returns after Close answers nothing and is not
// reported.
func (s *Server) decideDiscovery(c *net.UDPConn, h encap.Header, from netip.AddrPort, sender netip.Prefix, w *workers.Worker) {
	returned := false
	defer func() {
		s.udpPlaces.release(sender, &s.udpDecisions)
		if !returned {
			s.udpEvents.push(SecurityEvent{Kind: EventCallbackExited, Peer: Peer{Remote: net.UDPAddrFromAddrPort(from)}, Command: h.Command, Err: ethernetip.ErrCallbackExited})
		}
		s.wg.Done(w)
	}()
	op := Operation{Kind: OpDiscovery, Peer: Peer{Remote: net.UDPAddrFromAddrPort(from)}, Command: h.Command}
	if s.authorize(workers.With(s.ctx, w), &op) == nil {
		s.answerDiscovery(c, h, from)
	}
	returned = true
}

// answerDiscovery answers the UDP discovery request with header h from
// from, at once or after its delay.
func (s *Server) answerDiscovery(c *net.UDPConn, h encap.Header, from netip.AddrPort) {
	var data []byte
	if h.Command == encap.CommandListIdentity {
		data = s.listIdentity(replyAddr(c, from))
	} else {
		data = s.discovery(h.Command, nil)
	}
	h.Status, h.Session = encap.StatusSuccess, 0
	if out, err := (encap.Packet{Header: h, Data: data}).Encode(); err == nil {
		s.sendDiscovery(c, h, out, from)
	}
}

// sendDiscovery sends the encoded discovery reply out, at once or after
// the delay its request asks for.
func (s *Server) sendDiscovery(c *net.UDPConn, h encap.Header, out []byte, from netip.AddrPort) {
	delay := s.discoveryDelay(encap.Packet{Header: h})
	if delay == 0 {
		_, _ = c.WriteToUDPAddrPort(out, from)
		return
	}
	// Delayed replies wait in timers: a flood of requests asking for a
	// delay is bounded by dropping those beyond maxPendingDiscovery.
	if s.pendingDiscovery.Add(1) > maxPendingDiscovery {
		s.pendingDiscovery.Add(-1)
		s.udpRefused.add(refusedPendingReplies, from)
		s.udpEvents.push(SecurityEvent{Kind: EventLimit, Peer: Peer{Remote: net.UDPAddrFromAddrPort(from)}, Command: h.Command, Limit: LimitPendingDiscovery, Err: ethernetip.ErrBusy})
		return
	}
	s.scheduleDelayed(delay, c, out, from)
}

// scheduleDelayed sends a discovery reply after delay. The timer counts in
// the server's wait group and is registered for Close to stop: no reply is
// sent after Close returns.
func (s *Server) scheduleDelayed(delay time.Duration, c *net.UDPConn, out []byte, to netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		s.pendingDiscovery.Add(-1)
		return
	}
	if s.delayed == nil {
		s.delayed = map[uint64]delayedReply{}
	}
	s.delayedSeq++
	id := s.delayedSeq
	w := s.wg.Add()
	// The timer's function takes mu first: it runs after the timer is
	// registered.
	s.delayed[id] = delayedReply{t: time.AfterFunc(delay, func() { s.sendDelayed(id, w, c, out, to) }), w: w}
}

// sendDelayed sends a delayed discovery reply and releases its slot.
func (s *Server) sendDelayed(id uint64, w *workers.Worker, c *net.UDPConn, out []byte, to netip.AddrPort) {
	defer s.wg.Done(w)
	defer s.pendingDiscovery.Add(-1)
	s.mu.Lock()
	delete(s.delayed, id)
	s.mu.Unlock()
	_, _ = c.WriteToUDPAddrPort(out, to)
}

// delayedReply is the timer of a delayed discovery reply and its worker
// in s.wg.
type delayedReply struct {
	t *time.Timer
	w *workers.Worker
}

// maxPendingDiscovery bounds the delayed UDP ListIdentity replies waiting
// to be sent; requests beyond it are not answered.
const maxPendingDiscovery = 256

// discoveryDelay returns the random delay before a UDP ListIdentity reply:
// up to the maximum the request asks for in the first two octets of its
// sender context, bounded by WithDiscoveryDelay.
func (s *Server) discoveryDelay(pkt encap.Packet) time.Duration {
	if pkt.Command != encap.CommandListIdentity || s.opts.discoveryDelayMax <= 0 {
		return 0
	}
	maxD := time.Duration(binary.LittleEndian.Uint16(pkt.Context[:])) * time.Millisecond
	if maxD == 0 || maxD > s.opts.discoveryDelayMax {
		maxD = s.opts.discoveryDelayMax
	}
	us := int64(maxD / time.Microsecond)
	if us <= 0 || us > math.MaxUint32 {
		return 0
	}
	return time.Duration(uint32(s.jitter()&0xFFFFFFFF)%uint32(us)) * time.Microsecond
}

// jitter returns the next value of a splitmix64 sequence whose state is
// seeded from crypto/rand when the server is made. Spreading discovery
// replies needs no unpredictability, only no seed shared between devices,
// and no allocation per reply (crypto/rand.Read allocates on Linux).
func (s *Server) jitter() uint64 {
	z := s.jitterState.Add(0x9E3779B97F4A7C15)
	z = (z ^ z>>30) * 0xBF58476D1CE4E5B9
	z = (z ^ z>>27) * 0x94D049BB133111EB
	return z ^ z>>31
}

// replyAddr returns the local address of a UDP socket as seen by from: a
// socket bound to all interfaces reports the address of the interface
// that routes to from, as found by connecting a UDP socket (which sends
// nothing).
func replyAddr(c *net.UDPConn, from netip.AddrPort) net.Addr {
	local := c.LocalAddr()
	if ua, ok := local.(*net.UDPAddr); ok && !ua.IP.IsUnspecified() {
		return local
	}
	probe, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(from))
	if err != nil {
		return local
	}
	defer func() { _ = probe.Close() }()
	return probe.LocalAddr()
}
