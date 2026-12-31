// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// Peer identifies the originator of an operation, as far as the server
// knows it. Each field says how it was established; none is an
// authentication unless TLS says so.
type Peer struct {
	// Conn numbers the TCP (or TLS) connection, from 1, unique for the
	// life of the server; 0 for an operation received over UDP. The
	// server assigns it: it is a key that joins the decisions, events and
	// requests of one connection, not an identity, and never a metric
	// label.
	Conn uint64
	// Remote is the network address of the connection or datagram. It is
	// an address, not an authentication: anyone on the path can use it.
	Remote net.Addr
	// Session is the session handle the server assigned to the
	// connection's RegisterSession, 0 before it (and over UDP). The server
	// chose it at random; it identifies nothing beyond the connection,
	// which it is bound to.
	Session uint32
	// TLS is the state of the connection's TLS session (EtherNet/IP over
	// TLS, WithTLS), nil without TLS. The peer's certificate is verified
	// cryptographically when VerifiedChains is not empty, which
	// tls.RequireAndVerifyClientCert ensures; PeerCertificates without
	// VerifiedChains are claimed. It is the server's copy: changing it
	// changes nothing.
	TLS *tls.ConnectionState
}

// Verified reports whether the peer presented a certificate that the TLS
// configuration verified (VerifiedChains not empty).
func (p Peer) Verified() bool { return p.TLS != nil && len(p.TLS.VerifiedChains) > 0 }

// PeerOf returns the peer of the request whose context ctx is: the context
// a request handler (Object.ServeCIP, a SymbolHandler, a ServiceFunc), the
// Authorizer, or a logix.TagServer check receives. It reports false for
// another context.
func PeerOf(ctx context.Context) (Peer, bool) {
	e := exchangeOf(ctx)
	if e == nil || e.sess == nil {
		return Peer{}, false
	}
	return e.sess.peer(), true
}

// DropReply makes the server send no answer to the packet that carried the
// request whose context ctx is ([PeerOf] says which contexts are), as if it
// had been lost on the way: the request is carried out as usual, and so are the
// others of a Multiple Service Packet, which share the packet. The connection
// stays. An originator that repeats the last request of a Class 3 connection,
// with its sequence count and before the connection times out, gets the answer
// that was lost, and the request is not carried out again; any other request
// sent again is a new one. It is for
// tests of originators, called before the handler returns. It reports whether
// ctx is that of a request.
func DropReply(ctx context.Context) bool {
	e := exchangeOf(ctx)
	if e == nil || e.sess == nil {
		return false
	}
	e.noReply.Store(true)
	return true
}

// EndConnection ends the TCP connection that the request whose context ctx is
// arrived on, as [Server.Disconnect] does: the request is not answered. It
// reports whether ctx is that of a request.
func EndConnection(ctx context.Context) bool {
	e := exchangeOf(ctx)
	if e == nil || e.sess == nil {
		return false
	}
	e.sess.byApp.Store(true)
	e.sess.close()
	return true
}

// OperationKind is the class of operation an [Authorizer] decides.
type OperationKind uint8

// The classes of operation. See [WithAuthorizer] for where each is asked
// and how a refusal is answered.
const (
	// OpConnection is a TCP connection the server accepted, after its TLS
	// handshake (WithTLS) and before anything is read from it.
	OpConnection OperationKind = iota + 1
	// OpRegisterSession is a RegisterSession that passed the checks of the
	// encapsulation protocol, before the session is registered.
	OpRegisterSession
	// OpDiscovery is a ListIdentity, ListServices or ListInterfaces, over
	// TCP or UDP (Command says which), before it is answered.
	OpDiscovery
	// OpRequest is an explicit CIP request that the Message Router is about
	// to hand to an object or to the symbol handler: one sent on its own
	// (SendRRData, or SendUnitData on a Class 3 connection) or carried by
	// another (each service of a Multiple Service Packet, the request of an
	// Unconnected_Send; Via says which). The carriers are requests too, and
	// are asked first.
	OpRequest
	// OpForwardOpen is a Forward_Open or Large_Forward_Open that passed the
	// Connection Manager's checks of its format, path, intervals, sizes and
	// types, before the connection is registered, an output claimed or the
	// configuration data written.
	OpForwardOpen
	// OpForwardClose is a Forward_Close of an existing connection of the
	// same originator, before the connection is closed.
	OpForwardClose
)

// String returns the kind's name, for example "request".
func (k OperationKind) String() string {
	switch k {
	case OpConnection:
		return "connection"
	case OpRegisterSession:
		return "register-session"
	case OpDiscovery:
		return "discovery"
	case OpRequest:
		return "request"
	case OpForwardOpen:
		return "forward-open"
	case OpForwardClose:
		return "forward-close"
	default:
		return fmt.Sprintf("OperationKind(%d)", uint8(k))
	}
}

// Ownership is the kind of a connection a Forward_Open asks for.
type Ownership uint8

// The kinds of connection.
const (
	// OwnershipExplicit is a Class 3 connection to the Message Router.
	OwnershipExplicit Ownership = iota + 1
	// OwnershipExclusive is an exclusive owner I/O connection: it owns the
	// output assembly it writes.
	OwnershipExclusive
	// OwnershipInputOnly is an input-only I/O connection: it consumes the
	// produced assembly and sends heartbeats.
	OwnershipInputOnly
	// OwnershipListenOnly is a listen-only I/O connection: it joins a
	// multicast production an owner opened, and ends with it.
	OwnershipListenOnly
)

// String returns "explicit", "exclusive-owner", "input-only" or
// "listen-only".
func (o Ownership) String() string {
	switch o {
	case OwnershipExplicit:
		return "explicit"
	case OwnershipExclusive:
		return "exclusive-owner"
	case OwnershipInputOnly:
		return "input-only"
	case OwnershipListenOnly:
		return "listen-only"
	default:
		return fmt.Sprintf("Ownership(%d)", uint8(o))
	}
}

// ConnectionRequest is what the Connection Manager made of a Forward_Open
// it is about to open, for an [Authorizer].
type ConnectionRequest struct {
	// ForwardOpen is the decoded request, a copy. Its triad (connection
	// serial, vendor ID, originator serial) is claimed by the originator.
	ForwardOpen cip.ForwardOpen
	// Class is the transport class: 0 or 1 (I/O), 3 (explicit).
	Class uint8
	// Ownership is the kind of connection.
	Ownership Ownership
	// Config, Consumed and Produced are the assembly instances an I/O
	// connection touches: the configuration assembly (0 when the path names
	// none), the O->T point the server consumes (an output, or the
	// heartbeat point of an input-only or listen-only connection) and the
	// T->O point it produces. All 0 for a Class 3 connection.
	Config, Consumed, Produced uint32
	// ConfigData is the configuration data the Forward_Open writes to the
	// configuration assembly, a copy; nil without a data segment.
	ConfigData []byte
	// Multicast is set when the T->O data is multicast (a production that
	// connections of the same T->O point share).
	Multicast bool
	// OTRPI and TORPI are the requested packet intervals.
	OTRPI, TORPI time.Duration
}

// Operation describes an operation the server is about to carry out, for
// an [Authorizer]. It is a description: its slices are copies, and
// changing it changes nothing the server does.
type Operation struct {
	Kind OperationKind
	// Peer is the originator.
	Peer Peer
	// Command is the encapsulation command that carried the operation:
	// RegisterSession, ListIdentity, ListServices, ListInterfaces,
	// SendRRData or SendUnitData; 0 for OpConnection.
	Command encap.Command
	// Packet is the number of the encapsulation packet on its connection,
	// from 1: the services of one Multiple Service Packet share it. 0 for
	// OpConnection and over UDP.
	Packet uint64

	// Request is the CIP request, for OpRequest, OpForwardOpen and
	// OpForwardClose: the service, the path and the data (for a Set, the
	// values it would write), copies.
	Request cip.Request
	// Class, Instance, Attribute and HasAttribute are what the request's
	// path addresses, as the Message Router read it; Symbolic is set, and
	// Class is 0, for a path that starts with a symbol segment (Logix
	// tags).
	Class        cip.Class
	Instance     uint32
	Attribute    uint16
	HasAttribute bool
	Symbolic     bool
	// Connected is set for a request received on a Class 3 connection,
	// whose O->T connection ID is ConnID.
	Connected bool
	ConnID    uint32
	// Via are the services that carry the request, outermost first
	// (Multiple Service Packet, Unconnected_Send); nil for a request sent
	// on its own.
	Via []cip.Service

	// Open is set for OpForwardOpen.
	Open *ConnectionRequest
	// Connection is, for OpForwardClose, the connection it would close.
	Connection ethernetip.ConnectionInfo
}

// Authorizer decides whether the server carries out an operation: a nil
// error allows it, any other error refuses it. See [WithAuthorizer].
type Authorizer func(ctx context.Context, op Operation) error

// RefusalError is an error an [Authorizer] returns to select the answer
// of a refusal instead of the default one. Its text is not sent.
type RefusalError struct {
	// Status is the general status of a refused OpRequest, OpForwardOpen
	// or OpForwardClose (cip.StatusPrivilegeViolation when 0), and
	// Extended its additional status words: for a Forward_Open, for
	// example, cip.StatusConnectionFailure with
	// cip.ConnStatusOutOfConnections.
	Status   cip.GeneralStatus
	Extended []uint16
	// Encap is the encapsulation status of a refused OpRegisterSession or
	// OpDiscovery over TCP (the default when 0); a refused OpConnection
	// and a refused OpDiscovery over UDP have no answer.
	Encap encap.Status
	// Err is the reason, for the application's logs and security events.
	Err error
}

// Error describes the refusal.
func (e *RefusalError) Error() string {
	msg := "server: refused"
	switch {
	case e.Status != 0:
		msg += " with " + e.Status.String()
	case e.Encap != 0:
		msg += " with " + e.Encap.String()
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns Err.
func (e *RefusalError) Unwrap() error { return e.Err }

// ErrDecisionEnded is the reason of an operation whose Authorizer allowed
// it after the server was closed, or after the connection the operation
// arrived on ended: the operation does not start.
var ErrDecisionEnded = fmt.Errorf("%w: decision returned after the server or the connection closed", ethernetip.ErrRefused)

// errDecisionFailed is the reason of an operation whose Authorizer did not
// return normally (it panicked).
var errDecisionFailed = fmt.Errorf("%w: the Authorizer did not return normally", ethernetip.ErrRefused)

// WithAuthorizer makes the server ask f before it carries out each
// operation of [OperationKind]: a TCP connection, a session, a discovery
// request, every explicit CIP request whatever carries it, every
// Forward_Open and Forward_Close. It is a supplemental decision point: it
// is asked after the checks of the encapsulation protocol and of the CIP
// Connection Manager and the server's limits that come before it, which
// still apply after an allow; it can only refuse what they allow. A nil f
// leaves the server without one.
//
// f is called on the goroutine of the TCP connection the operation arrived
// on, as the request handlers are: while it runs, that connection's next
// packets wait, its place among WithMaxSessions (and the TCP connections
// they bound) stays taken, and the other connections go on. A discovery
// request over UDP is asked on a goroutine of its own, at most 32 at a
// time (LimitDiscoveryDecisions) and at most 4 for one sender, its IPv4
// address or the /64 of its IPv6 address
// (LimitDiscoveryDecisionsPerSender): other UDP requests go on, a request
// beyond either is not answered (Server.DiscoveryRefusals), and Close
// waits for a decision in progress within its bound and counts it as
// abandoned past it (Server.Abandoned). UDP source addresses can be forged:
// the sender's share binds senders that do not forge theirs, and the 32
// still bound the others. ctx is canceled when the server closes or
// the connection ends (Server.Disconnect); it has no deadline. A decision
// that blocks grants nothing and holds what this paragraph names until it
// returns.
//
// What does not let the operation start: an error; a panic (logged as
// application code that did not return normally); a call of
// runtime.Goexit, which ends the handling of the packet in hand (it is not
// answered, and the connection goes on, served by a new goroutine); and a
// nil error returned after Close was called or the connection ended
// ([ErrDecisionEnded]). A decision Close abandoned refuses, whatever f
// returns, and is not reported. f may call Server.Close: Close does not
// wait for f's own goroutine, and counts it as abandoned (see
// Server.Shutdown).
//
// The refusal, unless a *[RefusalError] selects another answer:
//   - OpConnection: the connection is closed;
//   - OpRegisterSession: encapsulation status 0x0002 (insufficient memory),
//     the answer of a full session table, so that a refused originator
//     learns nothing more;
//   - OpDiscovery: over TCP, encapsulation status 0x0001 (invalid or
//     unsupported command); over UDP, no answer;
//   - OpRequest: general status 0x0F (privilege violation, "a permission or
//     privilege check failed"); within a Multiple Service Packet the other
//     services go on and the packet answers 0x1E;
//   - OpForwardOpen and OpForwardClose: general status 0x0F with the
//     unsuccessful response's connection triad, counted among the
//     Connection Manager's other rejects.
//
// It is not asked for what the server answers to whoever asks or what
// ends a grant: NOP, UnRegisterSession, encapsulation packets that do not
// decode or that the protocol refuses (answered with their encapsulation
// status), a repeated Class 3 request answered with the previous reply,
// CIP messages that do not decode, requests to classes the server does
// not have (general status 0x05), and the I/O datagrams of an open
// connection, which its Forward_Open decided.
//
// What a decision grants: OpConnection, the TCP connection until it
// closes; OpRegisterSession, the session until UnRegisterSession, the
// connection's end or the inactivity timeout; OpDiscovery and OpRequest,
// the one answer or request; OpForwardOpen, the CIP connection until
// Forward_Close, its timeout, the end of its session (Class 3) or Close;
// OpForwardClose, the one close. A grant is not asked again. To end one,
// call Server.Disconnect (a connection and its session) or
// Server.CloseConnection (a CIP connection).
func WithAuthorizer(f Authorizer) Option {
	return func(o *options) error {
		o.authorizer = f
		return nil
	}
}

// authorize asks the Authorizer about op and reports the decision. ctx
// ends the decision: a nil returned after it was canceled refuses.
func (s *Server) authorize(ctx context.Context, op *Operation) error {
	f := s.opts.authorizer
	if f == nil {
		return nil
	}
	var err error
	if !s.callCtx(ctx, "Authorizer", func() { err = f(ctx, *op) }) {
		err = errDecisionFailed
	}
	if err == nil && (ctx.Err() != nil || s.ctx.Err() != nil) {
		err = ErrDecisionEnded
	}
	e := SecurityEvent{Kind: EventDecision, Peer: op.Peer, Command: op.Command, Packet: op.Packet, Op: op.Kind,
		Service: op.Request.Service, Class: op.Class, Instance: op.Instance, Err: err}
	if op.Kind == OpForwardClose {
		e.Connection = op.Connection
	}
	if op.Open != nil {
		e.Connection = ethernetip.ConnectionInfo{Class: op.Open.Class, Serial: op.Open.ForwardOpen.Serial,
			VendorID: op.Open.ForwardOpen.VendorID, OriginatorSerial: op.Open.ForwardOpen.OriginatorSerial,
			OTRPI: op.Open.OTRPI, TORPI: op.Open.TORPI, Path: op.Open.ForwardOpen.Path}
	}
	s.observeIn(workers.From(ctx), e)
	if err != nil {
		s.log.Info("operation refused by the authorizer", "operation", op.Kind.String(), "remote", addrString(op.Peer.Remote), "error", err)
	}
	return err
}

// refusalStatus returns the general and additional status of a refused CIP
// operation.
func refusalStatus(err error) (cip.GeneralStatus, []uint16) {
	if e, ok := errors.AsType[*RefusalError](err); ok && e.Status != 0 {
		return e.Status, append([]uint16(nil), e.Extended...)
	}
	return cip.StatusPrivilegeViolation, nil
}

// refusalEncap returns the encapsulation status of a refusal, def by
// default.
func refusalEncap(err error, def encap.Status) encap.Status {
	if e, ok := errors.AsType[*RefusalError](err); ok && e.Encap != 0 {
		return e.Encap
	}
	return def
}

// copyPath returns a copy of p that shares no memory with it.
func copyPath(p cip.Path) cip.Path {
	if p == nil {
		return nil
	}
	out := make(cip.Path, len(p))
	for i, seg := range p {
		switch v := seg.(type) {
		case cip.DataSegment:
			v.Data = clone(v.Data)
			out[i] = v
		case cip.PortSegment:
			v.Link = clone(v.Link)
			out[i] = v
		case cip.NetworkSegment:
			v.Data = clone(v.Data)
			out[i] = v
		default:
			out[i] = seg
		}
	}
	return out
}

func clone(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte{}, b...)
}

// viaKey keys the services that carry a request in its context.
type viaKey struct{}

// withVia returns ctx with svc added to the services that carry the
// requests of ctx; only when an Authorizer is set.
func (s *Server) withVia(ctx context.Context, svc cip.Service) context.Context {
	if s.opts.authorizer == nil {
		return ctx
	}
	prev, _ := ctx.Value(viaKey{}).([]cip.Service)
	return context.WithValue(ctx, viaKey{}, append(append([]cip.Service(nil), prev...), svc))
}

// decideRequest asks the Authorizer about the explicit request r, and
// returns the response that refuses it, or false when it is allowed.
func (s *Server) decideRequest(ctx context.Context, r *Request) (cip.Response, bool) {
	if s.opts.authorizer == nil {
		return cip.Response{}, false
	}
	op := Operation{Kind: OpRequest, Peer: r.Peer, Command: encap.CommandSendRRData,
		Request:   cip.Request{Service: r.Service, Path: copyPath(r.Path), Data: clone(r.Data)},
		Class:     cip.Class(0),
		Instance:  r.Instance,
		Attribute: r.Attribute, HasAttribute: r.HasAttribute,
		Symbolic:  r.Path.Symbolic(),
		Connected: r.Connected,
	}
	if c, ok := r.Path.Class(); ok && !op.Symbolic {
		op.Class = c
	}
	if e := exchangeOf(ctx); e != nil {
		op.Packet = e.packet
		if e.connID != 0 {
			op.Command, op.ConnID = encap.CommandSendUnitData, e.connID
		}
	}
	if via, ok := ctx.Value(viaKey{}).([]cip.Service); ok {
		op.Via = append([]cip.Service(nil), via...)
	}
	err := s.authorize(ctx, &op)
	if err == nil {
		return cip.Response{}, false
	}
	st, ext := refusalStatus(err)
	return cip.Response{Status: st, Extended: ext}, true
}

// SecurityEventKind is the kind of a [SecurityEvent].
type SecurityEventKind uint8

// The kinds of security events.
const (
	// EventConnectionRefused: an accepted TCP connection was closed before
	// it was served: the server holds the TCP connections WithMaxSessions
	// allows (Limit), or the Authorizer refused it (Err).
	EventConnectionRefused SecurityEventKind = iota + 1
	// EventHandshakeFailed: the TLS handshake of an accepted connection
	// failed (Err), and the connection was closed.
	EventHandshakeFailed
	// EventConnectionOpened: the server started serving a TCP connection,
	// after its handshake and its OpConnection decision.
	EventConnectionOpened
	// EventConnectionClosed: a TCP connection the server served ended,
	// after its stream was closed, its session unregistered and its Class
	// 3 connections closed. Err is why: nil for the peer closing it, the
	// server closing or Disconnect; the read error otherwise; an error
	// matching ethernetip.ErrCallbackExited when application code ended
	// the goroutine before the connection was served.
	EventConnectionClosed
	// EventSessionRegistered: a session is in the server's table (Peer has
	// its handle). The reply is written next: this is not a reply the peer
	// received.
	EventSessionRegistered
	// EventSessionRefused: a RegisterSession was refused with EncapStatus:
	// an unsupported protocol version or options, a connection with a
	// session already, the session table full (also EventLimit), or the
	// Authorizer (Err).
	EventSessionRefused
	// EventDecision: the Authorizer decided an operation (Op, and for a CIP
	// request Service, Class and Instance): Err nil allows, any other
	// refuses (ErrDecisionEnded for a decision returned too late). It is
	// reported after the decision and before the operation starts or its
	// refusal is answered: it is not the answer, which is decided and
	// written later.
	EventDecision
	// EventMalformed: input that breaks the encapsulation's framing,
	// structure or sequence: a packet with options, an unknown command, an
	// invalid session handle, an item list that does not decode, a CIP
	// message that does not decode, a SendUnitData for no connection of
	// the session. EncapStatus is the answer when there is one (0 when the
	// packet is discarded or answered with a CIP status); Err describes the
	// input. Datagrams of the UDP discovery port that do not decode are
	// reported too.
	EventMalformed
	// EventLimit: a limit of the server was reached (Limit), and what
	// exceeded it was refused or dropped.
	EventLimit
	// EventForwardOpenRefused: a Forward_Open or Large_Forward_Open was
	// refused with Status and Extended, for any reason (Err describes it:
	// the Connection Manager's checks, a limit, the Authorizer).
	// Connection has the triad and the class asked for. Reported when the
	// refusal is decided, before it is written.
	EventForwardOpenRefused
	// EventCIPConnectionOpened: a CIP connection (Connection) is registered
	// and, for I/O, its datagrams flow; the Forward_Open reply is built
	// and written next.
	EventCIPConnectionOpened
	// EventCIPConnectionClosed: a CIP connection (Connection) ended, after
	// it was stopped: by Forward_Close (Err nil), its timeout
	// (ethernetip.ErrTimeout), its session's end or its multicast
	// production's end (ethernetip.ErrConnectionLost), CloseConnection or
	// Close (ethernetip.ErrClosed). Peer is the originator that opened it.
	EventCIPConnectionClosed
	// EventCallbackExited: application code called on one of the server's
	// goroutines ended it with runtime.Goexit (Err matches
	// ethernetip.ErrCallbackExited). The packet in hand is not answered;
	// the connection goes on, served by a new goroutine. Reported for the
	// connection's goroutine and for a UDP discovery decision's goroutine.
	EventCallbackExited
)

// String returns the kind's name, for example "decision".
func (k SecurityEventKind) String() string {
	switch k {
	case EventConnectionRefused:
		return "connection-refused"
	case EventHandshakeFailed:
		return "handshake-failed"
	case EventConnectionOpened:
		return "connection-opened"
	case EventConnectionClosed:
		return "connection-closed"
	case EventSessionRegistered:
		return "session-registered"
	case EventSessionRefused:
		return "session-refused"
	case EventDecision:
		return "decision"
	case EventMalformed:
		return "malformed"
	case EventLimit:
		return "limit"
	case EventForwardOpenRefused:
		return "forward-open-refused"
	case EventCIPConnectionOpened:
		return "cip-connection-opened"
	case EventCIPConnectionClosed:
		return "cip-connection-closed"
	case EventCallbackExited:
		return "callback-exited"
	default:
		return fmt.Sprintf("SecurityEventKind(%d)", uint8(k))
	}
}

// Limit names a limit of the server, in an EventLimit.
type Limit uint8

// The limits.
const (
	// LimitTCPConnections: the TCP connections WithMaxSessions bounds
	// (2n+16); the new connection is closed before it is reported. At most
	// one report is in flight: connections refused while it runs are
	// counted and reported together by the next one (SecurityEvent.Count).
	LimitTCPConnections Limit = iota + 1
	// LimitSessions: WithMaxSessions; RegisterSession answers 0x0002.
	LimitSessions
	// LimitConnections: WithMaxConnections; Forward_Open answers
	// 0x01/0x0113.
	LimitConnections
	// LimitConnectionsPerOriginator: WithMaxConnectionsPerOriginator, the
	// share of one source; Forward_Open answers 0x01/0x0113.
	LimitConnectionsPerOriginator
	// LimitPacketSize: WithMaxPacket; the packet is answered 0x0065 and
	// the connection closed.
	LimitPacketSize
	// LimitPendingDiscovery: the delayed UDP ListIdentity replies waiting
	// (256); the request is not answered.
	LimitPendingDiscovery
	// LimitEmbeddedServices: the services of one Multiple Service Packet
	// (1000); it answers 0x02.
	LimitEmbeddedServices
	// LimitDiscoveryDecisions: the Authorizer's decisions on UDP discovery
	// requests in progress (32); the request is not answered.
	LimitDiscoveryDecisions
	// LimitDiscoveryDecisionsPerSender: the Authorizer's decisions on UDP
	// discovery requests in progress for the request's sender, its IPv4
	// address or the /64 of its IPv6 address (4, an eighth of
	// LimitDiscoveryDecisions); the request is not answered.
	LimitDiscoveryDecisionsPerSender
	// LimitTCPConnectionsPerSource: the TCP connections of one source, its
	// IPv4 address or the /64 of its IPv6 address (see
	// WithMaxSessionsPerSource); the new connection is closed before it is
	// reported, and reported as LimitTCPConnections is, at most one report
	// in flight (SecurityEvent.Count).
	LimitTCPConnectionsPerSource
	// LimitSessionsPerSource: WithMaxSessionsPerSource; RegisterSession
	// answers 0x0002.
	LimitSessionsPerSource
)

// String returns the limit's name, for example "sessions".
func (l Limit) String() string {
	switch l {
	case LimitTCPConnections:
		return "tcp-connections"
	case LimitSessions:
		return "sessions"
	case LimitConnections:
		return "connections"
	case LimitConnectionsPerOriginator:
		return "connections-per-originator"
	case LimitPacketSize:
		return "packet-size"
	case LimitPendingDiscovery:
		return "pending-discovery"
	case LimitEmbeddedServices:
		return "embedded-services"
	case LimitDiscoveryDecisions:
		return "discovery-decisions"
	case LimitDiscoveryDecisionsPerSender:
		return "discovery-decisions-per-sender"
	case LimitTCPConnectionsPerSource:
		return "tcp-connections-per-source"
	case LimitSessionsPerSource:
		return "sessions-per-source"
	default:
		return fmt.Sprintf("Limit(%d)", uint8(l))
	}
}

// SecurityEvent is a security-relevant fact the server detected. It names
// what happened at the stage its kind documents, no later one: a decision
// is not an answer sent, and a connection opened is not a reply the
// originator received.
type SecurityEvent struct {
	Kind SecurityEventKind
	// Peer is what the server knows of the originator: Remote always (nil
	// when it is not known), Conn for an event of a TCP connection, Session
	// once registered.
	Peer Peer
	// Command is the encapsulation command concerned, 0 when none.
	Command encap.Command
	// Packet is the number of the encapsulation packet on its connection
	// (as Operation.Packet), 0 when the event is not about one. Peer.Conn
	// and Packet identify a request for the life of the server.
	Packet uint64
	// Op is the class of operation of an EventDecision.
	Op OperationKind
	// Service, Class and Instance are the CIP request concerned (an
	// EventDecision of a CIP operation, an EventForwardOpenRefused, an
	// EventLimit of a Multiple Service Packet).
	Service  cip.Service
	Class    cip.Class
	Instance uint32
	// Connection is the CIP connection of an EventCIPConnectionOpened or
	// Closed, the one an OpForwardClose would close, or what is known of
	// the one a Forward_Open asked for (its triad, class and intervals).
	Connection ethernetip.ConnectionInfo
	// Status and Extended are the CIP answer of an
	// EventForwardOpenRefused.
	Status   cip.GeneralStatus
	Extended []uint16
	// EncapStatus is the encapsulation status answered, when there is one.
	EncapStatus encap.Status
	// Limit is the limit of an EventLimit.
	Limit Limit
	// Count is the number of TCP connections an EventLimit or
	// EventConnectionRefused of LimitTCPConnections reports: those refused
	// since the previous report of that limit, at least 1. Peer.Remote is
	// then the address of the latest. 0 for other events.
	Count uint64
	// Err is the reason of a refusal or failure, nil otherwise.
	Err error
}

// WithSecurityEvents makes the server report the security events of
// [SecurityEventKind] to f. f is called synchronously on the goroutine
// that detected the event: the TCP connection's for most (while it runs,
// that connection waits), a goroutine of its own for the events of the
// UDP socket (malformed datagrams, discovery limits; at most 64 wait, and
// those beyond are dropped and counted, Server.DroppedEvents), the
// decision's goroutine for the EventDecision of a UDP discovery request,
// the goroutine of a connection refused at LimitTCPConnections, after that
// connection closed (one report at a time, see SecurityEvent.Count), the
// server's lane of connection-end events for the EventCIPConnectionClosed
// of a connection that timed out, that ended with its TCP connection or
// that Close or Shutdown ended, and for the EventConnectionClosed,
// EventConnectionRefused and EventHandshakeFailed of a TCP connection that
// ended while the server serves (one call at a time, never on the timer,
// the I/O connection or the TCP connection that ended, nor on the caller
// of Close; at most 64 wait, and those beyond are dropped and counted,
// Server.DroppedEvents; the metrics hooks of those connections run on
// another goroutine, so a hook that blocks delays none of these events),
// and the caller's for Disconnect and
// CloseConnection. Every one of these goroutines, apart from the caller's,
// is the server's: Close and Shutdown wait for a call in progress within
// their bound and count it as abandoned past it (Server.Abandoned), and f
// is not called on them once Shutdown returned. Close or Shutdown called
// from f does not wait for f's own goroutine (see Server.Shutdown). It
// must return at once; an application that forwards the events owns the
// queue, its bound and the count of what it drops. A panic in f is logged and changes
// nothing the server does; a call of runtime.Goexit ends the handling of
// the packet in hand, as in any callback. The event is a copy.
func WithSecurityEvents(f func(SecurityEvent)) Option {
	return func(o *options) error {
		o.events = f
		return nil
	}
}

// observe reports e to WithSecurityEvents.
func (s *Server) observe(e SecurityEvent) { s.observeIn(nil, e) }

// observeIn reports e to WithSecurityEvents on the goroutine of the worker
// w (see callIn).
func (s *Server) observeIn(w *workers.Worker, e SecurityEvent) {
	if f := s.opts.events; f != nil {
		s.callIn(w, "SecurityEvents", func() { f(e) })
	}
}

// observeCtx reports e about the request whose context is ctx.
func (s *Server) observeCtx(ctx context.Context, e SecurityEvent) {
	if s.opts.events == nil {
		return
	}
	if x := exchangeOf(ctx); x != nil && x.sess != nil {
		e.Peer, e.Packet = x.sess.peer(), x.packet
		if e.Command == 0 {
			e.Command = encap.CommandSendRRData
			if x.connID != 0 {
				e.Command = encap.CommandSendUnitData
			}
		}
	}
	s.observeIn(workers.From(ctx), e)
}
