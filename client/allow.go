// SPDX-License-Identifier: MIT

package client

import (
	"fmt"
	"slices"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// The client's local allow-lists: what it may send, checked before
// anything is sent. Each is unset by default (everything may be sent) and,
// set with an empty list, allows nothing of its kind.

// sentCommands are the encapsulation commands a Client sends, the ones
// WithAllowedCommands takes.
var sentCommands = []encap.Command{
	encap.CommandRegisterSession, encap.CommandUnRegisterSession,
	encap.CommandListIdentity, encap.CommandListServices, encap.CommandListInterfaces,
	encap.CommandSendRRData, encap.CommandSendUnitData,
}

// WithAllowedCommands restricts the encapsulation commands the client
// sends to commands, which must be among those a Client sends:
// RegisterSession, UnRegisterSession, ListIdentity, ListServices,
// ListInterfaces, SendRRData and SendUnitData. What another command would
// carry is refused with a *[RefusedError] (it matches
// ethernetip.ErrRefused) before anything is sent, and reported to
// WithSecurityEvents:
//
//   - RegisterSession: [Client.Connect] (and so [Dial] and every
//     reconnection of WithAutoReconnect) fails before it dials, with an
//     error that also matches ethernetip.ErrConnectFailed. The client can
//     then send nothing.
//   - UnRegisterSession: [Client.Close] closes the TCP connection without
//     it, which ends the session at the target too; Close still returns
//     nil.
//   - ListIdentity, ListServices, ListInterfaces: the Client methods of the
//     same names.
//   - SendRRData: every unconnected request ([Client.Do], DoRoute, every
//     helper built on them, Forward_Open and Forward_Close included, and so
//     [Client.OpenConnection], [Conn.Close] and the scanner's I/O
//     connections), without a RequestMetrics report.
//   - SendUnitData: the requests of a Class 3 [Conn], without a
//     RequestMetrics report.
//
// The package functions [Discover] and [ListIdentity] send ListIdentity
// over UDP without a Client and are not covered, nor are the I/O datagrams
// of the scanner, which are not encapsulation packets (see
// [WithAllowedConnections] for the connections that carry them). Without
// the option every command may be sent; with an empty list none may.
func WithAllowedCommands(commands ...encap.Command) Option {
	return func(o *options) error {
		a := make(map[encap.Command]bool, len(commands))
		for _, cmd := range commands {
			if !slices.Contains(sentCommands, cmd) {
				return invalidOption("allowed command %s: a client never sends it", cmd)
			}
			a[cmd] = true
		}
		o.allowedCmds = a
		return nil
	}
}

// WithAllowedConnections restricts the connections the client opens with
// Forward_Open or Large_Forward_Open (Class 3 connections of
// [Client.OpenConnection], I/O connections of the scanner, and any other)
// to those whose connection path addresses one of paths. Two paths address
// the same when their logical and symbolic segments (class, instance,
// connection points, attribute, member, symbol names) are the same, in the
// same order; port segments (the route, WithRoute included), the
// electronic key, network segments and data segments (configuration data)
// are not compared. An I/O path is the Assembly class, the configuration
// instance and the two connection points, for example
//
//	cip.Path{cip.ClassSegment(cip.ClassAssembly), cip.InstanceSegment(151),
//		cip.ConnectionPointSegment(150), cip.ConnectionPointSegment(100)}
//
// and the Class 3 path of OpenConnection is the Message Router,
// cip.MessageRouterPath(). Every Forward_Open the client sends is checked,
// whether built by [Client.ForwardOpen] or carried by a request given to
// [Client.Do], DoRoute or [Conn.Do] (in an Unconnected_Send or a Multiple
// Service Packet). One that is not allowed, one that does not decode, and a
// request that carries others and does not decode, are refused with a *[RefusedError] (it matches ethernetip.ErrRefused) before
// anything is sent, without a RequestMetrics report, and reported to
// WithSecurityEvents. The check runs once per Forward_Open: the I/O
// datagrams of an open connection cost nothing more. Forward_Close is not
// checked: it ends a connection. A path with no logical or symbolic
// segment is an invalid option. Without the option every connection may
// be opened; with an empty list none may.
func WithAllowedConnections(paths ...cip.Path) Option {
	return func(o *options) error {
		a := make([]cip.Path, 0, len(paths))
		for _, p := range paths {
			ap := applicationPath(p)
			if len(ap) == 0 {
				return invalidOption("allowed connection path %v addresses nothing", p)
			}
			a = append(a, ap)
		}
		o.allowedConns = &a
		return nil
	}
}

// applicationPath returns the logical and symbolic segments of p, the
// segments WithAllowedConnections compares.
func applicationPath(p cip.Path) cip.Path {
	var out cip.Path
	for _, s := range p {
		switch s := s.(type) {
		case cip.LogicalSegment:
			// The width of the value is the encoding's, not the address.
			out = append(out, cip.LogicalSegment{Type: s.Type, Value: s.Value})
		case cip.SymbolSegment:
			out = append(out, s)
		}
	}
	return out
}

// AllowList names a client's allow-list.
type AllowList uint8

// The client's allow-lists.
const (
	// ListCommands is WithAllowedCommands.
	ListCommands AllowList = iota + 1
	// ListServices is WithAllowedServices.
	ListServices
	// ListConnections is WithAllowedConnections.
	ListConnections
)

// String returns the name of the option, for example
// "WithAllowedCommands".
func (l AllowList) String() string {
	switch l {
	case ListCommands:
		return "WithAllowedCommands"
	case ListServices:
		return "WithAllowedServices"
	case ListConnections:
		return "WithAllowedConnections"
	default:
		return fmt.Sprintf("AllowList(%d)", uint8(l))
	}
}

// RefusedError reports something the client refused to send because one of
// its allow-lists does not allow it. Nothing of it was sent. It matches
// ethernetip.ErrRefused.
type RefusedError struct {
	// List is the allow-list that refused.
	List AllowList
	// Command is the encapsulation command refused (ListCommands), or the
	// one that would have carried the request (SendRRData, SendUnitData).
	Command encap.Command
	// Service is the CIP service refused (ListServices) or the
	// Forward_Open whose connection was refused (ListConnections); 0 for
	// ListCommands, and for a request too deep to check.
	Service cip.Service
	// Path is, for ListConnections, the connection path of the
	// Forward_Open as it would have been sent (the route included), a copy;
	// nil otherwise.
	Path cip.Path
	// Err is why the request could not be checked: a Multiple Service
	// Packet, an Unconnected_Send, an embedded request or a Forward_Open
	// that does not decode. nil when what was refused is not on the list.
	Err error

	reason string
}

// Error describes the refusal, for example "ethernetip: refused: service
// 0x10 (Set_Attribute_Single) is not among WithAllowedServices".
func (e *RefusedError) Error() string {
	msg := ethernetip.ErrRefused.Error() + ": " + e.reason
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Is makes a RefusedError match ethernetip.ErrRefused.
func (e *RefusedError) Is(target error) bool { return target == ethernetip.ErrRefused }

// Unwrap returns Err.
func (e *RefusedError) Unwrap() error { return e.Err }

// SecurityEventKind is the kind of a client's [SecurityEvent].
type SecurityEventKind uint8

// The kinds of a client's security events.
const (
	// EventRefused: an allow-list refused something before it was sent
	// (Err is the *RefusedError). It is reported when the refusal is
	// decided: nothing of it was sent, and the caller gets the same error
	// next, except for UnRegisterSession, which Close leaves out and
	// reports after the session ended.
	EventRefused SecurityEventKind = iota + 1
	// EventHandshakeFailed: the TLS handshake of a connection the client
	// dialed (WithTLS) failed, and the connection was closed before
	// anything else was sent on it. Err is the handshake's error: it
	// matches *tls.CertificateVerificationError when the client did not
	// verify the target's certificate, tls.AlertError when the target
	// refused the handshake, and the context's error when it timed out or
	// was canceled. It is reported for Connect, Dial and every
	// reconnection, before the caller gets an error that matches
	// ErrConnectFailed and wraps the same error; Session and ConnID are 0.
	EventHandshakeFailed
	// EventMalformed: the target sent something that does not decode.
	// Either a reply to a request (Session is the session it came on,
	// ConnID the O->T connection ID of a Class 3 request, Count 1),
	// reported on the caller of the request before it gets an error that
	// matches ErrProtocol and wraps Err; or SendUnitData packets the
	// session's reader dropped (DropStats.Malformed), reported off the
	// reader on a goroutine of the client's, coalesced as OnDecodeError is:
	// Count is the number of packets the event covers, Err the latest's
	// error, Session the session they came on, and ConnID 0.
	EventMalformed
)

// String returns the kind's name: "refused", "handshake-failed" or
// "malformed".
func (k SecurityEventKind) String() string {
	switch k {
	case EventRefused:
		return "refused"
	case EventHandshakeFailed:
		return "handshake-failed"
	case EventMalformed:
		return "malformed"
	default:
		return fmt.Sprintf("SecurityEventKind(%d)", uint8(k))
	}
}

// SecurityEvent is a security-relevant fact of a client.
type SecurityEvent struct {
	Kind SecurityEventKind
	// Target is the target's address, as the client dials it
	// ([Client.Addr]).
	Target string
	// Session is the handle of the session the refused packet would have
	// been sent on ([Client.Session]); 0 when there is none, as for a
	// refused RegisterSession. It is the target's, unique among its
	// sessions while this one lasts.
	Session uint32
	// ConnID is the O->T connection ID of the Class 3 connection a refused
	// SendUnitData would have been sent on ([ethernetip.ConnectionInfo]);
	// 0 otherwise.
	ConnID uint32
	// Count is the number of packets an EventMalformed covers; 0 for the
	// other kinds.
	Count uint64
	// Err is the reason: for EventRefused, a *RefusedError; for
	// EventHandshakeFailed, the handshake's error; for EventMalformed, the
	// decoding error (of the latest packet).
	Err error
}

// WithSecurityEvents makes the client report its security events
// ([SecurityEventKind]) to f. f is called synchronously on the goroutine
// that tried to send: the caller of the request, of Connect or of Close,
// or a scanner's reconnecting goroutine; for packets the session's reader
// dropped (EventMalformed), on the goroutine of the client's that reports
// them, which Close waits for within its bound. It must return at once; an
// application that forwards the events owns the queue, its bound and the
// count of what it drops. A panic in f is logged and changes nothing the
// client does; a call of runtime.Goexit ends the caller's goroutine, after
// nothing was sent. The event is a copy. Unset, a refusal costs nothing
// more than its error.
func WithSecurityEvents(f func(SecurityEvent)) Option {
	return func(o *options) error {
		o.events = f
		return nil
	}
}

// observe reports ev to WithSecurityEvents.
func (c *Client) observe(ev SecurityEvent) {
	if f := c.opts.events; f != nil {
		ev.Target = c.addr
		c.call("SecurityEvents", func() { f(ev) })
	}
}

// refuse reports e to WithSecurityEvents and returns it.
func (c *Client) refuse(e *RefusedError, session, connID uint32) error {
	c.observe(SecurityEvent{Kind: EventRefused, Session: session, ConnID: connID, Err: e})
	return e
}

// commandRefused returns the refusal of cmd by WithAllowedCommands, or nil
// when it may be sent.
func (c *Client) commandRefused(cmd encap.Command) *RefusedError {
	if c.opts.allowedCmds == nil || c.opts.allowedCmds[cmd] {
		return nil
	}
	return &RefusedError{List: ListCommands, Command: cmd,
		reason: fmt.Sprintf("command %s (0x%04X) is not among WithAllowedCommands", cmd, uint16(cmd))}
}

// permitCommand checks cmd against WithAllowedCommands and reports a
// refusal.
func (c *Client) permitCommand(cmd encap.Command) error {
	if e := c.commandRefused(cmd); e != nil {
		return c.refuse(e, c.Session(), 0)
	}
	return nil
}

// maxCarried bounds how deep permitted looks into requests carried by
// requests (a Multiple Service Packet in an Unconnected_Send ...); deeper
// ones are refused.
const maxCarried = 8

// permitted checks a request the client is about to send with cmd (on the
// Class 3 connection connID, for SendUnitData) against WithAllowedCommands,
// and req and every request it carries against WithAllowedServices and
// WithAllowedConnections, and reports a refusal.
func (c *Client) permitted(cmd encap.Command, req cip.Request, connID uint32) error {
	o := &c.opts
	if o.allowedCmds == nil && o.allowed == nil && o.allowedConns == nil {
		return nil
	}
	e := c.commandRefused(cmd)
	if e == nil && (o.allowed != nil || o.allowedConns != nil) {
		e = o.permittedIn(req, 0)
	}
	if e == nil {
		return nil
	}
	e.Command = cmd
	return c.refuse(e, c.Session(), connID)
}

// permittedIn checks req, carried depth deep, against WithAllowedServices
// and WithAllowedConnections, and returns the refusal or nil.
func (o *options) permittedIn(req cip.Request, depth int) *RefusedError {
	if o.allowed != nil && !o.allowed[req.Service] {
		return &RefusedError{List: ListServices, Service: req.Service,
			reason: fmt.Sprintf("service 0x%02X (%s) is not among WithAllowedServices", uint8(req.Service), req.Service)}
	}
	// The list whose check needs what req carries: the services, or the
	// connections only.
	list := ListServices
	if o.allowed == nil {
		list = ListConnections
	}
	if depth >= maxCarried {
		return &RefusedError{List: list, reason: fmt.Sprintf("requests carried %d deep", depth)}
	}
	class, _ := req.Path.Class()
	switch {
	case req.Service == cip.ServiceMultipleServicePacket:
		parts, err := cip.SplitMultiple(req.Data)
		if err != nil {
			return &RefusedError{List: list, Service: req.Service, reason: "Multiple Service Packet that does not decode", Err: err}
		}
		for _, p := range parts {
			inner, err := cip.DecodeRequest(p)
			if err != nil {
				return &RefusedError{List: list, Service: req.Service, reason: "embedded request that does not decode", Err: err}
			}
			if e := o.permittedIn(inner, depth+1); e != nil {
				return e
			}
		}
	case req.Service == cip.ServiceUnconnectedSend && class == cip.ClassConnectionManager:
		us, err := cip.DecodeUnconnectedSend(req.Data)
		if err != nil {
			return &RefusedError{List: list, Service: req.Service, reason: "Unconnected_Send that does not decode", Err: err}
		}
		return o.permittedIn(us.Request, depth+1)
	case (req.Service == cip.ServiceForwardOpen || req.Service == cip.ServiceLargeForwardOpen) &&
		class == cip.ClassConnectionManager && o.allowedConns != nil:
		return o.connectionRefused(req)
	}
	return nil
}

// connectionRefused checks the Forward_Open req against
// WithAllowedConnections.
func (o *options) connectionRefused(req cip.Request) *RefusedError {
	fo, err := cip.DecodeForwardOpen(req.Data, req.Service == cip.ServiceLargeForwardOpen)
	if err != nil {
		return &RefusedError{List: ListConnections, Service: req.Service, reason: "Forward_Open that does not decode", Err: err}
	}
	ap := applicationPath(fo.Path)
	for _, p := range *o.allowedConns {
		if slices.Equal(ap, p) {
			return nil
		}
	}
	return &RefusedError{List: ListConnections, Service: req.Service, Path: fo.Path,
		reason: fmt.Sprintf("%s of connection path %v is not among WithAllowedConnections", cip.ServiceName(cip.ClassConnectionManager, req.Service), fo.Path)}
}
