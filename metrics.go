// SPDX-License-Identifier: MIT

package ethernetip

import (
	"net"
	"net/netip"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// Metrics is an optional callback interface for observing the sessions and
// the traffic of a client or a server. A nil Metrics disables collection.
//
// The methods are called synchronously on the protocol path, possibly from
// several goroutines at once; implementations must be safe for concurrent
// use and must not block. Increment a counter (sync/atomic), or hand the
// value on without waiting: a send in a select with a default case, which
// drops the value when the receiver is behind, and counts what it drops:
//
//	select {
//	case ch <- v:
//	default:
//		dropped.Add(1) // ch is full: v is not delivered
//	}
//
// A plain send on a buffered channel is not enough: once the channel is
// full it blocks, and so does the library's goroutine that called the
// method, with the traffic it serves. Where a method is called off the
// protocol path ([IOMetrics]), its documentation says so.
//
// Embed [NopMetrics] to implement only the callbacks you need and to stay
// compatible when methods are added.
type Metrics interface {
	// OnConnect is called when a TCP connection is established (client)
	// or accepted (server).
	OnConnect(remote net.Addr)

	// OnDisconnect is called when a TCP connection ends. err is nil when
	// the application closed it (a client's Close; a server's Close or
	// Disconnect) and, on a server, when the peer closed it; otherwise it
	// is why the connection ended.
	OnDisconnect(remote net.Addr, err error)

	// OnPacketSent is called after an encapsulation packet was written.
	// size is its length on the wire in octets.
	OnPacketSent(remote net.Addr, cmd encap.Command, size int)

	// OnPacketReceived is called for every encapsulation packet read. On
	// a client it is not called on the session's reader: the reader puts
	// the packet in a ring of 1024, and a goroutine of the client's calls
	// the hook for each, in order; packets that find the ring full are not
	// reported and are counted (client.DropStats.ReportsDropped). Count,
	// or hand the value on without waiting (see [Metrics]):
	//
	//	func (m *myMetrics) OnPacketReceived(_ net.Addr, _ encap.Command, size int) {
	//		m.received.Add(uint64(size)) // an atomic.Uint64
	//	}
	OnPacketReceived(remote net.Addr, cmd encap.Command, size int)

	// OnDecodeError is called when a packet, a common packet format or a
	// CIP message could not be decoded and was dropped or refused. For a
	// packet the client's session reader drops, it is not called on the
	// reader: the drop is counted (client.Client.Drops) and reported off
	// the reader, one call for the malformed packets since the previous
	// call, with the latest error.
	OnDecodeError(remote net.Addr, err error)
}

// NopMetrics is a [Metrics] that does nothing. Embed it in your own type.
type NopMetrics struct{}

// OnConnect does nothing.
func (NopMetrics) OnConnect(net.Addr) {}

// OnDisconnect does nothing.
func (NopMetrics) OnDisconnect(net.Addr, error) {}

// OnPacketSent does nothing.
func (NopMetrics) OnPacketSent(net.Addr, encap.Command, int) {}

// OnPacketReceived does nothing.
func (NopMetrics) OnPacketReceived(net.Addr, encap.Command, int) {}

// OnDecodeError does nothing.
func (NopMetrics) OnDecodeError(net.Addr, error) {}

// RequestMetrics is an optional extension of [Metrics] for a client. When
// the value given to client.WithMetrics also implements it, the client
// reports every explicit request.
type RequestMetrics interface {
	// OnRequest is called before a request is sent.
	OnRequest(remote net.Addr, service cip.Service)

	// OnRequestDone is called with the outcome. err is nil on success;
	// classify failures with errors.Is and errors.As (*CIPError,
	// ErrTimeout, ...).
	OnRequestDone(remote net.Addr, service cip.Service, duration time.Duration, err error)
}

// ServerMetrics is an optional extension of [Metrics] for a server. When
// the value given to server.WithMetrics also implements it, the server
// reports every request it handled and every connection it opened, closed
// or lost.
type ServerMetrics interface {
	// OnHandled is called after an explicit request was handled, with its
	// general status.
	OnHandled(remote net.Addr, service cip.Service, status cip.GeneralStatus, duration time.Duration)

	// OnConnectionOpened is called when the Connection Manager registered
	// the connection a Forward_Open opens (an I/O connection's datagrams
	// flow), before the Forward_Open reply is written: not when the
	// originator received it.
	OnConnectionOpened(remote net.Addr, info ConnectionInfo)

	// OnConnectionClosed is called when a connection ends: by Forward_Close
	// (err nil), by timeout (ErrTimeout), with its session or its multicast
	// production (ErrConnectionLost), on Close or Server.CloseConnection
	// (ErrClosed). For a timeout it is called on the server's report lane,
	// one call at a time, not on the goroutine that detected the timeout
	// (see server.WithSecurityEvents and server.Server.DroppedReports).
	OnConnectionClosed(remote net.Addr, info ConnectionInfo, err error)
}

// IOMetrics is an optional extension of [Metrics] for implicit (Class 0/1)
// traffic, for a scanner or a server.
//
// No method is called on the I/O endpoint's cyclic goroutines (the one
// that receives the datagrams of every connection of the endpoint, and
// each connection's production goroutine, which a multicast production
// shares among its listeners): a method that blocks delays only the
// calls of IOMetrics after it, never the I/O of a connection or its
// timeout.
type IOMetrics interface {
	// OnIOSent is called after an I/O datagram was sent. The cyclic
	// goroutines put each datagram sent or received in a queue of the
	// endpoint's, without blocking or allocating; a goroutine of the
	// endpoint's own calls OnIOSent and OnIOReceived, one call at a time,
	// one call per datagram, in the order the datagrams were put. At most
	// 1024 datagrams wait for their call: those beyond are not reported,
	// and are counted (implicit.EndpointStats.IOReportsDropped), as are
	// those still waiting when the endpoint closes. The connections'
	// counters (implicit.Connection.Stats) count every datagram. The
	// endpoint's Close and Shutdown wait for a call in progress within
	// their bound (implicit.WithCloseTimeout) and past it count it
	// (implicit.Endpoint.Abandoned); no call starts once they returned.
	// size is that of the whole datagram, its common packet format and
	// sequence numbers included.
	OnIOSent(connID uint32, size int)

	// OnIOReceived is called for every I/O datagram accepted for a
	// connection, off the cyclic goroutines as OnIOSent is; size is
	// OnIOSent's.
	OnIOReceived(connID uint32, size int)

	// OnIODropped reports I/O datagrams that were dropped (the reasons of
	// implicit.DropMalformed and the other Drop constants: malformed,
	// unknown connection ID, wrong source, wrong size, stale sequence
	// number); remote is the source of the latest. It is called on a
	// goroutine of the endpoint's own, one call at a time, never on the
	// goroutine that receives the datagrams. Drops of a reason that occur
	// while a call is in progress or waits are reported together by one
	// later call: the calls are at most as many as the drops, and
	// implicit.EndpointStats.DropReportsCoalesced counts the drops not
	// reported by a call of their own. The endpoint's and the connections'
	// counters (implicit.Endpoint.Stats, implicit.Connection.Stats) count
	// every drop; implicit.EndpointStats.DropReportsDropped counts those
	// no call reported because the endpoint closed first. An OnIODropped
	// that blocks delays only the next OnIODropped calls; Close waits for
	// one in progress as for OnIOSent.
	OnIODropped(remote net.Addr, reason string)
}

// IODropConnMetrics is implemented by an IOMetrics that also wants the
// connection ID of the dropped I/O datagrams: an endpoint then calls
// OnIODroppedConn in place of OnIODropped, on the same goroutine, with the
// same coalescing and accounting.
type IODropConnMetrics interface {
	// OnIODroppedConn is OnIODropped with the connection ID of the latest
	// drop of reason, as the datagram carried it (also an unknown one,
	// implicit.DropUnknownConnection), and 0 for a datagram that does not
	// decode (implicit.DropMalformed).
	OnIODroppedConn(remote net.Addr, connID uint32, reason string)
}

// ConnectionInfo describes a CIP connection for metrics and logs.
type ConnectionInfo struct {
	// Class is the transport class (0, 1 or 3).
	Class uint8
	// OTConnID and TOConnID are the network connection IDs.
	OTConnID, TOConnID uint32
	// Serial, VendorID and OriginatorSerial identify the connection (its
	// connection triad).
	Serial           uint16
	VendorID         uint16
	OriginatorSerial uint32
	// OTRPI and TORPI are the actual packet intervals.
	OTRPI, TORPI time.Duration
	// Path is the connection path.
	Path cip.Path
	// Group is the multicast address of the T->O data, when it is
	// multicast.
	Group netip.Addr
}
