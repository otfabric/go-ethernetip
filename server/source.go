// SPDX-License-Identifier: MIT

package server

import (
	"net"
	"net/netip"
)

// A source is what one peer's share of a pool of the server counts
// against: its IPv4 address (an IPv4-mapped IPv6 address counts as the
// IPv4 address) or the /64 of its IPv6 address, which one host commonly
// holds whole. The zero netip.Prefix, which no address maps to, is the one
// source of the connections whose remote address is not a TCP or UDP
// address with an IP address (an application's listener, UseListeners):
// they share one share, and none goes without.
func sourceOf(a net.Addr) netip.Prefix { return discoverySender(remoteIP(a)) }

// source returns the source of the remote address a (sourceOf), or what
// a test makes of it (options.sourceFn).
func (s *Server) source(a net.Addr) netip.Prefix {
	if s.opts.sourceFn != nil {
		return s.opts.sourceFn(a)
	}
	return sourceOf(a)
}

// shares are the shares of one source of the server's pools
// (options.shares).
type shares struct {
	sessions int // registered sessions (LimitSessionsPerSource)
	tcp      int // TCP connections (LimitTCPConnectionsPerSource)
	cip      int // CIP connections (LimitConnectionsPerOriginator)
}

// sourceCount is what one source holds of the server's pools; s.mu
// guards it.
type sourceCount struct {
	tcp, sessions int
}

// takeTCPLocked takes a TCP connection place of src, and reports the limit
// that leaves none, 0 when it took one; s.mu is held.
func (s *Server) takeTCPLocked(src netip.Prefix) Limit {
	if len(s.conns) >= s.maxTCPConns() {
		return LimitTCPConnections
	}
	c := s.bySource[src]
	if c == nil {
		c = &sourceCount{}
		s.bySource[src] = c
	}
	if c.tcp >= s.shares.tcp {
		return LimitTCPConnectionsPerSource
	}
	c.tcp++
	return 0
}

// sessionLimitLocked returns the limit that leaves no room for a session
// of src, 0 when there is room; s.mu is held.
func (s *Server) sessionLimitLocked(src netip.Prefix) Limit {
	if len(s.sessions) >= s.opts.maxSessions {
		return LimitSessions
	}
	if c := s.bySource[src]; c != nil && c.sessions >= s.shares.sessions {
		return LimitSessionsPerSource
	}
	return 0
}

// countSessionLocked counts a session registered by src, whose
// connection holds one of src's TCP connection places; s.mu is held.
func (s *Server) countSessionLocked(src netip.Prefix) { s.bySource[src].sessions++ }

// releaseLocked gives back what src held: tcp TCP connection places and
// sessions sessions; s.mu is held.
func (s *Server) releaseLocked(src netip.Prefix, tcp, sessions int) {
	c := s.bySource[src]
	if c == nil {
		return
	}
	c.tcp -= tcp
	c.sessions -= sessions
	if c.tcp <= 0 && c.sessions <= 0 {
		delete(s.bySource, src)
	}
}
