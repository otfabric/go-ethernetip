// SPDX-License-Identifier: MIT

package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
)

// Option configures a [Server].
type Option func(*options) error

// Interface describes the network interface the TCP/IP Interface and
// Ethernet Link objects report. It does not change how the server listens.
type Interface struct {
	IP         netip.Addr
	Mask       netip.Addr
	Gateway    netip.Addr
	NameServer netip.Addr
	DomainName string
	HostName   string
	MAC        [6]byte
	// SpeedMbps is the interface speed; zero means 100.
	SpeedMbps uint32
}

type options struct {
	identity     cip.Identity
	logger       ethernetip.Logger
	metrics      ethernetip.Metrics
	tls          *tls.Config
	maxSessions  int
	maxPerSource int // WithMaxSessionsPerSource; 0: the default
	// sourceFn replaces sourceOf; only tests set it.
	sourceFn          func(net.Addr) netip.Prefix
	maxConnections    int
	maxPerOriginator  int // 0: the default
	maxPacket         int
	inactivity        time.Duration
	ioAddr            string
	slot              int
	iface             Interface
	minRPI, maxRPI    time.Duration
	discoveryDelayMax time.Duration
	runIdleOT         bool
	runIdleTO         bool
	onReset           func(resetType uint8) cip.GeneralStatus
	authorizer        Authorizer
	events            func(SecurityEvent)
	closeTimeout      time.Duration
}

// DefaultIdentity returns the identity of a server built without WithIdentity:
// an unregistered vendor (0xFFFF), a communications adapter.
func DefaultIdentity() cip.Identity {
	return cip.Identity{
		VendorID:     0xFFFF,
		DeviceType:   cip.DeviceTypeCommunicationsAdapter,
		ProductCode:  1,
		Revision:     cip.Revision{Major: 1, Minor: 1},
		SerialNumber: 1,
		ProductName:  "OT Fabric EtherNet/IP adapter",
		State:        3,
	}
}

func defaultOptions() options {
	return options{
		identity:       DefaultIdentity(),
		maxSessions:    64,
		maxConnections: 128,
		maxPacket:      4096,
		inactivity:     120 * time.Second,
		slot:           0,
		minRPI:         time.Millisecond,
		maxRPI:         time.Hour,
		runIdleOT:      true,
		closeTimeout:   DefaultCloseTimeout,
	}
}

// DefaultCloseTimeout is how long Close and Shutdown wait at most for
// application code in progress without WithCloseTimeout.
const DefaultCloseTimeout = 5 * time.Second

// WithCloseTimeout sets how long Server.Close and Server.Shutdown wait at
// most for the application code the server's goroutines run (handlers, the
// Authorizer, TLS callbacks, security events, metrics hooks, the logger,
// ...) before they abandon and count it: Shutdown waits until its context
// ends or d elapses, whichever comes first; see Server.Shutdown. d must be
// positive; the default is DefaultCloseTimeout. No value makes Close or
// Shutdown wait without a bound.
func WithCloseTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalidOption("close timeout %v", d)
		}
		o.closeTimeout = d
		return nil
	}
}

func invalidOption(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ethernetip.ErrInvalidOption, fmt.Sprintf(format, a...))
}

// WithIdentity sets the identity the Identity object and ListIdentity
// report. The product name is at most 32 characters; State 0 is reported
// as 3 (operational).
func WithIdentity(id cip.Identity) Option {
	return func(o *options) error {
		if len(id.ProductName) > 32 {
			return invalidOption("product name of %d characters (at most 32)", len(id.ProductName))
		}
		if id.State == 0 {
			id.State = 3
		}
		o.identity = id
		return nil
	}
}

// WithLogger sets the logger. Logging is silent by default. The server
// writes its entries on a goroutine of its own, never on the goroutine
// that makes them: at most 256 wait for the logger, and those beyond are
// dropped and counted (Server.DroppedLogEntries). A logger that blocks
// therefore delays no session and no other goroutine of the server; it
// only loses entries. Close and Shutdown wait for the entries made before
// them within their bound (see Server.Shutdown), and count an entry still
// being written past it as abandoned (Server.Abandoned). The logger's
// DebugEnabled, when it has one, is asked on that goroutine after each
// entry; until the first entry is written, debug entries are made.
func WithLogger(l ethernetip.Logger) Option {
	return func(o *options) error { o.logger = l; return nil }
}

// WithMetrics sets the metrics callbacks; a value that also implements
// [ethernetip.ServerMetrics] or [ethernetip.IOMetrics] receives those
// events too. OnDisconnect of a TCP connection that ended while the server
// serves, and ServerMetrics.OnConnectionClosed of a CIP connection that
// timed out, ended with its TCP connection or that Close or Shutdown
// ended, are called on the server's report lane, one call at a time; at
// most 64 such reports wait, and those beyond are dropped and counted
// (Server.DroppedReports). The security events of those connections have a
// lane of their own (see WithSecurityEvents): a hook that blocks holds
// none of them.
// The other hooks are called on the goroutine of the TCP connection they
// concern. Close and Shutdown wait for a hook in progress within their
// bound and count it as abandoned past it (Server.Abandoned).
func WithMetrics(m ethernetip.Metrics) Option {
	return func(o *options) error { o.metrics = m; return nil }
}

// WithTLS serves explicit messages over TLS: EtherNet/IP over TLS, the
// encapsulation protocol inside a TLS stream (port 2221). This is TLS
// support, not CIP Security, and it turns nothing else off: Listen still
// opens the I/O endpoint, the Class 0/1 connections a Forward_Open over
// TLS opens run on it unprotected (refuse them with [WithAuthorizer] for
// secure-only operation), and another server of the application's may
// serve plain EtherNet/IP. WithTLS uses a copy of the configuration, taken
// when the option is applied: a later change to cfg does not reach the
// server. Require client certificates with ClientAuth, and the peer's verified
// certificate is in Peer.TLS ([Peer.Verified]). Listen opens no UDP socket
// on the TLS port (its UDP side is EtherNet/IP over DTLS, not
// implemented). A handshake that has not ended after 10 seconds fails.
//
// The application's TLS callbacks run during the handshake, which the
// server accounts as application code (see Server.Shutdown). A random
// source of the application's (tls.Config.Rand) would also run after it:
// crypto/tls reads it for records it writes (with some cipher suites) and
// for the close_notify of a connection's Close, on the server's goroutines
// and on Shutdown's caller. WithTLS therefore refuses a configuration with
// a Rand (ErrInvalidOption); crypto/tls then uses crypto/rand. When
// GetConfigForClient is set, the configuration it returns is copied as
// well, and one with a Rand fails the handshake (EventHandshakeFailed).
func WithTLS(cfg *tls.Config) Option {
	return func(o *options) error {
		if cfg == nil {
			return invalidOption("nil TLS configuration")
		}
		// A copy: a change the application makes to cfg later does not
		// reach the server.
		cfg = cfg.Clone()
		if cfg.Rand != nil {
			return invalidOption("TLS configuration with a Rand")
		}
		if get := cfg.GetConfigForClient; get != nil {
			cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				c, err := get(hello)
				if err != nil || c == nil {
					return c, err
				}
				// A copy too, checked: crypto/tls gets a configuration the
				// application cannot change during the connection.
				c = c.Clone()
				if c.Rand != nil {
					return nil, errTLSRand
				}
				return c, nil
			}
		}
		o.tls = cfg
		return nil
	}
}

// errTLSRand fails a handshake whose configuration, returned by the
// application's GetConfigForClient, has a Rand (see WithTLS).
var errTLSRand = errors.New("server: the TLS configuration of GetConfigForClient has a Rand")

// WithMaxSessions limits the registered sessions; RegisterSession beyond
// it is refused with insufficient memory. Default 64. It bounds the TCP
// connections too, registered or not: beyond 2*n+16 a new connection is
// closed as soon as it is accepted. One source has a share of each (see
// WithMaxSessionsPerSource).
func WithMaxSessions(n int) Option {
	return func(o *options) error {
		if n < 1 {
			return invalidOption("max sessions %d", n)
		}
		o.maxSessions = n
		return nil
	}
}

// WithMaxSessionsPerSource sets the share of one source of the registered
// sessions (WithMaxSessions): RegisterSession beyond it is refused with
// insufficient memory (LimitSessionsPerSource). A source is an IPv4
// address (an IPv4-mapped IPv6 address counts as the IPv4 address) or the
// /64 of an IPv6 address; the connections of an application's listener
// (UseListeners) whose remote address is not a TCP address with an IP
// address share one source. Default max(1, WithMaxSessions/8).
//
// One source also has a share of the TCP connections, registered or not
// (2*WithMaxSessions+16): an eighth of them, at least one, and at least
// one more than its share of sessions; beyond it a new connection from
// that source is closed as soon as it is accepted, before the TLS
// handshake and the Authorizer (LimitTCPConnectionsPerSource).
//
// n must be at least 1 and below WithMaxSessions (or 1 when
// WithMaxSessions is 1): New fails with ErrInvalidOption otherwise.
// Sources behind one NAT address share one share: raise it for them.
func WithMaxSessionsPerSource(n int) Option {
	return func(o *options) error {
		if n < 1 {
			return invalidOption("max sessions per source %d", n)
		}
		o.maxPerSource = n
		return nil
	}
}

// WithMaxConnections limits the open CIP connections (Class 0, 1 and 3);
// Forward_Open beyond it is refused with 0x01/0x0113. Default 128, at
// most 65535 (the Message Router reports it as a UINT).
func WithMaxConnections(n int) Option {
	return func(o *options) error {
		if n < 1 || n > math.MaxUint16 {
			return invalidOption("max connections %d", n)
		}
		o.maxConnections = n
		return nil
	}
}

// WithMaxConnectionsPerOriginator limits the open CIP connections (Class
// 0, 1 and 3) of one originator, so that one originator cannot take every
// connection of WithMaxConnections; Forward_Open beyond it is refused with
// 0x01/0x0113 (out of connections). Class 3 connections end with their
// session, I/O connections do not, so the originator, not the session, is
// what is counted. An originator is a source as WithMaxSessionsPerSource
// defines it: an IPv4 address or the /64 of an IPv6 address. Default, and
// for 0: max(1, WithMaxConnections/8). n must be below WithMaxConnections
// (or 1 when WithMaxConnections is 1): New fails with ErrInvalidOption
// otherwise. Originators behind one NAT address share one share.
func WithMaxConnectionsPerOriginator(n int) Option {
	return func(o *options) error {
		if n < 0 || n > math.MaxUint16 {
			return invalidOption("max connections per originator %d", n)
		}
		o.maxPerOriginator = n
		return nil
	}
}

// shareOf returns the default share of one source of a pool of total
// places: an eighth, at least one; below total whenever total is above 1.
func shareOf(total int) int { return max(1, total/8) }

// checkShare checks n, a share of one source of a pool of total places
// set by the option named name: at most total-1, or 1 for a total of 1.
func checkShare(name string, n, total int) error {
	if n > max(1, total-1) {
		return invalidOption("%s %d: not below the total %d", name, n, total)
	}
	return nil
}

// shares resolves the shares of one source (sessions, TCP connections,
// CIP connections) from the options, and checks those set.
func (o *options) shares() (sessions, tcp, cip int, err error) {
	sessions = shareOf(o.maxSessions)
	if o.maxPerSource != 0 {
		if err = checkShare("max sessions per source", o.maxPerSource, o.maxSessions); err != nil {
			return 0, 0, 0, err
		}
		sessions = o.maxPerSource
	}
	tcpTotal := maxTCPConns(o.maxSessions)
	tcp = max(shareOf(tcpTotal), min(sessions+1, max(1, tcpTotal-1)))
	cip = shareOf(o.maxConnections)
	if o.maxPerOriginator != 0 {
		if err = checkShare("max connections per originator", o.maxPerOriginator, o.maxConnections); err != nil {
			return 0, 0, 0, err
		}
		cip = o.maxPerOriginator
	}
	return sessions, tcp, cip, nil
}

// WithMaxPacket sets the largest encapsulation data length accepted; a
// session that sends a larger packet is closed. Default 4096, at most
// 65535.
func WithMaxPacket(n int) Option {
	return func(o *options) error {
		if n < 512 || n > 65535 {
			return invalidOption("max packet %d", n)
		}
		o.maxPacket = n
		return nil
	}
}

// WithInactivityTimeout closes a TCP connection that sends nothing for d
// (the encapsulation inactivity timeout, TCP/IP Interface attribute 13).
// Zero disables it. Default 120 seconds. Attribute 13 changes it at run
// time; each connection takes the new value from its next packet on.
func WithInactivityTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d < 0 || d > 3600*time.Second {
			return invalidOption("inactivity timeout %v", d)
		}
		o.inactivity = d
		return nil
	}
}

// WithIOAddress sets the UDP address of implicit messaging; the default is
// port 2222 on the host of the explicit address. ":0" picks a free port,
// which the server then announces in a Sockaddr Info item of its
// Forward_Open replies.
func WithIOAddress(addr string) Option {
	return func(o *options) error {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return invalidOption("I/O address %q: %v", addr, err)
		}
		o.ioAddr = addr
		return nil
	}
}

// WithSlot sets the backplane slot the server answers as: Unconnected_Send
// routes and connection paths that address port 1 with this link are
// local. Default 0.
func WithSlot(slot int) Option {
	return func(o *options) error {
		if slot < 0 || slot > 255 {
			return invalidOption("slot %d", slot)
		}
		o.slot = slot
		return nil
	}
}

// WithInterface sets what the TCP/IP Interface and Ethernet Link objects
// report, and the address in ListIdentity replies.
func WithInterface(i Interface) Option {
	return func(o *options) error {
		if i.IP.IsValid() && !i.IP.Is4() {
			return invalidOption("interface address %s is not IPv4", i.IP)
		}
		if len(i.HostName) > 64 || len(i.DomainName) > 48 {
			return invalidOption("host or domain name too long")
		}
		o.iface = i
		return nil
	}
}

// WithRPIRange sets the requested packet intervals Forward_Open accepts;
// others are refused with 0x01/0x0112. Default 1 ms to 1 hour.
func WithRPIRange(min, max time.Duration) Option {
	return func(o *options) error {
		if min <= 0 || max < min {
			return invalidOption("RPI range %v..%v", min, max)
		}
		o.minRPI, o.maxRPI = min, max
		return nil
	}
}

// WithDiscoveryDelay bounds the random delay before answering a
// ListIdentity received over UDP, which the request may ask for in its
// sender context. Zero (the default) answers immediately.
func WithDiscoveryDelay(max time.Duration) Option {
	return func(o *options) error {
		if max < 0 || max > 2*time.Second {
			return invalidOption("discovery delay %v", max)
		}
		o.discoveryDelayMax = max
		return nil
	}
}

// WithRunIdleHeader sets the real-time formats of I/O connections: whether
// consumed (O->T) data carries the 32-bit run/idle header (default true)
// and whether produced (T->O) data does (default false).
func WithRunIdleHeader(consumed, produced bool) Option {
	return func(o *options) error {
		o.runIdleOT, o.runIdleTO = consumed, produced
		return nil
	}
}

// WithResetHandler sets the function the Identity object's Reset service
// calls with the reset type (0: emulate a power cycle, 1: return to
// factory defaults). It returns the status of the reply; without a
// handler Reset answers success and does nothing. It is a request handler:
// see [Object].
func WithResetHandler(f func(resetType uint8) cip.GeneralStatus) Option {
	return func(o *options) error { o.onReset = f; return nil }
}
