// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// Option configures a [Client].
type Option func(*options) error

// Dialer opens TCP connections; *net.Dialer satisfies it.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

type options struct {
	logger  ethernetip.Logger
	metrics ethernetip.Metrics
	dialer  Dialer
	tls     *tls.Config
	timeout time.Duration
	// closeTimeout bounds Close (WithCloseTimeout).
	closeTimeout time.Duration
	route        cip.Path
	maxPending   int
	maxPacket    int
	reconnect    bool
	vendorID     uint16
	origSerial   uint32
	stateChange  func(ethernetip.State, error)
	// allowed, when set, are the services the client may send
	// (WithAllowedServices); allowedCmds the encapsulation commands
	// (WithAllowedCommands); allowedConns the application paths of the
	// connections it may open (WithAllowedConnections).
	allowed      *[256]bool
	allowedCmds  map[encap.Command]bool
	allowedConns *[]cip.Path
	// events receives the security events (WithSecurityEvents).
	events func(SecurityEvent)
}

func defaultOptions() options {
	return options{
		dialer:       &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second},
		timeout:      5 * time.Second,
		closeTimeout: DefaultCloseTimeout,
		maxPending:   1,
		maxPacket:    65535,
		vendorID:     DefaultVendorID,
	}
}

// DefaultVendorID is the originator vendor ID the client puts in
// Forward_Open requests unless WithOriginator sets another. No ODVA vendor
// ID is assigned to this library: 0xFFFF marks the originator as
// unregistered. Products should use their own vendor ID.
const DefaultVendorID uint16 = 0xFFFF

// DefaultCloseTimeout is how long Close waits for the application code the
// client's goroutines run without WithCloseTimeout.
const DefaultCloseTimeout = 5 * time.Second

// WithCloseTimeout sets how long Client.Close waits for the application
// code the client's goroutines run (the state handler, metrics hooks,
// security events, the logger) before it abandons it: see
// Client.Shutdown. d must be positive; the default is DefaultCloseTimeout.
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

// WithLogger sets the logger. Logging is silent by default.
func WithLogger(l ethernetip.Logger) Option {
	return func(o *options) error { o.logger = l; return nil }
}

// WithMetrics sets the metrics callbacks; a value that also implements
// [ethernetip.RequestMetrics] receives every request.
func WithMetrics(m ethernetip.Metrics) Option {
	return func(o *options) error { o.metrics = m; return nil }
}

// WithDialer sets the dialer of the TCP connection.
func WithDialer(d Dialer) Option {
	return func(o *options) error {
		if d == nil {
			return invalidOption("nil dialer")
		}
		o.dialer = d
		return nil
	}
}

// WithTLS runs the session over TLS: EtherNet/IP over TLS, the
// encapsulation protocol inside a TLS stream (port 2221 by default). This
// is TLS support, not CIP Security: the I/O connections of a scanner on
// this client still run on UDP in the clear, and the configuration is not
// checked against CIP Security's versions or cipher suites. The
// certificate is verified against ServerName or, when it is empty, the
// host dialed (as tls.Dial does), with RootCAs or the system's roots.
func WithTLS(cfg *tls.Config) Option {
	return func(o *options) error {
		if cfg == nil {
			return invalidOption("nil TLS configuration")
		}
		o.tls = cfg
		return nil
	}
}

// WithTimeout sets the time a request may take when its context has no
// earlier deadline: the wait for the reply, and for Connect the dial and
// RegisterSession. Default 5 seconds.
func WithTimeout(d time.Duration) Option {
	return func(o *options) error {
		if d <= 0 {
			return invalidOption("timeout %v", d)
		}
		o.timeout = d
		return nil
	}
}

// WithRoute routes every unconnected request through the target's
// Connection Manager with Unconnected_Send along route, and prefixes the
// connection path of every Forward_Open with it: for example
// cip.ParseRoute("1/0") reaches the controller in slot 0 of a ControlLogix
// chassis through its EtherNet/IP module.
func WithRoute(route cip.Path) Option {
	return func(o *options) error {
		for _, s := range route {
			if _, ok := s.(cip.PortSegment); !ok {
				return invalidOption("route segment %v is not a port segment", s)
			}
		}
		o.route = route
		return nil
	}
}

// WithAllowedServices restricts the CIP services the client sends to
// services: a request with another service is refused with an error that
// matches ethernetip.ErrRefused, before anything is sent and without a
// RequestMetrics report. Every service of a request is checked: the
// services a Multiple Service Packet or an Unconnected_Send request carries
// as well as the carrier itself; the Unconnected_Send the client adds for
// WithRoute or DoRoute is not, the request it carries is. It covers
// Client.Do, DoRoute, every helper built on them (Forward_Open and
// Forward_Close included) and the requests of a Class 3 Conn; the
// encapsulation commands are not CIP services: [WithAllowedCommands]
// restricts them, and [WithAllowedConnections] the connections a
// Forward_Open opens. The error is a *[RefusedError], also reported to
// WithSecurityEvents. Without the option every service may be sent; with
// an empty list none may.
func WithAllowedServices(services ...cip.Service) Option {
	return func(o *options) error {
		var a [256]bool
		for _, s := range services {
			if s&cip.ReplyBit != 0 {
				return invalidOption("allowed service 0x%02X has the reply bit", uint8(s))
			}
			a[s] = true
		}
		o.allowed = &a
		return nil
	}
}

// WithMaxPending sets how many unconnected requests may be outstanding on
// the session at once. Further requests wait for their turn. The default, 1,
// suits every target; targets that process requests concurrently answer
// faster with more.
func WithMaxPending(n int) Option {
	return func(o *options) error {
		if n < 1 || n > 1024 {
			return invalidOption("max pending %d", n)
		}
		o.maxPending = n
		return nil
	}
}

// WithMaxPacket sets the largest encapsulation data length the client
// accepts from the target; a larger packet closes the session. Default and
// maximum 65535.
func WithMaxPacket(n int) Option {
	return func(o *options) error {
		if n < 64 || n > 65535 {
			return invalidOption("max packet %d", n)
		}
		o.maxPacket = n
		return nil
	}
}

// WithAutoReconnect makes a request on a client whose session was lost
// reconnect first, instead of failing with ErrNotConnected. Connected
// (Class 3) connections are not reopened: they end with the session.
func WithAutoReconnect() Option {
	return func(o *options) error { o.reconnect = true; return nil }
}

// WithOriginator sets the originator vendor ID and serial number that
// identify the client's connections (the connection triad of
// Forward_Open). By default the vendor ID is [DefaultVendorID] and the
// serial number is random.
func WithOriginator(vendorID uint16, serial uint32) Option {
	return func(o *options) error {
		o.vendorID, o.origSerial = vendorID, serial
		return nil
	}
}

// WithStateHandler sets a function called when the session's state
// changes, with the error that caused a disconnection. It is called one
// state change at a time and in the order the changes happened, with no
// lock of the client held: on the goroutine that connects, or that saw a
// request fail with the loss of the session, and otherwise on a goroutine
// of the client's, never on the session's reader. Close and Shutdown wait
// for the latter within their bound (see Client.Shutdown).
// It may call the client: Connect returns at once when connected, and a
// request sent from it at StateConnected is answered, as the session's
// reader already runs. When it does not return normally, the failure is
// logged with its stack and the state change stands.
func WithStateHandler(f func(ethernetip.State, error)) Option {
	return func(o *options) error { o.stateChange = f; return nil }
}
