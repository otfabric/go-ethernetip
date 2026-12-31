// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/encap"
)

// Device is a device that answered ListIdentity over UDP.
type Device struct {
	// Addr is the address the reply came from.
	Addr netip.AddrPort
	// Identity is the identity item of the reply. Its Socket is the
	// address the device reports for its TCP port, which differs from Addr
	// behind NAT or when the device is misconfigured.
	Identity encap.IdentityItem
}

// DiscoverOptions configures [Discover].
type DiscoverOptions struct {
	// Address is where the ListIdentity request is sent: a broadcast
	// address ("255.255.255.255", "192.168.1.255") or a single device. The
	// port defaults to 44818. Required.
	Address string
	// Local is the local address to send from (and so the interface);
	// empty picks any.
	Local string
	// Wait is how long replies are collected. Devices delay their reply to
	// a broadcast by up to MaxDelay. Zero means 2 seconds; the context's
	// deadline, when earlier, ends it.
	Wait time.Duration
	// MaxDelay is the largest delay a device may add to its reply, which
	// the request carries in its sender context (milliseconds). Zero
	// leaves it to the device's default (2 seconds by the specification).
	MaxDelay time.Duration
	// MaxDevices stops collecting after that many replies; zero means
	// 1024.
	MaxDevices int
	// Listener, when set, opens the socket Discover sends the request from
	// and reads the replies on, in place of net.ListenUDP: a socket of the
	// application's (another network namespace, a proxy, a test transport),
	// as WithDialer is for a Client. A *net.ListenConfig is one. Its
	// ListenPacket is called on the caller of Discover with ctx, "udp4" and
	// Local; Discover closes what it returns. The socket must be allowed to send to a broadcast address
	// when Address is one. Its methods are application code run on the
	// caller: SetReadDeadline must end a read in progress, or Discover
	// waits for it.
	Listener PacketListener
}

// PacketListener opens the socket of DiscoverOptions.Listener. It is an
// interface, not a func, so that DiscoverOptions stays comparable.
type PacketListener interface {
	ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error)
}

// maxDiscoverErrors is how many read errors in a row end a ListIdentity
// collection.
const maxDiscoverErrors = 16

// Discover sends one ListIdentity request over UDP and returns the devices
// that answered, in the order of their replies, each address once. It
// sends exactly one datagram: it does not scan.
func Discover(ctx context.Context, opts DiscoverOptions) ([]Device, error) {
	if opts.Address == "" {
		return nil, fmt.Errorf("%w: no discovery address", ethernetip.ErrInvalidOption)
	}
	addr := withPort(opts.Address, encap.TCPPort)
	dst, err := netip.ParseAddrPort(addr)
	if err != nil {
		ua, rerr := net.ResolveUDPAddr("udp4", addr)
		if rerr != nil {
			return nil, fmt.Errorf("%w: discovery address %q: %w", ethernetip.ErrInvalidOption, opts.Address, rerr)
		}
		dst = ua.AddrPort()
	}
	if opts.Wait == 0 {
		opts.Wait = 2 * time.Second
	}
	if opts.MaxDevices <= 0 {
		opts.MaxDevices = 1024
	}
	conn, err := discoverSocket(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	var h encap.Header
	h.Command = encap.CommandListIdentity
	_, _ = rand.Read(h.Context[2:])
	if opts.MaxDelay > 0 {
		binary.LittleEndian.PutUint16(h.Context[:], maxDelayField(opts.MaxDelay))
	}
	req, _ := encap.Packet{Header: h}.Encode()
	if _, err := conn.WriteToUDPAddrPort(req, dst); err != nil {
		return nil, fmt.Errorf("%w: send ListIdentity: %w", ethernetip.ErrConnectFailed, err)
	}
	end := time.Now().Add(opts.Wait)
	if dl, ok := ctx.Deadline(); ok && dl.Before(end) {
		end = dl
	}
	_ = conn.SetReadDeadline(end)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()

	out, err := collect(conn, h.Context, opts.MaxDevices)
	if err == nil && ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = ctx.Err()
	}
	return out, err
}

// discoverConn is the discovery socket.
type discoverConn interface {
	datagramReader
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// discoverSocket opens the discovery socket: DiscoverOptions.Listener's,
// or a UDP socket of its own on Local.
func discoverSocket(ctx context.Context, opts DiscoverOptions) (discoverConn, error) {
	if opts.Listener != nil {
		pc, err := opts.Listener.ListenPacket(ctx, "udp4", opts.Local)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, err)
		}
		if pc == nil {
			return nil, fmt.Errorf("%w: ListenPacket returned no socket", ethernetip.ErrConnectFailed)
		}
		if uc, ok := pc.(*net.UDPConn); ok {
			return uc, nil
		}
		return packetConn{pc}, nil
	}
	var laddr *net.UDPAddr
	if opts.Local != "" {
		var err error
		if laddr, err = net.ResolveUDPAddr("udp4", opts.Local); err != nil {
			return nil, fmt.Errorf("%w: local address %q: %w", ethernetip.ErrInvalidOption, opts.Local, err)
		}
	}
	conn, err := listenBroadcast(laddr)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ethernetip.ErrConnectFailed, err)
	}
	return conn, nil
}

// packetConn adapts a net.PacketConn of the application's to discoverConn.
type packetConn struct{ net.PacketConn }

func (c packetConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.WriteTo(b, net.UDPAddrFromAddrPort(addr))
}

// ReadFromUDPAddrPort reads a datagram; a sender address that is not a
// *net.UDPAddr is parsed from its text, and is the zero address when that
// fails.
func (c packetConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, a, err := c.ReadFrom(b)
	if ua, ok := a.(*net.UDPAddr); ok {
		return n, ua.AddrPort(), err
	}
	var ap netip.AddrPort
	if a != nil {
		ap, _ = netip.ParseAddrPort(a.String())
	}
	return n, ap, err
}

// datagramReader is the receive side of the discovery socket.
type datagramReader interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
}

// collect reads ListIdentity replies to the request with sender context
// ctx until the read deadline, max devices, or a socket that keeps failing.
func collect(conn datagramReader, ctx [8]byte, limit int) ([]Device, error) {
	seen := map[netip.AddrPort]bool{}
	var out []Device
	buf := make([]byte, 1500)
	failed := 0
	for len(out) < limit {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			// One bad datagram does not end the collection: Windows
			// reports a datagram larger than the buffer (WSAEMSGSIZE) or
			// an ICMP port unreachable from a host that got the broadcast
			// (WSAECONNRESET) as a read error. Only a socket that keeps
			// failing does.
			if failed++; errors.Is(err, net.ErrClosed) || failed > maxDiscoverErrors {
				return out, fmt.Errorf("%w: %w", ethernetip.ErrConnectionLost, err)
			}
			continue
		}
		failed = 0
		pkt, err := encap.Decode(buf[:n])
		if err != nil || pkt.Command != encap.CommandListIdentity || pkt.Context != ctx || pkt.Status != encap.StatusSuccess {
			continue
		}
		id, err := decodeListIdentity(pkt.Data)
		if err != nil || seen[from] {
			continue
		}
		seen[from] = true
		out = append(out, Device{Addr: from, Identity: id})
	}
	return out, nil
}

// ListIdentity asks one device for its identity over UDP and returns the
// first reply. addr is the device's address; the port defaults to 44818.
func ListIdentity(ctx context.Context, addr string) (Device, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	devs, err := Discover(ctx, DiscoverOptions{Address: addr, Wait: time.Hour, MaxDevices: 1})
	if err != nil {
		return Device{}, err
	}
	if len(devs) == 0 {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return Device{}, fmt.Errorf("%w: no ListIdentity reply from %s", ctxErr(ctx), addr)
		}
		return Device{}, fmt.Errorf("%w: no ListIdentity reply from %s", ethernetip.ErrTimeout, addr)
	}
	return devs[0], nil
}

// maxDelayField returns the maximum response delay of ListIdentity in
// milliseconds, clamped to the 16 bits of the sender context that carry it.
func maxDelayField(d time.Duration) uint16 {
	ms := d.Milliseconds()
	if ms < 0 {
		return 0
	}
	if ms > 0xFFFF {
		return 0xFFFF
	}
	return uint16(ms)
}

// listenBroadcast opens a UDP socket that may send to broadcast addresses.
// The Go runtime sets SO_BROADCAST on IPv4 datagram sockets.
func listenBroadcast(laddr *net.UDPAddr) (*net.UDPConn, error) {
	return net.ListenUDP("udp4", laddr)
}
