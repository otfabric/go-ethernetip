// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/server"
)

// wrappedPacketConn is a socket of the application's that is not a
// *net.UDPConn, and counts its use.
type wrappedPacketConn struct {
	net.PacketConn
	writes, reads atomic.Int32
}

func (c *wrappedPacketConn) WriteTo(b []byte, a net.Addr) (int, error) {
	c.writes.Add(1)
	return c.PacketConn.WriteTo(b, a)
}

func (c *wrappedPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.reads.Add(1)
	return c.PacketConn.ReadFrom(b)
}

// DiscoverOptions stays comparable (a map key needs it): the hook is an
// interface, not a func.
var _ = map[DiscoverOptions]bool{}

// listenerFunc is a PacketListener of a test's.
type listenerFunc struct {
	f func(ctx context.Context, network, address string) (net.PacketConn, error)
}

func (l *listenerFunc) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	return l.f(ctx, network, address)
}

// TestDiscoverListenPacket (API-R03): DiscoverOptions.Listener supplies
// the discovery socket: Discover sends and receives on it, with the
// network and local address it was given, and closes it; a failure or no
// socket fails with ErrConnectFailed.
func TestDiscoverListenPacket(t *testing.T) {
	srv, _ := startServer(t, server.WithDiscoveryDelay(10*time.Millisecond))
	udp := srv.UDPAddr()
	if udp == nil {
		t.Skip("UDP explicit port not available")
	}
	ctx := ctxT(t)
	t.Run("application socket", func(t *testing.T) {
		var pc *wrappedPacketConn
		var gotNet, gotAddr string
		devs, err := Discover(ctx, DiscoverOptions{Address: udp.String(), Local: "127.0.0.1:0", MaxDevices: 1, MaxDelay: 10 * time.Millisecond, Wait: 5 * time.Second,
			Listener: &listenerFunc{func(ctx context.Context, network, address string) (net.PacketConn, error) {
				gotNet, gotAddr = network, address
				c, err := (&net.ListenConfig{}).ListenPacket(ctx, network, address)
				if err != nil {
					return nil, err
				}
				pc = &wrappedPacketConn{PacketConn: c}
				return pc, nil
			}}})
		if err != nil || len(devs) != 1 || devs[0].Addr.String() != udp.String() {
			t.Fatalf("Discover = %+v, %v", devs, err)
		}
		if gotNet != "udp4" || gotAddr != "127.0.0.1:0" {
			t.Errorf("ListenPacket(%q, %q), want udp4 and Local", gotNet, gotAddr)
		}
		if pc.writes.Load() != 1 || pc.reads.Load() < 1 {
			t.Errorf("%d writes, %d reads on the application's socket", pc.writes.Load(), pc.reads.Load())
		}
		if _, err := pc.PacketConn.WriteTo([]byte{0}, udp); !errors.Is(err, net.ErrClosed) {
			t.Errorf("socket after Discover: %v, want closed", err)
		}
	})
	t.Run("a *net.ListenConfig", func(t *testing.T) {
		opts := DiscoverOptions{Address: udp.String(), Local: "127.0.0.1:0", MaxDevices: 1, MaxDelay: 10 * time.Millisecond, Wait: 5 * time.Second,
			Listener: &net.ListenConfig{}}
		devs, err := Discover(ctx, opts)
		if err != nil || len(devs) != 1 {
			t.Fatalf("Discover = %+v, %v", devs, err)
		}
	})
	t.Run("failures", func(t *testing.T) {
		boom := errors.New("no socket here")
		for _, f := range []func(context.Context, string, string) (net.PacketConn, error){
			func(context.Context, string, string) (net.PacketConn, error) { return nil, boom },
			func(context.Context, string, string) (net.PacketConn, error) { return nil, nil },
		} {
			_, err := Discover(ctx, DiscoverOptions{Address: udp.String(), Listener: &listenerFunc{f}})
			if !errors.Is(err, ethernetip.ErrConnectFailed) {
				t.Errorf("Discover = %v, want ErrConnectFailed", err)
			}
		}
	})
}

// textAddr is a net.Addr that is not a *net.UDPAddr.
type textAddr string

func (a textAddr) Network() string { return "udp" }
func (a textAddr) String() string  { return string(a) }

// fromConn is a net.PacketConn whose reads come from another address type.
type fromConn struct {
	net.PacketConn
	from net.Addr
}

func (c fromConn) ReadFrom(b []byte) (int, net.Addr, error) { return copy(b, "x"), c.from, nil }

// TestPacketConnSender: the sender of a datagram read on an application's
// socket is parsed from its text when it is not a *net.UDPAddr, and is the
// zero address when that fails or there is none.
func TestPacketConnSender(t *testing.T) {
	for _, c := range []struct {
		from net.Addr
		want string
	}{
		{textAddr("192.0.2.7:44818"), "192.0.2.7:44818"},
		{textAddr("not an address"), "invalid AddrPort"},
		{nil, "invalid AddrPort"},
	} {
		_, ap, err := packetConn{fromConn{from: c.from}}.ReadFromUDPAddrPort(make([]byte, 4))
		if err != nil || ap.String() != c.want {
			t.Errorf("from %v: %v, %v; want %s", c.from, ap, err, c.want)
		}
	}
}
