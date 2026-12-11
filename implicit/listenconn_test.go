// SPDX-License-Identifier: MIT

package implicit

import (
	"errors"
	"net"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
)

// TestListenConn (API-R02): ListenConn refuses a nil Conn, also a nil
// *net.UDPConn, with ErrInvalidOption, and otherwise serves the socket.
func TestListenConn(t *testing.T) {
	var nilUDP *net.UDPConn
	for _, c := range []Conn{nil, nilUDP} {
		if e, err := ListenConn(c); e != nil || !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Fatalf("ListenConn(%v) = %v, %v; want ErrInvalidOption", c, e, err)
		}
	}
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	e, err := ListenConn(uc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	if e.LocalAddr() != uc.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("LocalAddr = %v", e.LocalAddr())
	}
}
