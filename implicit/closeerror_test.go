// SPDX-License-Identifier: MIT

package implicit

import (
	"context"
	"errors"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
)

// TestLaterCloseHasItsOwnBound: a Close that waits for one that does not
// return gives up after the close timeout, with an error that says so.
func TestLaterCloseHasItsOwnBound(t *testing.T) {
	e := &Endpoint{endpointOptions: endpointOptions{closeTimeout: 20 * time.Millisecond}, closed: true, closeDone: make(chan struct{})}
	c := &Connection{e: e, closed: true, closeDone: make(chan struct{})}
	for name, end := range map[string]func() error{"Endpoint": e.Close, "Connection": c.Close} {
		if err := end(); !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v, want ErrClosed and the deadline", name, err)
		}
	}
}

// TestEndpointOptionsRefuseWhatTheyCannotHave: a close timeout that is not
// positive is an error, and the Conn stays the caller's.
func TestEndpointOptionsRefuseWhatTheyCannotHave(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Second} {
		if e, err := Listen("127.0.0.1:0", WithCloseTimeout(d)); e != nil || !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("Listen with %v: %v, %v", d, e, err)
		}
		c := newPlainConn(t)
		if e, err := ListenConn(c, WithCloseTimeout(d)); e != nil || !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Errorf("ListenConn with %v: %v, %v", d, e, err)
		}
		if _, err := c.WriteToUDPAddrPort([]byte{0}, connAddr(c)); err != nil {
			t.Errorf("the Conn was closed: %v", err)
		}
	}
}
