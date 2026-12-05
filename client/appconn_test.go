// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// fault is how a method of a Dialer connection (or the Dialer) does not
// return normally.
type fault int

const (
	faultNone fault = iota
	faultPanic
	faultExit
)

func (f fault) do() {
	switch f {
	case faultPanic:
		panic("fault by test")
	case faultExit:
		runtime.Goexit()
	default: // faultNone
	}
}

// faultConn is a Dialer connection whose next Read or Write, once armed,
// does not return normally.
type faultConn struct {
	net.Conn
	read, write *atomic.Int32
}

func (c faultConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	fault(c.read.Swap(0)).do()
	return n, err
}

func (c faultConn) Write(b []byte) (int, error) {
	fault(c.write.Swap(0)).do()
	return c.Conn.Write(b)
}

type faultDialer struct {
	read, write atomic.Int32
	dial        fault
}

func (d *faultDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.dial.do()
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return faultConn{Conn: c, read: &d.read, write: &d.write}, nil
}

// TestDialerConnMethodsDoNotReturnNormally: a Dialer connection's Read or
// Write that panics or ends its goroutine (runtime.Goexit) ends the
// session; the client goes on, and connects again.
func TestDialerConnMethodsDoNotReturnNormally(t *testing.T) {
	for _, tc := range []struct {
		name  string
		write bool
		f     fault
	}{
		{"Read panic", false, faultPanic},
		{"Read Goexit", false, faultExit},
		{"Write panic", true, faultPanic},
		{"Write Goexit", true, faultExit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, addr := startServer(t)
			d := &faultDialer{}
			c := dialT(t, addr, WithDialer(d))
			if tc.write {
				d.write.Store(int32(tc.f))
			} else {
				d.read.Store(int32(tc.f))
			}
			if _, err := c.Identity(ctxT(t)); !errors.Is(err, ethernetip.ErrConnectionLost) {
				t.Fatalf("request = %v, want ErrConnectionLost", err)
			}
			eventually(t, 5*time.Second, "the session ended", func() bool { return c.State() == ethernetip.StateDisconnected })
			if err := c.Connect(ctxT(t)); err != nil {
				t.Fatalf("Connect after the fault: %v", err)
			}
			if _, err := c.Identity(ctxT(t)); err != nil {
				t.Fatalf("request after the fault: %v", err)
			}
		})
	}
}

// TestDialerDoesNotReturnNormally: a Dialer that panics or ends its
// goroutine fails the connection attempt, not the caller.
func TestDialerDoesNotReturnNormally(t *testing.T) {
	_, addr := startServer(t)
	for _, f := range []fault{faultPanic, faultExit} {
		c, err := New(addr, WithDialer(&faultDialer{dial: f}))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Connect(ctxT(t)); !errors.Is(err, ethernetip.ErrConnectFailed) {
			t.Errorf("Connect = %v, want ErrConnectFailed", err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestBoundedCallAfterClose: once Shutdown stopped waiting, a bounded call
// runs no application code.
func TestBoundedCallAfterClose(t *testing.T) {
	c, err := New("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	_, out := callBounded(c, context.Background(), nil, func() int {
		t.Error("application code ran after Close")
		return 0
	}, nil)
	if out != callFailed {
		t.Fatalf("outcome %v, want callFailed", out)
	}
}

// TestCloseAfterShutdownCounted: a WithDialer connection's Close that
// runs after Shutdown stopped waiting (a dial delivered late) is counted
// as abandoned at once, and in AbandonedRunning until it returns.
func TestCloseAfterShutdownCounted(t *testing.T) {
	c, err := New("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c.goApp("net.Conn.Close (WithDialer)", func() {
		close(entered)
		<-release
		close(done)
	})
	<-entered
	if n, r := c.Abandoned(), c.AbandonedRunning(); n != 1 || r != 1 {
		t.Fatalf("Abandoned = %d, AbandonedRunning = %d; want 1, 1", n, r)
	}
	close(release)
	<-done
	eventually(t, 5*time.Second, "AbandonedRunning back to 0", func() bool { return c.AbandonedRunning() == 0 })
}

// TestRequestTooLarge: a request whose encapsulation packet exceeds 65535
// octets of data fails with encap.ErrTooLarge, and releases the write
// lock: the client goes on.
func TestRequestTooLarge(t *testing.T) {
	_, addr := startServer(t)
	c := dialT(t, addr, WithAutoReconnect())
	req := cip.Request{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1), Data: make([]byte, 65520)}
	if _, err := c.Do(ctxT(t), req); !errors.Is(err, encap.ErrTooLarge) {
		t.Fatalf("Do = %v, want ErrTooLarge", err)
	}
	if _, err := c.Identity(ctxT(t)); err != nil {
		t.Fatalf("next request: %v", err)
	}
}
