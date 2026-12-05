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
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// receivedHook is a Metrics whose OnPacketReceived runs f once, for the
// first SendRRData read after it is armed.
type receivedHook struct {
	ethernetip.NopMetrics
	armed atomic.Bool
	f     func()
}

func (m *receivedHook) OnPacketReceived(_ net.Addr, cmd encap.Command, _ int) {
	if cmd == encap.CommandSendRRData && m.armed.CompareAndSwap(true, false) {
		m.f()
	}
}

// TestReaderHookCallsClose (C4): Client.Close called from
// OnPacketReceived, which runs off the session's reader, returns; the
// request in flight returns (its reply was delivered, or it fails with
// ErrClosed), the client is closed, and the reader ends.
func TestReaderHookCallsClose(t *testing.T) {
	_, addr := startServer(t)
	m := &receivedHook{}
	c := dialT(t, addr, WithMetrics(m), WithTimeout(time.Minute))
	closed := make(chan error, 1)
	m.f = func() { closed <- c.Close() }
	m.armed.Store(true)
	done := make(chan error, 1)
	go func() { _, err := c.Identity(context.Background()); done <- err }()
	// It does not wait for its own goroutine, nor for the packets it would
	// report itself.
	if err := returnsWithin(t, time.Second, "Close from OnPacketReceived", closed); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if err := returnsWithin(t, testenv.LeakWait, "the request", done); err != nil && !errors.Is(err, ethernetip.ErrClosed) {
		t.Fatalf("request = %v, want nil or ErrClosed", err)
	}
	if st := c.State(); st != ethernetip.StateDisconnected {
		t.Fatalf("state after Close %v", st)
	}
	testenv.NoGoroutine(t, "client.(*Client).readLoop")
}
