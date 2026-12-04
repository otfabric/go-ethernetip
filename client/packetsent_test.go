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

// Metrics.OnPacketSent runs after the session's write lock is released
// (TESTING.md, rows C1, C2 and C4 of the client): a hook that blocks,
// sends a request or calls Close holds no other writer of the session.

// sentHook is a Metrics whose OnPacketSent runs f once, for the first
// SendRRData written after it is armed; every other packet passes.
type sentHook struct {
	ethernetip.NopMetrics
	armed atomic.Bool
	f     func()
}

func (m *sentHook) OnPacketSent(_ net.Addr, cmd encap.Command, _ int) {
	if cmd == encap.CommandSendRRData && m.armed.CompareAndSwap(true, false) {
		m.f()
	}
}

// waitFor waits for a signal of a callback.
func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(testenv.LeakWait):
		t.Fatalf("%s did not happen", what)
	}
}

// TestOnPacketSentCallsClose (C4): Client.Close called from OnPacketSent
// returns, and so does the request whose packet was written; the client
// is closed afterwards.
func TestOnPacketSentCallsClose(t *testing.T) {
	_, addr := startServer(t)
	m := &sentHook{}
	c := dialT(t, addr, WithMetrics(m), WithTimeout(time.Minute))
	closed := make(chan error, 1)
	m.f = func() { closed <- c.Close() }
	m.armed.Store(true)
	done := make(chan error, 1)
	go func() { _, err := c.Identity(context.Background()); done <- err }()
	if err := returnsWithin(t, testenv.LeakWait, "Close from OnPacketSent", closed); err != nil {
		t.Fatalf("Close = %v", err)
	}
	// The reply may have been read before Close ended the session.
	if err := returnsWithin(t, testenv.LeakWait, "the request", done); err != nil && !errors.Is(err, ethernetip.ErrClosed) {
		t.Fatalf("request = %v, want nil or ErrClosed", err)
	}
	if st := c.State(); st != ethernetip.StateDisconnected {
		t.Fatalf("state after Close %v", st)
	}
	if _, err := c.Identity(context.Background()); !errors.Is(err, ethernetip.ErrClosed) {
		t.Fatalf("request after Close = %v, want ErrClosed", err)
	}
}

// TestOnPacketSentSendsRequest (C2): a request sent from OnPacketSent,
// with a turn free for it (WithMaxPending), completes, and so does the
// request whose packet was written.
func TestOnPacketSentSendsRequest(t *testing.T) {
	_, addr := startServer(t)
	m := &sentHook{}
	c := dialT(t, addr, WithMetrics(m), WithMaxPending(2), WithTimeout(time.Minute))
	inner := make(chan error, 1)
	m.f = func() { _, err := c.Identity(context.Background()); inner <- err }
	m.armed.Store(true)
	outer := make(chan error, 1)
	go func() { _, err := c.Identity(context.Background()); outer <- err }()
	if err := returnsWithin(t, testenv.LeakWait, "the request from OnPacketSent", inner); err != nil {
		t.Fatalf("request from OnPacketSent = %v", err)
	}
	if err := returnsWithin(t, testenv.LeakWait, "the request", outer); err != nil {
		t.Fatalf("request = %v", err)
	}
}

// TestOnPacketSentBlocks (C1): while OnPacketSent blocks for one request,
// another request of the session completes and Close returns; the blocked
// request returns once the hook does.
func TestOnPacketSentBlocks(t *testing.T) {
	_, addr := startServer(t)
	m := &sentHook{}
	c := dialT(t, addr, WithMetrics(m), WithMaxPending(2), WithTimeout(time.Minute))
	entered, release := make(chan struct{}), make(chan struct{})
	m.f = func() { close(entered); <-release }
	m.armed.Store(true)
	blocked := make(chan error, 1)
	go func() { _, err := c.Identity(context.Background()); blocked <- err }()
	waitFor(t, entered, "OnPacketSent")

	other := make(chan error, 1)
	go func() { _, err := c.Identity(context.Background()); other <- err }()
	if err := returnsWithin(t, testenv.LeakWait, "another request", other); err != nil {
		t.Fatalf("another request = %v", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	if err := returnsWithin(t, testenv.LeakWait, "Close", closed); err != nil {
		t.Fatalf("Close = %v", err)
	}
	select {
	case err := <-blocked:
		t.Fatalf("the request returned (%v) while its OnPacketSent blocks", err)
	default:
	}
	close(release)
	if err := returnsWithin(t, testenv.LeakWait, "the blocked request", blocked); err != nil && !errors.Is(err, ethernetip.ErrClosed) {
		t.Fatalf("blocked request = %v, want nil or ErrClosed", err)
	}
}
