// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// TestLaterCloseWaitsForFirst (lifecycle item 1): a Close or Shutdown
// called while another is still waiting for a request handler returns only
// once that one has: not before the server's resources are released.
func TestLaterCloseWaitsForFirst(t *testing.T) {
	for _, later := range []struct {
		name string
		call func(*Server)
	}{
		{"Close", func(s *Server) { _ = s.Close() }},
		{"Shutdown", func(s *Server) { _ = s.Shutdown(context.Background()) }},
	} {
		t.Run(later.name, func(t *testing.T) {
			s, served := serving(t, WithCloseTimeout(time.Minute))
			entered, release := make(chan struct{}), make(chan struct{})
			var once, relOnce sync.Once
			o := NewObject(0x65, 1)
			o.AddInstance(1)
			o.HandleService(0x4B, func(context.Context, *Request) cip.Response {
				once.Do(func() { close(entered) })
				<-release
				return cip.Response{}
			})
			s.RegisterObject(o)
			p := dialPeer(t, s)
			p.register()
			sendRequest(t, p, cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)}, false)
			select {
			case <-entered:
			case <-time.After(testenv.LeakWait):
				t.Fatal("the handler was not called")
			}
			testenv.LaterCloseWaits(t,
				func() { _ = s.Close() },
				func() { later.call(s) },
				func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.closed },
				func() { relOnce.Do(func() { close(release) }) })
			expectServed(t, served)
			p.expectClosed()
		})
	}
}

// TestLaterCloseBounded (lifecycle item 4): a later Shutdown waits for the
// first only within its context.
func TestLaterCloseBounded(t *testing.T) {
	s, served := serving(t, WithCloseTimeout(time.Minute))
	entered, release := make(chan struct{}), make(chan struct{})
	var once, relOnce sync.Once
	o := NewObject(0x65, 1)
	o.AddInstance(1)
	o.HandleService(0x4B, func(context.Context, *Request) cip.Response {
		once.Do(func() { close(entered) })
		<-release
		return cip.Response{}
	})
	s.RegisterObject(o)
	p := dialPeer(t, s)
	p.register()
	sendRequest(t, p, cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)}, false)
	select {
	case <-entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("the handler was not called")
	}
	testenv.LaterCloseBounded(t,
		func() { _ = s.Close() },
		s.Shutdown,
		func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.closed },
		func() { relOnce.Do(func() { close(release) }) }, ethernetip.ErrClosed)
	expectServed(t, served)
	p.expectClosed()
}

// TestLaterCloseHasItsOwnBound: a Close that waits for one that does not
// return gives up after the close timeout, with an error that says so.
func TestLaterCloseHasItsOwnBound(t *testing.T) {
	s, err := New(WithCloseTimeout(20 * time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	s.closed = true
	if err := s.Close(); !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v, want ErrClosed and the deadline", err)
	}
	s.closed = false
	if err := s.Close(); err != nil {
		t.Error(err)
	}
}
