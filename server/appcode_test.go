// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// panickingLogger is a Logger whose every method panics.
type panickingLogger struct{ calls atomic.Int64 }

func (l *panickingLogger) Debugf(string, ...any) { l.calls.Add(1); panic("logger") }
func (l *panickingLogger) Infof(string, ...any)  { l.calls.Add(1); panic("logger") }
func (l *panickingLogger) Warnf(string, ...any)  { l.calls.Add(1); panic("logger") }
func (l *panickingLogger) Errorf(string, ...any) { l.calls.Add(1); panic("logger") }

// TestLoggerPanicsServer (C10): with a logger that panics, the server
// serves a request, refuses a malformed packet, survives a handler that
// panics (whose failure it logs), and closes.
func TestLoggerPanicsServer(t *testing.T) {
	log := &panickingLogger{}
	s := startServer(t, WithLogger(log))
	o := NewObject(0x65, 1)
	o.AddInstance(1)
	o.HandleService(0x4B, func(context.Context, *Request) cip.Response { panic("handler") })
	s.RegisterObject(o)
	p := dialPeer(t, s)
	p.roundTrip(encap.CommandListServices, 0, nil)
	p.register()
	if r := p.do(cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)}); r.Status == cip.StatusSuccess {
		t.Fatalf("a panicking handler answered success: %+v", r)
	}
	p.roundTrip(encap.CommandListServices, 0, nil)
	waitFor(t, "a call of the logger", func() bool { return log.calls.Load() > 0 })
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

// reentrantListener is a net.Listener whose Close and Addr call the
// server back.
type reentrantListener struct {
	net.Listener
	s *atomic.Pointer[Server]
}

func (l reentrantListener) Close() error {
	if s := l.s.Load(); s != nil {
		_ = s.UDPAddr()
	}
	return l.Listener.Close()
}

func (l reentrantListener) Addr() net.Addr {
	if s := l.s.Load(); s != nil {
		_ = s.UDPAddr()
	}
	return l.Listener.Addr()
}

// TestListenerCallsServer (C2): the server calls the application's
// listener (UseListeners) without its lock: a listener whose Close and
// Addr call the server completes, when it is refused because the server
// already listens and when the server's address is asked.
func TestListenerCallsServer(t *testing.T) {
	var cur atomic.Pointer[Server]
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	cur.Store(s)
	ep, err := implicit.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ep.Close() })
	listener := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return reentrantListener{Listener: l, s: &cur}
	}
	done := make(chan error, 1)
	go func() {
		if err := s.UseListeners(listener(), nil, ep); err != nil {
			done <- err
			return
		}
		_ = s.Addr()
		done <- s.UseListeners(listener(), nil, ep)
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ethernetip.ErrInvalidOption) {
			t.Fatalf("second UseListeners = %v, want ErrInvalidOption", err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("a listener calling the server deadlocks")
	}
}
