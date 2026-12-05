// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// closeBound is the close timeout the tests of this file configure;
// boundWait is how long a test waits for a call that the library must bound
// by closeBound.
const (
	closeBound = 100 * time.Millisecond
	boundWait  = 3 * time.Second
)

// gateLogger blocks every entry whose text contains block until release is
// closed, after signalling entered once per blocked entry. It counts the
// entries it wrote.
type gateLogger struct {
	block   string
	entered chan string
	release chan struct{}
	written atomic.Int64
}

func newGateLogger(block string) *gateLogger {
	return &gateLogger{block: block, entered: make(chan string, 64), release: make(chan struct{})}
}

func (l *gateLogger) log(format string, args ...any) {
	s := fmt.Sprintf(format, args...)
	if strings.Contains(s, l.block) {
		l.entered <- s
		<-l.release
	}
	l.written.Add(1)
}
func (l *gateLogger) Debugf(f string, a ...any) { l.log(f, a...) }
func (l *gateLogger) Infof(f string, a ...any)  { l.log(f, a...) }
func (l *gateLogger) Warnf(f string, a ...any)  { l.log(f, a...) }
func (l *gateLogger) Errorf(f string, a ...any) { l.log(f, a...) }

// returnsWithin runs f on a goroutine and reports whether it returned
// within d.
func returnsWithin(d time.Duration, f func()) bool {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// blockingHandler registers class 0x65 instance 1 service 0x4B, whose
// handler blocks until release is closed.
func blockingHandler(s *Server) (entered, release chan struct{}) {
	entered, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	o := NewObject(0x65, 1)
	o.AddInstance(1)
	o.HandleService(0x4B, func(context.Context, *Request) cip.Response {
		once.Do(func() { close(entered) })
		<-release
		return cip.Response{Data: []byte{1}}
	})
	s.RegisterObject(o)
	return entered, release
}

// TestShutdownWithoutDeadlineIsBounded (C11): Shutdown(context.Background())
// returns within WithCloseTimeout while a request handler ignores the
// stop, and counts the handler as abandoned.
func TestShutdownWithoutDeadlineIsBounded(t *testing.T) {
	s, _ := serving(t, WithCloseTimeout(closeBound))
	entered, release := blockingHandler(s)
	t.Cleanup(func() { close(release) })
	p := dialPeer(t, s)
	p.register()
	sendRequest(t, p, cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)}, false)
	<-entered
	var err error
	if !returnsWithin(boundWait, func() { err = s.Shutdown(context.Background()) }) {
		t.Fatalf("Shutdown(context.Background()) has not returned after %v while a request handler blocks (WithCloseTimeout %v); Abandoned=%d",
			boundWait, closeBound, s.Abandoned())
	}
	if n := s.Abandoned(); n != 1 || !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown = %v and Abandoned = %d, want ErrClosed, DeadlineExceeded and 1", err, n)
	}
}

// TestCloseBoundedWhileLoggerBlocks (C11): Close returns within
// WithCloseTimeout while the application's logger blocks on an entry of a
// session goroutine ("connection accepted") or of Serve's goroutine
// ("serving"); the entry in progress is counted as abandoned.
func TestCloseBoundedWhileLoggerBlocks(t *testing.T) {
	for _, entry := range []string{"connection accepted", "serving"} {
		t.Run(entry, func(t *testing.T) {
			l := newGateLogger(entry)
			s, _ := serving(t, WithCloseTimeout(closeBound), WithLogger(l))
			t.Cleanup(func() { close(l.release) })
			if entry == "connection accepted" {
				_ = dialPeer(t, s)
			}
			select {
			case <-l.entered:
			case <-time.After(boundWait):
				t.Fatalf("the server did not log %q", entry)
			}
			if !returnsWithin(boundWait, func() { _ = s.Close() }) {
				t.Fatalf("Close has not returned after %v (WithCloseTimeout %v) while the logger blocks on the %q entry; Abandoned=%d",
					boundWait, closeBound, entry, s.Abandoned())
			}
			if n := s.Abandoned(); n != 1 {
				t.Fatalf("Abandoned = %d while the logger blocks, want 1", n)
			}
		})
	}
}

// TestLoggerDelaysNoSession (C1, C5): while the application's logger
// blocks, the session goes on: it answers its peer, at most 256 of its
// entries wait and the others are dropped and counted
// (DroppedLogEntries); Close drops and counts those still waiting, and
// nothing is written once the blocked entry returned.
func TestLoggerDelaysNoSession(t *testing.T) {
	const discarded = 300
	l := newGateLogger("connection accepted")
	s, _ := serving(t, WithCloseTimeout(closeBound), WithLogger(l))
	var released sync.Once
	release := func() { released.Do(func() { close(l.release) }) }
	t.Cleanup(release)
	p := dialPeer(t, s)
	select {
	case <-l.entered:
	case <-time.After(boundWait):
		t.Fatal("the session did not log")
	}
	opt, err := encap.Packet{Header: encap.Header{Command: encap.CommandListIdentity, Options: 1}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for range discarded {
		p.write(opt) // discarded, and logged
	}
	// Packets are handled in order: once this one is answered, every
	// discarded one before it was logged.
	p.roundTrip(encap.CommandListServices, 0, nil)
	if n := s.DroppedLogEntries(); n != discarded-256 {
		t.Fatalf("DroppedLogEntries = %d while the logger blocks, want %d", n, discarded-256)
	}
	written := l.written.Load()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if n := s.DroppedLogEntries(); n != discarded {
		t.Fatalf("DroppedLogEntries = %d after Close, want %d", n, discarded)
	}
	release()
	testenv.NoGoroutine(t, "logx.(*Lane).run")
	if n := l.written.Load(); n != written+1 {
		t.Fatalf("%d entries written after Close, want only the blocked one", n-written)
	}
}

// TestCloseWritesEarlierLogEntries: the entries logged before Close, those
// of the connections Close ends included, are written before Close
// returns.
func TestCloseWritesEarlierLogEntries(t *testing.T) {
	l := &recLogger{}
	s := startServer(t, WithLogger(l))
	p := dialPeer(t, s)
	p.register()
	p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !slices.ContainsFunc(l.lines, func(e string) bool { return strings.Contains(e, "connection closed") }) {
		t.Fatalf("the report of the connection Close ended is not logged when Close returns: %q", l.lines)
	}
	if n := s.DroppedLogEntries(); n != 0 {
		t.Fatalf("DroppedLogEntries = %d", n)
	}
}

// TestCloseRunsNoApplicationCodeOnItsCaller (C11): past its bound Close
// does not call the application's logger on its caller.
func TestCloseRunsNoApplicationCodeOnItsCaller(t *testing.T) {
	l := newGateLogger("shutdown abandoned application code")
	s, _ := serving(t, WithCloseTimeout(closeBound), WithLogger(l))
	entered, release := blockingHandler(s)
	t.Cleanup(func() { close(l.release); close(release) })
	p := dialPeer(t, s)
	p.register()
	sendRequest(t, p, cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)}, false)
	<-entered
	if !returnsWithin(boundWait, func() { _ = s.Close() }) {
		t.Fatalf("Close has not returned after %v: past its bound (WithCloseTimeout %v) it calls the application's logger on its caller, which blocks",
			boundWait, closeBound)
	}
}

// TestShutdownCountsWhatItAbandons (C11): an application call in progress
// that Shutdown stops waiting for is counted in Abandoned and reported by
// Shutdown's error.
func TestShutdownCountsWhatItAbandons(t *testing.T) {
	t.Run("report lane", func(t *testing.T) {
		entered, release := make(chan struct{}, 4), make(chan struct{})
		s := startServer(t, WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventCIPConnectionClosed {
				entered <- struct{}{}
				<-release
			}
		}))
		t.Cleanup(func() { close(release) })
		p := dialPeer(t, s)
		p.register()
		p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
		ctx, cancel := context.WithTimeout(context.Background(), closeBound)
		defer cancel()
		err := s.Shutdown(ctx)
		<-entered
		if n := s.Abandoned(); n != 1 || !errors.Is(err, ethernetip.ErrClosed) {
			t.Fatalf("Shutdown = %v and Abandoned = %d while the report of the connection it ended runs, want ErrClosed and 1: the call it stopped waiting for is not counted", err, n)
		}
	})
	t.Run("Assembly.OnWrite", func(t *testing.T) {
		s, err := New(WithCloseTimeout(closeBound))
		if err != nil {
			t.Fatal(err)
		}
		a, err := s.AddAssembly(asmOut, AssemblyOutput, 4)
		if err != nil {
			t.Fatal(err)
		}
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		a.OnWrite(func([]byte, bool) { once.Do(func() { close(entered) }); <-release })
		t.Cleanup(func() { close(release) })
		a.writeIO(nil, []byte{1, 0, 0, 0}, true)
		<-entered
		ctx, cancel := context.WithTimeout(context.Background(), closeBound)
		defer cancel()
		err = s.Shutdown(ctx)
		if n := s.Abandoned(); n != 1 || !errors.Is(err, ethernetip.ErrClosed) {
			t.Fatalf("Shutdown = %v and Abandoned = %d while an I/O OnWrite it stopped waiting for runs, want ErrClosed and 1", err, n)
		}
	})
	t.Run("UDP security events", func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		s := startUDPServer(t, WithCloseTimeout(closeBound), WithSecurityEvents(func(e SecurityEvent) {
			if e.Kind == EventMalformed {
				once.Do(func() { close(entered); <-release })
			}
		}))
		t.Cleanup(func() { close(release) })
		dialUDP(t, s).send(encap.CommandNOP)
		signal(t, entered, "the event")
		err := s.Shutdown(context.Background())
		if n := s.Abandoned(); n != 1 || !errors.Is(err, ethernetip.ErrClosed) {
			t.Fatalf("Shutdown = %v and Abandoned = %d while a security event of the UDP socket it stopped waiting for runs, want ErrClosed and 1", err, n)
		}
	})
}

// TestReportConsumerCallsClose (C4): Close and Shutdown called from the
// consumer of a report on the server's report lane (here the report of a
// Class 3 connection that timed out) do not wait for their own goroutine,
// and count it as abandoned.
func TestReportConsumerCallsClose(t *testing.T) {
	const bound = 2 * time.Second
	for _, tc := range []struct {
		name  string
		close func(*Server)
	}{
		{"Close", func(s *Server) { _ = s.Close() }},
		{"Shutdown(context.Background())", func(s *Server) { _ = s.Shutdown(context.Background()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s *Server
			returned := make(chan time.Duration, 1)
			var once sync.Once
			s = startServer(t, WithCloseTimeout(bound), WithSecurityEvents(func(e SecurityEvent) {
				if e.Kind == EventCIPConnectionClosed {
					once.Do(func() {
						start := time.Now()
						tc.close(s)
						returned <- time.Since(start)
					})
				}
			}))
			p := dialPeer(t, s)
			p.register()
			fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
			fo.OTRPI, fo.TimeoutMultiplier = 1000, 0 // 4 ms
			p.mustOpen(fo)
			select {
			case d := <-returned:
				if d > bound/2 {
					t.Fatalf("%s called from the consumer of a timeout report returned after %v (WithCloseTimeout %v): it waited for its own goroutine",
						tc.name, d.Round(time.Millisecond), bound)
				}
			case <-time.After(bound + boundWait):
				t.Fatalf("%s called from the consumer of a timeout report has not returned after %v (WithCloseTimeout %v)", tc.name, bound+boundWait, bound)
			}
			if n := s.Abandoned(); n != 1 {
				t.Fatalf("Abandoned = %d, want 1: the consumer's own goroutine", n)
			}
		})
	}
}
