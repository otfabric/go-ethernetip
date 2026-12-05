// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// TestShutdownBoundedByCloseReports (C8, C11): Shutdown returns within its
// context while the consumer of the security events blocks on the report
// of a connection Shutdown ended; that report runs on the server's lane of
// connection-end events, not on Shutdown's caller, it is counted as abandoned, and its
// goroutine is the only one left until it returns.
func TestShutdownBoundedByCloseReports(t *testing.T) {
	entered, release := make(chan struct{}, 4), make(chan struct{})
	s := startServer(t, WithSecurityEvents(func(e SecurityEvent) {
		if e.Kind == EventCIPConnectionClosed {
			entered <- struct{}{}
			<-release
		}
	}))
	p := dialPeer(t, s)
	p.register()
	for range 2 {
		p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
	}
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		done <- s.Shutdown(ctx)
	}()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, ethernetip.ErrClosed) {
			t.Fatalf("Shutdown = %v", err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("Shutdown has not returned while a report of a connection it ended blocks")
	}
	select {
	case <-entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("no connection reported")
	}
	if n := s.Abandoned(); n != 1 {
		t.Fatalf("Abandoned = %d while the report blocks, want 1", n)
	}
	if n := s.DroppedEvents(); n != 1 {
		t.Fatalf("%d security events dropped, want 1 (the second connection's, waiting when Shutdown returned)", n)
	}
	testenv.Abandoned(t, "server.TestShutdownBoundedByCloseReports.func1")
	close(release)
	testenv.NoGoroutine(t, "server.")
}
