// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
)

// TestConnectionEndReportsBounded: the end of a TCP connection (and of the
// Class 3 connections it closes) is reported after the connection gave its
// place back. A consumer that blocks on those reports holds the report
// lane, not one goroutine per connection that ended: while connections
// open and close beyond the TCP connection limit, at most one report is in
// the consumer, the others wait in the lane. Close returns within its
// bound.
func TestConnectionEndReportsBounded(t *testing.T) {
	refuse := errors.New("refused")
	for _, tc := range []struct {
		name  string
		kind  SecurityEventKind
		class bool // open a Class 3 connection before closing
		opts  []Option
	}{
		{name: "connection closed", kind: EventConnectionClosed},
		{name: "Class 3 connection closed", kind: EventCIPConnectionClosed, class: true},
		{name: "connection refused", kind: EventConnectionRefused, opts: []Option{
			WithAuthorizer(func(_ context.Context, op Operation) error {
				if op.Kind == OpConnection {
					return refuse
				}
				return nil
			}),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var in atomic.Int64
			release := make(chan struct{})
			opts := append([]Option{WithMaxSessions(1), WithCloseTimeout(100 * time.Millisecond),
				WithSecurityEvents(func(e SecurityEvent) {
					if e.Kind == tc.kind {
						in.Add(1)
						<-release
					}
				})}, tc.opts...)
			s, _ := serving(t, opts...)
			t.Cleanup(func() { close(release) })
			limit := s.maxTCPConns()
			n := limit + 12
			for i := range n {
				c, err := net.Dial("tcp4", s.Addr().String())
				if err != nil {
					t.Fatalf("connection %d (limit %d): %v", i, limit, err)
				}
				if tc.class {
					p := &peer{t: t, c: c}
					p.register()
					p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
				}
				_ = c.Close()
				// The connection gave its place back, and its end is in
				// the consumer or waits for it (with a Class 3 connection,
				// the lane also holds the TCP connection's own end).
				waitFor(t, "the report of the connection's end", func() bool {
					s.mu.Lock()
					open := len(s.conns)
					s.mu.Unlock()
					s.connEvents.mu.Lock()
					defer s.connEvents.mu.Unlock()
					return open == 0 && in.Load()+int64(len(s.connEvents.queue))+int64(s.connEvents.dropped) >= int64(i+1)
				})
			}
			if got := in.Load(); got > 1 {
				t.Errorf("%d goroutines in the consumer of %v at once, after %d connections (TCP connection limit %d)",
					got, tc.kind, n, limit)
			}
			closed := make(chan struct{})
			go func() { _ = s.Close(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(3 * time.Second):
				t.Fatal("Close has not returned after 3s (WithCloseTimeout 100ms)")
			}
		})
	}
}
