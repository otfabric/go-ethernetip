// SPDX-License-Identifier: MIT

package implicit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// OnTimeout is accounted by Close (TESTING.md, rows C4 and C11 of the
// implicit endpoint): no OnTimeout runs after Endpoint.Close or
// Connection.Close returned.

// TestCloseWaitsForOnTimeout (C11): Endpoint.Close and Connection.Close,
// called while OnTimeout of a connection that timed out runs, return only
// once it returned.
func TestCloseWaitsForOnTimeout(t *testing.T) {
	for _, which := range []string{"Endpoint", "Connection"} {
		t.Run(which, func(t *testing.T) {
			e := listen(t)
			entered, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			free := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(free) // on failure too: no goroutine is left blocked
			var returned atomic.Bool
			c := open(t, e, Config{Class: 1, ConsumedID: 0x57, ConsumeFormat: FormatModeless, ConsumeSize: 1,
				Timeout: 10 * time.Millisecond, OnTimeout: func() {
					close(entered)
					<-release
					returned.Store(true)
				}})
			select {
			case <-entered:
			case <-time.After(testenv.LeakWait):
				t.Fatal("OnTimeout not called")
			}
			closed := make(chan struct{})
			go func() {
				if which == "Endpoint" {
					_ = e.Close()
				} else {
					_ = c.Close()
				}
				close(closed)
			}()
			select {
			case <-closed:
				t.Fatal("Close returned while OnTimeout runs")
			case <-time.After(50 * time.Millisecond):
			}
			free()
			select {
			case <-closed:
			case <-time.After(testenv.LeakWait):
				t.Fatal("Close did not return after OnTimeout")
			}
			if !returned.Load() {
				t.Fatal("Close returned before OnTimeout")
			}
			if which == "Endpoint" {
				testenv.NoGoroutine(t, "implicit.(*Connection).run")
			}
		})
	}
}

// TestOnTimeoutCallsClose (C4): Endpoint.Close and Connection.Close called
// from OnTimeout return.
func TestOnTimeoutCallsClose(t *testing.T) {
	for _, which := range []string{"Endpoint", "Connection"} {
		t.Run(which, func(t *testing.T) {
			e := listen(t)
			var cur atomic.Pointer[Connection]
			closed := make(chan struct{})
			c := open(t, e, Config{Class: 1, ConsumedID: 0x58, ConsumeFormat: FormatModeless, ConsumeSize: 1,
				Timeout: 10 * time.Millisecond, OnTimeout: func() {
					if which == "Endpoint" {
						_ = e.Close()
					} else {
						for cur.Load() == nil {
							time.Sleep(time.Millisecond)
						}
						_ = cur.Load().Close()
					}
					close(closed)
				}})
			cur.Store(c)
			select {
			case <-closed:
			case <-time.After(testenv.LeakWait):
				t.Fatalf("%s.Close from OnTimeout has not returned", which)
			}
			testenv.NoGoroutine(t, "implicit.(*Connection).run")
		})
	}
}
