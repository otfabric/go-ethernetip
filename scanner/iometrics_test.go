// SPDX-License-Identifier: MIT

package scanner

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/server"
)

// heldReceived is IOMetrics whose OnIOReceived blocks, once armed, until
// release is closed.
type heldReceived struct {
	ethernetip.NopMetrics
	armed   atomic.Bool
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (*heldReceived) OnIOSent(uint32, int) {}
func (m *heldReceived) OnIOReceived(uint32, int) {
	if m.armed.Load() {
		m.once.Do(func() { close(m.entered); <-m.release })
	}
}
func (*heldReceived) OnIODropped(net.Addr, string) {}

// TestBlockedIOMetricsTimesOutNothing (C1): while the target's
// IOMetrics.OnIOReceived blocks on a datagram of one originator, the
// connection of another originator receives its data at the target for
// three of its timeouts and is not timed out.
func TestBlockedIOMetricsTimesOutNothing(t *testing.T) {
	testenv.Undisturbed(t, 80*time.Millisecond, func(t *testenv.Attempt) {
		m := &heldReceived{entered: make(chan struct{}), release: make(chan struct{})}
		a := startAdapter(t, "127.0.0.1:0", server.WithMetrics(m))
		defer close(m.release)
		first := newScanner(t, dial(t, a.addr))
		second := newScanner(t, dial(t, a.addr))
		const rpi = 5 * time.Millisecond
		alive := t.Timed() // the connection of the second originator
		other, err := second.Open(ctxT(t), bigOwner(rpi))
		if err != nil {
			t.Fatal(err)
		}
		var received uint64
		// reaches waits until the target received n datagrams.
		reaches := func(what string, n uint64) {
			t.Helper()
			eventually(t, testenv.LeakWait, what, func() bool {
				st, ok := a.srv.IOStats(other.Info().OTConnID)
				if !ok {
					alive.Fatalf("the target timed out the second originator's connection, waiting for %s", what)
				}
				if st.Received > received {
					received = st.Received
					alive.Progress()
				}
				return received >= n
			})
		}
		reaches("datagrams of the second originator at the target", 1)
		m.armed.Store(true)
		if _, err := first.Open(ctxT(t), expiring(rpi)); err != nil {
			t.Fatal(err)
		}
		select {
		case <-m.entered:
		case <-time.After(testenv.LeakWait):
			t.Fatal("OnIOReceived not called")
		}
		// The connection times out after 64 RPIs without data.
		const datagrams = 3 * 64
		reaches("datagrams of the second originator while OnIOReceived blocks", received+datagrams)
	})
}
