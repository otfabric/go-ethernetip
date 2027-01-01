// SPDX-License-Identifier: MIT

package scanner

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/implicit"
)

// ioCounts is an ethernetip.Metrics that implements IOMetrics.
type ioCounts struct {
	ethernetip.NopMetrics
	sent, received atomic.Int64
}

func (m *ioCounts) OnIOSent(uint32, int)         { m.sent.Add(1) }
func (m *ioCounts) OnIOReceived(uint32, int)     { m.received.Add(1) }
func (m *ioCounts) OnIODropped(net.Addr, string) {}

// TestWithMetrics (OBS-R01): WithMetrics gives the scanner's own endpoint
// its IOMetrics; with WithEndpoint, New refuses it.
func TestWithMetrics(t *testing.T) {
	a := startAdapter(t, "127.0.0.1:0")
	m := &ioCounts{}
	s := newScanner(t, dial(t, a.addr), WithMetrics(m))
	io, err := s.Open(ctxT(t), owner(5*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = io.Shutdown(ctxT(t)) }()
	eventually(t, 3*time.Second, "I/O counted by the scanner's metrics", func() bool { return m.sent.Load() > 0 && m.received.Load() > 0 })

	ep, err := implicit.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ep.Close() }()
	if _, err := New(dial(t, a.addr), WithEndpoint(ep), WithMetrics(m)); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Fatalf("New with WithEndpoint and WithMetrics = %v, want ErrInvalidOption", err)
	}
}
