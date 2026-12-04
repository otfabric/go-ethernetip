// SPDX-License-Identifier: MIT

package server

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
)

// heldSent is IOMetrics whose OnIOSent blocks, once armed, until release
// is closed.
type heldSent struct {
	ethernetip.NopMetrics
	armed   atomic.Bool
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (m *heldSent) OnIOSent(uint32, int) {
	if m.armed.Load() {
		m.once.Do(func() { close(m.entered); <-m.release })
	}
}
func (*heldSent) OnIOReceived(uint32, int)     {}
func (*heldSent) OnIODropped(net.Addr, string) {}

// TestBlockedOnIOSentKeepsProduction (C1): while IOMetrics.OnIOSent
// blocks, a multicast production goes on at its RPI for every connection
// that consumes it: an owner and a listen-only connection of another
// session.
func TestBlockedOnIOSentKeepsProduction(t *testing.T) {
	m := &heldSent{entered: make(chan struct{}), release: make(chan struct{})}
	s := startIOServer(t, WithMetrics(m))
	defer close(m.release)
	a := dialPeer(t, s)
	a.register()
	sock := newIOSocket(t)
	owner := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
	owner.OTParams.Size, owner.TOParams.Type = asmSize+2+4, cip.ConnectionMulticast
	owner.OTRPI, owner.TORPI = 5000, 5000
	r1, _ := a.mustOpen(owner, sock.sockaddrTO())
	b := dialPeer(t, s)
	b.register()
	lo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmListenOnly, asmIn))
	lo.OTParams.Size, lo.TOParams.Type = 2, cip.ConnectionMulticast
	lo.OTRPI, lo.TORPI = 5000, 5000
	if r2, _ := b.mustOpen(lo); r2.TOConnID != r1.TOConnID {
		t.Fatal("the listen-only connection consumes another production")
	}
	s.cm.mu.Lock()
	var prod *production
	for _, p := range s.cm.productions {
		prod = p
	}
	s.cm.mu.Unlock()
	if prod == nil {
		t.Fatal("no multicast production")
	}
	m.armed.Store(true)
	select {
	case <-m.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("OnIOSent not called")
	}
	start := prod.conn.Stats().Sent
	// 20 RPIs' worth of datagrams while the hook blocks.
	waitFor(t, "the production while OnIOSent blocks", func() bool { return prod.conn.Stats().Sent >= start+20 })
}
