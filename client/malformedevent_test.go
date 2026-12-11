// SPDX-License-Identifier: MIT

package client

import (
	"errors"
	"sync"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// eventLog records the security events of a client.
type eventLog struct {
	mu sync.Mutex
	ev []SecurityEvent
}

func (l *eventLog) add(e SecurityEvent) {
	l.mu.Lock()
	l.ev = append(l.ev, e)
	l.mu.Unlock()
}

func (l *eventLog) malformed() (n uint64, last SecurityEvent) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.ev {
		if e.Kind == EventMalformed {
			n += e.Count
			last = e
		}
	}
	return n, last
}

// TestEventMalformed (OBS-R02): what the target sends that does not decode
// is a typed fact keyed by its session. A reply is reported once, on the
// caller, before it gets ErrProtocol; SendUnitData packets the reader drops
// are reported off the reader, with the number of packets each event
// covers adding up to DropStats.Malformed.
func TestEventMalformed(t *testing.T) {
	t.Run("reply", func(t *testing.T) {
		f := newFakeTarget(t, func(p *peer, pkt encap.Packet) {
			p.send(t, encap.Packet{Header: pkt.Header, Data: []byte{1, 2}})
		})
		var l eventLog
		c := dialT(t, f.addr(), WithSecurityEvents(l.add))
		_, err := c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1)
		if !errors.Is(err, ethernetip.ErrProtocol) {
			t.Fatalf("GetAttributeSingle = %v, want ErrProtocol", err)
		}
		n, ev := l.malformed()
		if n != 1 || ev.Session != c.Session() || ev.Session == 0 || ev.ConnID != 0 || ev.Err == nil || ev.Target != c.Addr() {
			t.Fatalf("%d malformed, last %+v; want one on session 0x%X", n, ev, c.Session())
		}
		if ev.Kind.String() != "malformed" {
			t.Errorf("String = %q", ev.Kind)
		}
	})
	t.Run("dropped by the reader", func(t *testing.T) {
		const perRequest = 5
		var l eventLog
		c := dialT(t, droppingTarget(t, perRequest).addr(), WithSecurityEvents(l.add), WithTimeout(2*time.Second))
		if _, err := c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); err != nil {
			t.Fatal(err)
		}
		eventually(t, 5*time.Second, "the malformed packets reported", func() bool {
			n, _ := l.malformed()
			return n == c.Drops().Malformed && n == perRequest
		})
		if _, ev := l.malformed(); ev.Session != fakeSession || ev.Err == nil {
			t.Fatalf("last event %+v, want session 0x%X and the error", ev, fakeSession)
		}
	})
}
