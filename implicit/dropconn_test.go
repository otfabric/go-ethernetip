// SPDX-License-Identifier: MIT

package implicit

import (
	"net"
	"sync"
	"testing"
	"time"
)

// connDrops implements IOMetrics and IODropConnMetrics: it records the
// connection ID of each reason, and that OnIODropped is not called.
type connDrops struct {
	recMetrics
	mu    sync.Mutex
	ids   map[string]uint32
	plain int
}

func (m *connDrops) OnIODropped(net.Addr, string) {
	m.mu.Lock()
	m.plain++
	m.mu.Unlock()
}

func (m *connDrops) OnIODroppedConn(_ net.Addr, id uint32, reason string) {
	m.mu.Lock()
	m.ids[reason] = id
	m.mu.Unlock()
}

func (m *connDrops) id(reason string) (uint32, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.ids[reason]
	return id, ok
}

// TestDropConnectionID (OBS-R02): an IOMetrics that implements
// IODropConnMetrics gets the connection ID of each drop: the one the
// datagram carried, an unknown one included, and 0 for a datagram that
// does not decode; OnIODropped is not called then.
func TestDropConnectionID(t *testing.T) {
	m := &connDrops{recMetrics: *newRecMetrics(), ids: map[string]uint32{}}
	e := listen(t, WithMetrics(m))
	p := newPeer(t, e.LocalAddr())
	open(t, e, Config{Class: 1, ConsumedID: 0x77, ConsumeFormat: FormatModeless, ConsumeSize: 2, Timeout: time.Minute})
	p.raw([]byte{0xFF})              // does not decode
	p.send(0x1234, 1, []byte{1, 0})  // unknown connection
	p.send(0x77, 1, []byte{1, 0, 1}) // wrong size: 1 octet of data
	for _, c := range []struct {
		reason string
		want   uint32
	}{{DropMalformed, 0}, {DropUnknownConnection, 0x1234}, {DropWrongSize, 0x77}} {
		waitFor(t, c.reason, func() bool { _, ok := m.id(c.reason); return ok })
		if id, _ := m.id(c.reason); id != c.want {
			t.Errorf("%s: connection ID 0x%X, want 0x%X", c.reason, id, c.want)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.plain != 0 {
		t.Errorf("OnIODropped called %d times beside OnIODroppedConn", m.plain)
	}
}
