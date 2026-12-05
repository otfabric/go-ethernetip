// SPDX-License-Identifier: MIT

package implicit

import (
	"net"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// Application code that ends the library goroutine it is called on with
// runtime.Goexit: the endpoint and the connection go on without the work
// that goroutine had in hand.

// TestOnDataExits: a new goroutine delivers the next data, and the endpoint
// receives on.
func TestOnDataExits(t *testing.T) {
	e := listen(t)
	p := newPeer(t, e.LocalAddr())
	got := make(chan byte, 1)
	var calls atomic.Int32
	c := open(t, e, Config{Class: 1, ConsumedID: 0x51, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour,
		OnData: func(b []byte, _ bool, _ uint64) {
			if calls.Add(1) == 1 {
				runtime.Goexit()
			}
			got <- b[0]
		}})
	p.send(0x51, 1, []byte{1, 0, 7})
	waitFor(t, "the first OnData call", func() bool { return calls.Load() == 1 })
	p.send(0x51, 2, []byte{2, 0, 8})
	select {
	case b := <-got:
		if b != 8 {
			t.Errorf("OnData got %d, want the second datagram's 8", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no data delivered after OnData ended its goroutine")
	}
	if st := c.Stats(); st.Received != 2 {
		t.Errorf("Received = %d, want 2", st.Received)
	}
}

// TestOnTimeoutExits: the connection is closed as after any timeout.
func TestOnTimeoutExits(t *testing.T) {
	e := listen(t)
	c := open(t, e, Config{Class: 1, ConsumedID: 0x52, ConsumeFormat: FormatModeless, ConsumeSize: 1,
		Timeout: 10 * time.Millisecond, OnTimeout: runtime.Goexit})
	<-c.Done()
	testenv.NoGoroutine(t, "implicit.(*Connection).run")
	if !c.TimedOut() || e.Connections() != 0 {
		t.Errorf("TimedOut %v, %d connections", c.TimedOut(), e.Connections())
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
}

// exitingIOMetrics is IOMetrics whose every hook ends its goroutine the
// first time it is called.
type exitingIOMetrics struct {
	recMetrics
	sent, received, dropped atomic.Bool
}

func exitOnce(b *atomic.Bool) {
	if b.CompareAndSwap(false, true) {
		runtime.Goexit()
	}
}

func (m *exitingIOMetrics) OnIOSent(uint32, int)         { exitOnce(&m.sent) }
func (m *exitingIOMetrics) OnIOReceived(uint32, int)     { exitOnce(&m.received) }
func (m *exitingIOMetrics) OnIODropped(net.Addr, string) { exitOnce(&m.dropped) }

// TestIOMetricsExit: sending, receiving and dropping go on, and the
// endpoint closes.
func TestIOMetricsExit(t *testing.T) {
	mt := &exitingIOMetrics{}
	e := listen(t, WithMetrics(mt))
	p := newPeer(t, e.LocalAddr())
	got := make(chan byte, 4)
	c := open(t, e, Config{Class: 1, ProducedID: 0x53, Destination: p.addr(), ProduceRPI: time.Hour, ProduceSize: 1,
		ConsumedID: 0x54, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour,
		consume: func(b []byte, _ bool) { got <- b[0] }})
	p.recv()
	c.Trigger()
	if m := p.recv(); m.EncapSeq != 2 {
		t.Errorf("second datagram with sequence %d", m.EncapSeq)
	}
	// The hooks are called off the cyclic goroutines, in batches; the rest
	// of a batch whose hook ends the goroutine is not reported. OnIOSent
	// ends it first, so that the datagrams received come in a later batch.
	waitFor(t, "OnIOSent", mt.sent.Load)
	p.send(0x99, 1, []byte{1, 0, 7})
	p.send(0x54, 1, []byte{1, 0, 7})
	p.send(0x54, 2, []byte{2, 0, 9})
	// OnIOReceived runs off the receiving goroutine: the goroutine it ends
	// is not the one that calls OnData, which is called for both.
	for _, want := range []byte{7, 9} {
		select {
		case b := <-got:
			if b != want {
				t.Errorf("OnData got %d, want %d", b, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("OnData not called after the hooks ended their goroutines")
		}
	}
	// OnIODropped is called off the receiving goroutine.
	waitFor(t, "OnIODropped", mt.dropped.Load)
	waitFor(t, "OnIOReceived", mt.received.Load)
	// A datagram is counted after it was sent: the peer can have it first.
	waitFor(t, "two datagrams counted as sent", func() bool { return c.Stats().Sent == 2 })
	if st := c.Stats(); st.Received != 2 {
		t.Errorf("stats %+v", st)
	}
	if es := e.Stats(); es.UnknownConnection != 1 {
		t.Errorf("endpoint stats %+v", es)
	}
}

// TestEndpointStats counts the datagrams the endpoint drops before any
// connection sees them.
func TestEndpointStats(t *testing.T) {
	e := listen(t, WithMetrics(newRecMetrics()))
	p := newPeer(t, e.LocalAddr())
	got := make(chan struct{}, 1)
	open(t, e, Config{Class: 1, ConsumedID: 0x56, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour,
		consume: func([]byte, bool) { got <- struct{}{} }})
	p.raw([]byte{1, 2, 3})
	p.send(0x98, 1, []byte{1, 0, 7})
	p.send(0x56, 1, []byte{1, 0, 7})
	<-got
	if st := e.Stats(); st.Malformed != 1 || st.UnknownConnection != 1 {
		t.Errorf("stats %+v", st)
	}
	for _, r := range []string{DropMalformed, DropUnknownConnection, DropWrongSource, DropWrongSize, DropOldSequence} {
		if r == "" {
			t.Error("empty drop reason")
		}
	}
}

// consumeAllocs is what the endpoint allocates to hand one Class 1 datagram
// to the connection that consumes it, with no metrics, with go1.27.4
// darwin/arm64: 1, with the race detector too (2 at v0.9.0, 9e50185: the
// copy of the connections of the ID now fits on the stack). Revisit with
// the Go version.
const consumeAllocs = 1

// TestUnsetImplicitPathAllocations pins what the implicit receive path
// allocates with no metrics configured, for the library's own consumer
// (internal/iohook) and for OnData (the mailbox).
func TestUnsetImplicitPathAllocations(t *testing.T) {
	t.Run("consumer", func(t *testing.T) {
		receiveAllocations(t, Config{consume: func([]byte, bool) {}})
	})
	t.Run("OnData", func(t *testing.T) {
		receiveAllocations(t, Config{OnData: func([]byte, bool, uint64) {}})
	})
}

func receiveAllocations(t *testing.T, cfg Config) {
	e := listen(t)
	cfg.Class, cfg.ConsumedID, cfg.ConsumeFormat, cfg.ConsumeSize, cfg.Timeout = 1, 0x57, FormatModeless, 1, time.Hour
	c := open(t, e, cfg)
	from := netip.MustParseAddrPort("127.0.0.1:2222")
	const runs = 200
	msgs := make([][]byte, runs+1)
	for i := range msgs {
		seq := uint32(i + 1)
		b, err := Message{ConnID: 0x57, EncapSeq: seq, Payload: []byte{byte(seq), byte(seq >> 8), 1}}.Encode()
		if err != nil {
			t.Fatal(err)
		}
		msgs[i] = b
	}
	i := 0
	n := testing.AllocsPerRun(runs, func() {
		e.handle(from, msgs[i])
		i++
	})
	t.Logf("%v allocations per datagram (%s), %d received", n, runtime.Version(), c.Stats().Received)
	if n > consumeAllocs {
		t.Errorf("%v allocations per datagram with nothing configured, budget %d", n, consumeAllocs)
	}
}
