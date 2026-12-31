// SPDX-License-Identifier: MIT

package implicit

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// IOMetrics.OnIODropped is called off the endpoint's receiving goroutine
// (TESTING.md, rows C1, C4, C11 and C12 of the implicit endpoint).

// heldDrops is IOMetrics whose OnIODropped blocks, from its first call,
// until release is closed; it counts its calls.
type heldDrops struct {
	ethernetip.NopMetrics
	entered, release chan struct{}
	first            sync.Once
	calls            atomic.Int64
	during           func() // called in the first call, before it blocks
}

func newHeldDrops() *heldDrops {
	return &heldDrops{entered: make(chan struct{}), release: make(chan struct{})}
}

func (*heldDrops) OnIOSent(uint32, int)     {}
func (*heldDrops) OnIOReceived(uint32, int) {}
func (m *heldDrops) OnIODropped(net.Addr, string) {
	m.calls.Add(1)
	m.first.Do(func() {
		if m.during != nil {
			m.during()
		}
		close(m.entered)
		<-m.release
	})
}

// receivedAlive returns the next value of ch, which c delivers to; that c
// does not time out meanwhile is what alive measures.
func receivedAlive(t testing.TB, alive *testenv.Timed, c *Connection, ch <-chan byte, what string) byte {
	t.Helper()
	select {
	case <-c.Done():
		alive.Fatalf("the connection timed out, waiting for %s", what)
	case b := <-ch:
		alive.Progress()
		return b
	case <-time.After(testenv.LeakWait):
		t.Fatalf("%s not delivered", what)
	}
	return 0
}

// TestDropHookBlocks (C1): while OnIODropped blocks, an established
// connection receives its data for several of its timeouts, and the
// datagrams dropped meanwhile are counted; once the hook returns, they are
// reported by fewer calls than drops.
func TestDropHookBlocks(t *testing.T) {
	testenv.Undisturbed(t, 25*time.Millisecond, func(t *testenv.Attempt) {
		m := newHeldDrops()
		e := listen(t, WithMetrics(m))
		var free func()
		m.release, free = gate(t)
		p := newPeer(t, e.LocalAddr())
		got := make(chan byte, 64)
		const timeout = 100 * time.Millisecond
		alive := t.Timed()
		c := open(t, e, Config{Class: 1, ConsumedID: 0x54, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: timeout,
			consume: func(b []byte, _ bool) { got <- b[0] }})
		p.send(0x99, 1, []byte{1, 0, 0})
		select {
		case <-m.entered:
		case <-time.After(testenv.LeakWait):
			t.Fatal("OnIODropped not called")
		}
		const rounds = 10
		for i := range rounds {
			p.send(0x99, uint32(i+2), []byte{1, 0, 0}) // dropped while the hook blocks
			p.send(0x54, uint32(i+1), []byte{byte(i + 1), 0, byte(i + 1)})
			if b := receivedAlive(t, alive, c, got, "data while OnIODropped blocks"); b != byte(i+1) {
				t.Fatalf("OnData got %d, want %d", b, i+1)
			}
			time.Sleep(timeout / 4)
		}
		if c.TimedOut() {
			alive.Fatal("the connection timed out while OnIODropped blocked")
		}
		waitFor(t, "the drops counted", func() bool { return e.Stats().UnknownConnection == rounds+1 })
		free()
		waitFor(t, "the drops reported", func() bool {
			return uint64(m.calls.Load())+e.Stats().DropReportsCoalesced == rounds+1
		})
		if n := m.calls.Load(); n > 2 {
			t.Errorf("%d OnIODropped calls for drops while one blocked, want at most 2", n)
		}
	})
}

// TestDropAllocations (C12): a dropped datagram allocates nothing more
// with IOMetrics than without, for a drop of the endpoint (unknown
// connection) and of a connection (wrong size).
func TestDropAllocations(t *testing.T) {
	unknown, _ := Message{ConnID: 0x99, EncapSeq: 1, Payload: []byte{1, 0, 0}}.Encode()
	wrongSize, _ := Message{ConnID: 0x54, EncapSeq: 1, Payload: []byte{1, 0, 1, 2}}.Encode()
	measure := func(opts ...EndpointOption) (float64, float64) {
		e := listen(t, opts...)
		open(t, e, Config{Class: 1, ConsumedID: 0x54, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour})
		from := e.LocalAddr()
		a := testing.AllocsPerRun(200, func() { e.handle(from, unknown) })
		b := testing.AllocsPerRun(200, func() { e.handle(from, wrongSize) })
		return a, b
	}
	baseU, baseW := measure()
	u, w := measure(WithMetrics(newRecMetrics()))
	t.Logf("allocations per drop: unknown %v (%v without metrics), wrong size %v (%v)", u, baseU, w, baseW)
	if u > baseU || w > baseW {
		t.Fatalf("a drop with IOMetrics allocates %v and %v, without %v and %v", u, w, baseU, baseW)
	}
}

// TestDropHookCallsClose (C4): Endpoint.Close called from OnIODropped
// returns.
func TestDropHookCallsClose(t *testing.T) {
	m := newHeldDrops()
	close(m.release)
	var cur atomic.Pointer[Endpoint]
	closed := make(chan error, 1)
	m.during = func() { closed <- cur.Load().Close() }
	e := listen(t, WithMetrics(m))
	cur.Store(e)
	newPeer(t, e.LocalAddr()).send(0x99, 1, []byte{1, 0, 0})
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("Close from OnIODropped has not returned")
	}
	testenv.NoGoroutine(t, "implicit.")
}

// TestCloseAbandonsDropHook (C11): past its bound, Close returns while
// OnIODropped blocks; that call's goroutine, in the application's
// function, is counted (Abandoned) and the only one left, and none is left
// once it returns.
func TestCloseAbandonsDropHook(t *testing.T) {
	m := newHeldDrops()
	e := listen(t, WithMetrics(m), WithCloseTimeout(100*time.Millisecond))
	newPeer(t, e.LocalAddr()).send(0x99, 1, []byte{1, 0, 0})
	select {
	case <-m.entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("OnIODropped not called")
	}
	closed := make(chan error, 1)
	go func() { closed <- e.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("Close waits for OnIODropped")
	}
	if n := e.Abandoned(); n != 1 {
		t.Errorf("Abandoned = %d, want 1", n)
	}
	testenv.Abandoned(t, "implicit.(*heldDrops).OnIODropped")
	close(m.release)
	testenv.NoGoroutine(t, "implicit.")
}
