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

// IOMetrics.OnIOSent and OnIOReceived are called off the cyclic goroutines
// (TESTING.md, rows C1, C4, C5, C11 and C12 of the implicit endpoint).

// heldIO is IOMetrics whose OnIOReceived (or OnIOSent, with sent) blocks,
// from its first call, until release is closed; it counts the calls.
type heldIO struct {
	ethernetip.NopMetrics
	sent             bool
	entered, release chan struct{}
	first            sync.Once
	received, sents  atomic.Int64
	during           func() // called in the first call, before it blocks
}

func newHeldIO(sent bool) *heldIO {
	return &heldIO{sent: sent, entered: make(chan struct{}), release: make(chan struct{})}
}

func (m *heldIO) hold() {
	m.first.Do(func() {
		if m.during != nil {
			m.during()
		}
		close(m.entered)
		<-m.release
	})
}

func (m *heldIO) OnIOSent(uint32, int) {
	m.sents.Add(1)
	if m.sent {
		m.hold()
	}
}

func (m *heldIO) OnIOReceived(uint32, int) {
	m.received.Add(1)
	if !m.sent {
		m.hold()
	}
}

func (*heldIO) OnIODropped(net.Addr, string) {}

func entered(t testing.TB, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(testenv.LeakWait):
		t.Fatalf("%s not called", what)
	}
}

// TestIOReceivedHookBlocks (C1): while OnIOReceived blocks on the datagram
// of one connection, another connection of the endpoint receives its data
// for ten of its timeouts and does not time out.
func TestIOReceivedHookBlocks(t *testing.T) {
	testenv.Undisturbed(t, 25*time.Millisecond, func(t *testenv.Attempt) {
		m := newHeldIO(false)
		e := listen(t, WithMetrics(m))
		var free func()
		m.release, free = gate(t)
		p := newPeer(t, e.LocalAddr())
		const timeout = 100 * time.Millisecond
		open(t, e, Config{Class: 1, ConsumedID: 0x53, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour})
		got := make(chan byte, 64)
		alive := t.Timed()
		c := open(t, e, Config{Class: 1, ConsumedID: 0x54, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: timeout,
			consume: func(b []byte, _ bool) { got <- b[0] }})
		p.send(0x53, 1, []byte{1, 0, 0})
		entered(t, m.entered, "OnIOReceived")
		const rounds = 10
		for i := range rounds {
			p.send(0x54, uint32(i+1), []byte{byte(i + 1), 0, byte(i + 1)})
			if b := receivedAlive(t, alive, c, got, "data while OnIOReceived blocks"); b != byte(i+1) {
				t.Fatalf("OnData got %d, want %d", b, i+1)
			}
			time.Sleep(timeout / 4)
		}
		if c.TimedOut() {
			alive.Fatal("the connection timed out while OnIOReceived blocked")
		}
		free()
		waitFor(t, "the datagrams reported", func() bool { return m.received.Load() == rounds+1 })
	})
}

// TestIOSentHookBlocks (C1): while OnIOSent blocks, the connection goes on
// producing at its RPI: a producing goroutine (for a multicast production,
// shared by every listener of it) does not wait for the hook.
func TestIOSentHookBlocks(t *testing.T) {
	m := newHeldIO(true)
	e := listen(t, WithMetrics(m))
	p := newPeer(t, e.LocalAddr())
	c := open(t, e, Config{Class: 1, ProducedID: 0x61, ProduceRPI: 2 * time.Millisecond, Destination: p.addr(),
		ProduceFormat: FormatModeless, ProduceSize: 1})
	entered(t, m.entered, "OnIOSent")
	defer close(m.release)
	start := c.Stats().Sent
	for range 20 {
		p.recv()
	}
	waitFor(t, "20 datagrams sent while OnIOSent blocks", func() bool { return c.Stats().Sent-start >= 20 })
}

// TestIOReportsBounded (C5): while OnIOReceived blocks, at most 1024
// datagrams wait for it; the others are counted (IOReportsDropped) and
// every datagram is counted by the connection, reported or not.
func TestIOReportsBounded(t *testing.T) {
	m := newHeldIO(false)
	e := listen(t, WithMetrics(m))
	p := newPeer(t, e.LocalAddr())
	c := open(t, e, Config{Class: 0, ConsumedID: 0x54, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour})
	p.send(0x54, 1, []byte{0})
	entered(t, m.entered, "OnIOReceived")
	const n = maxIOReports + 200
	for i := range n {
		p.send(0x54, uint32(i+2), []byte{byte(i)})
		if i%64 == 63 {
			// Paced: the socket's receive buffer drops nothing.
			waitFor(t, "the datagrams received", func() bool { return c.Stats().Received == uint64(i+2) })
		}
	}
	waitFor(t, "every datagram received", func() bool { return c.Stats().Received == n+1 })
	dropped := e.Stats().IOReportsDropped
	if dropped == 0 || dropped > n+1-maxIOReports {
		t.Fatalf("%d reports dropped of %d datagrams, want between 1 and %d", dropped, n+1, n+1-maxIOReports)
	}
	close(m.release)
	waitFor(t, "the reports", func() bool { return uint64(m.received.Load())+e.Stats().IOReportsDropped == n+1 })
}

// TestIOReportAllocations (C12): a datagram received allocates nothing more
// with IOMetrics than without.
func TestIOReportAllocations(t *testing.T) {
	measure := func(opts ...EndpointOption) float64 {
		e := listen(t, opts...)
		open(t, e, Config{Class: 0, ConsumedID: 0x54, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour})
		from := e.LocalAddr()
		var seq uint32
		return testing.AllocsPerRun(200, func() {
			seq++
			b, _ := Message{ConnID: 0x54, EncapSeq: seq, Payload: []byte{1}}.Encode()
			e.handle(from, b)
		})
	}
	base := measure()
	with := measure(WithMetrics(newRecMetrics()))
	t.Logf("allocations per datagram: %v with IOMetrics, %v without", with, base)
	if with > base {
		t.Fatalf("a datagram with IOMetrics allocates %v, without %v", with, base)
	}
}

// TestIOHookCallsClose (C4): Endpoint.Close called from OnIOReceived
// returns.
func TestIOHookCallsClose(t *testing.T) {
	m := newHeldIO(false)
	close(m.release)
	var cur atomic.Pointer[Endpoint]
	closed := make(chan error, 1)
	m.during = func() { closed <- cur.Load().Close() }
	e := listen(t, WithMetrics(m))
	cur.Store(e)
	open(t, e, Config{Class: 0, ConsumedID: 0x54, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour})
	newPeer(t, e.LocalAddr()).send(0x54, 1, []byte{1})
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("Close from OnIOReceived has not returned")
	}
	testenv.NoGoroutine(t, "implicit.")
}

// TestCloseAbandonsIOHook (C11): past its bound, Close returns while
// OnIOReceived blocks; that call's goroutine, in the application's
// function, is counted (Abandoned) and the only one left, and none is left
// once it returns.
func TestCloseAbandonsIOHook(t *testing.T) {
	m := newHeldIO(false)
	e := listen(t, WithMetrics(m), WithCloseTimeout(100*time.Millisecond))
	open(t, e, Config{Class: 0, ConsumedID: 0x54, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: time.Hour})
	newPeer(t, e.LocalAddr()).send(0x54, 1, []byte{1})
	entered(t, m.entered, "OnIOReceived")
	closed := make(chan error, 1)
	go func() { closed <- e.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testenv.LeakWait):
		t.Fatal("Close waits for OnIOReceived")
	}
	if n := e.Abandoned(); n != 1 {
		t.Errorf("Abandoned = %d, want 1", n)
	}
	testenv.Abandoned(t, "implicit.(*heldIO).OnIOReceived")
	close(m.release)
	testenv.NoGoroutine(t, "implicit.")
}
