// SPDX-License-Identifier: MIT

package implicit

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
	"github.com/otfabric/go-ethernetip/internal/workers"
)

// stallConn holds up one write, as a process that stands still would hold
// up the connection's goroutine.
type stallConn struct {
	*net.UDPConn
	stall atomic.Int64
}

func (c *stallConn) WriteToUDPAddrPort(b []byte, a netip.AddrPort) (int, error) {
	if d := c.stall.Swap(0); d > 0 {
		time.Sleep(time.Duration(d))
	}
	return c.UDPConn.WriteToUDPAddrPort(b, a)
}

func loopback(t *testing.T) *net.UDPConn {
	t.Helper()
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return uc
}

// A connection whose goroutine was held up for longer than the timeout has
// not timed out when its data went on arriving meanwhile.
func TestWatchdogLooksAtTheLastDatagram(t *testing.T) {
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			sc := &stallConn{UDPConn: loopback(t)}
			e := testenv.Must(ListenConn(sc))
			defer func() { _ = e.Close() }()
			p := newPeer(t, e.LocalAddr())
			c, err := e.Open(Config{Class: 1, ProducedID: 1, Destination: p.addr(), ProduceRPI: 5 * time.Millisecond, ProduceSize: 1,
				ConsumedID: 2, ConsumeSize: 1, Timeout: 600 * time.Millisecond})
			if err != nil {
				t.Error(err)
				return
			}
			stop := make(chan struct{})
			var sender sync.WaitGroup
			sender.Go(func() {
				for s := uint32(1); ; s++ {
					p.send(2, s, []byte{byte(s), byte(s >> 8), 7})
					select {
					case <-stop:
						return
					case <-time.After(5 * time.Millisecond):
					}
				}
			})
			time.Sleep(50 * time.Millisecond)
			sc.stall.Store(int64(800 * time.Millisecond))
			select {
			case <-c.Done():
				t.Errorf("timed out %v after the last datagram", time.Since(c.Stats().LastReceived))
			case <-time.After(1200 * time.Millisecond):
			}
			close(stop)
			sender.Wait()
			// Without datagrams it does.
			select {
			case <-c.Done():
			case <-time.After(10 * time.Second):
				t.Error("no timeout without datagrams")
			}
		})
	}
	wg.Wait()
}

// Shutdown stops every connection before it waits for the application code
// of one.
func TestShutdownStopsAllBeforeItWaits(t *testing.T) {
	const bound = time.Second
	for range 4 {
		e := listen(t, WithCloseTimeout(bound))
		p := newPeer(t, e.LocalAddr())
		release, in := make(chan struct{}), make(chan struct{}, 1)
		open(t, e, Config{Class: 1, ConsumedID: 1, ConsumeSize: 1, OnData: func([]byte, bool, uint64) { in <- struct{}{}; <-release }})
		var healthy []*Connection
		for i := range 4 {
			healthy = append(healthy, open(t, e, Config{Class: 1, ProducedID: uint32(9 + i), Destination: p.addr(), ProduceRPI: 5 * time.Millisecond, ProduceSize: 1}))
		}
		p.send(1, 1, []byte{1, 0, 1})
		<-in
		start := time.Now()
		_ = e.Shutdown(context.Background())
		for _, c := range healthy {
			if d := c.Stats().LastSent.Sub(start); d > bound/2 {
				t.Errorf("a connection produced for %v after Shutdown began", d)
			}
		}
		close(release)
	}
}

type countReads struct {
	*net.UDPConn
	n atomic.Int64
}

func (c *countReads) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	c.n.Add(1)
	return c.UDPConn.ReadFromUDPAddrPort(b)
}

// A read deadline the application left on the socket neither ends the
// endpoint nor keeps its goroutine spinning.
func TestExpiredReadDeadlineDoesNotSpin(t *testing.T) {
	uc := loopback(t)
	_ = uc.SetReadDeadline(time.Now().Add(-time.Second))
	c := &countReads{UDPConn: uc}
	e := testenv.Must(ListenConn(c))
	defer func() { _ = e.Close() }()
	time.Sleep(100 * time.Millisecond)
	// At most maxErrorBurst reads for each pause of a millisecond.
	if n := c.n.Load(); n > 110*maxErrorBurst {
		t.Errorf("%d reads in 100 ms", n)
	}
	if n := e.Stats().ReceiveErrors; n != 0 {
		t.Errorf("%d receive errors of a deadline", n)
	}
}

// A connection closed from its own callback is not kept for ever.
func TestAbandonedConnectionsAreLetGo(t *testing.T) {
	e := listen(t)
	p := newPeer(t, e.LocalAddr())
	const n = 50
	for i := range n {
		id := uint32(i + 1)
		var c *Connection
		ready, done := make(chan struct{}), make(chan struct{})
		c = open(t, e, Config{Class: 1, ConsumedID: id, ConsumeSize: 1, OnData: func([]byte, bool, uint64) { <-ready; _ = c.Close(); close(done) }})
		close(ready)
		p.send(id, 1, []byte{1, 0, 1})
		<-done
		waitFor(t, "the callback's end", func() bool { return c.AbandonedRunning() == 0 })
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if k := len(e.abandonedConns); k > 1 {
		t.Errorf("%d of %d closed connections kept", k, n)
	}
}

type joinConn struct {
	*net.UDPConn
	joining chan struct{}
	fail    chan struct{}
}

func (c joinConn) JoinGroup(_, _ netip.Addr) error {
	close(c.joining)
	<-c.fail
	return errors.New("no")
}
func (joinConn) LeaveGroup(_, _ netip.Addr) error         { return nil }
func (joinConn) SetMulticastInterface(_ netip.Addr) error { return nil }

// An Open that fails leaves no delivery goroutine and delivers nothing
// once it returned.
func TestFailedOpenEndsItsDelivery(t *testing.T) {
	jc := joinConn{UDPConn: loopback(t), joining: make(chan struct{}), fail: make(chan struct{})}
	e := testenv.Must(ListenConn(jc))
	defer func() { _ = e.Close() }()
	p := newPeer(t, e.LocalAddr())
	var calls atomic.Int64
	var wg *workers.Group
	go func() {
		<-jc.joining
		e.mu.Lock()
		for c := range e.all {
			wg = &c.wg
		}
		e.mu.Unlock()
		p.send(5, 1, []byte{1, 0, 1})
		for calls.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		close(jc.fail)
	}()
	_, err := e.Open(Config{Class: 1, ConsumedID: 5, ConsumeSize: 1, Group: netip.MustParseAddr("239.192.1.1"),
		OnData: func([]byte, bool, uint64) { calls.Add(1) }})
	if err == nil {
		t.Fatal("Open succeeded without its group")
	}
	if !wg.Stopped() {
		t.Error("the delivery goroutine is still waited for by nobody")
	}
	if e.Consumes(5) {
		t.Error("the connection ID is still consumed")
	}
}

type sizeMetrics struct {
	ethernetip.NopMetrics
	sent, received chan int
}

func put(c chan int, n int) {
	select {
	case c <- n:
	default:
	}
}
func (m sizeMetrics) OnIOSent(_ uint32, n int)     { put(m.sent, n) }
func (m sizeMetrics) OnIOReceived(_ uint32, n int) { put(m.received, n) }
func (m sizeMetrics) OnIODropped(net.Addr, string) {}

// Both ends report the same size for a datagram.
func TestMetricSizesAreThoseOfTheDatagram(t *testing.T) {
	m := sizeMetrics{sent: make(chan int, 1), received: make(chan int, 1)}
	a, b := listen(t, WithMetrics(m)), listen(t, WithMetrics(m))
	open(t, b, Config{Class: 1, ConsumedID: 7, ConsumeSize: 8})
	open(t, a, Config{Class: 1, ProducedID: 7, ProduceSize: 8, ProduceRPI: 5 * time.Millisecond, Destination: b.LocalAddr()})
	if s, r := <-m.sent, <-m.received; s != r {
		t.Errorf("OnIOSent size %d, OnIOReceived size %d", s, r)
	}
}
