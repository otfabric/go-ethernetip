// SPDX-License-Identifier: MIT

package implicit

import (
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// memConn is the socket of an endpoint in a synctest bubble, where time is
// exact: it keeps what the endpoint sends, with the time, and hands it what
// a test sends.
type memConn struct {
	in     chan []byte
	closed chan struct{}
	once   sync.Once

	mu   sync.Mutex
	sent []Message
	at   []time.Time
}

var memPeer = netip.MustParseAddrPort("10.0.0.9:2222")

func (c *memConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	select {
	case d := <-c.in:
		return copy(b, d), memPeer, nil
	case <-c.closed:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (c *memConn) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) {
	m, err := Decode(slices.Clone(b))
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	c.sent, c.at = append(c.sent, m), append(c.at, time.Now())
	c.mu.Unlock()
	return len(b), nil
}

func (c *memConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 2222} }

func (c *memConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// send hands the endpoint a datagram of connection id, and waits until the
// endpoint has handled it.
func (c *memConn) send(t *testing.T, id, seq uint32, count uint16, data ...byte) {
	t.Helper()
	b, err := Message{ConnID: id, EncapSeq: seq, Payload: AppendPayload(nil, 1, FormatModeless, Payload{SeqCount: count, Data: data})}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	c.in <- b
	synctest.Wait()
}

func inBubble(t *testing.T, f func(*testing.T, *Endpoint, *memConn)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		c := &memConn{in: make(chan []byte), closed: make(chan struct{})}
		e, err := ListenConn(c)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = e.Close() }()
		f(t, e, c)
	})
}

// Both sequence numbers of a connection come round: the one of the datagram
// after 2^32 datagrams (49 days at 1 ms), the one of the data after 65536
// changes. A consumer goes on over both, and takes what came before for
// old, as it did before they came round.
func TestConsumedSequencesComeRound(t *testing.T) {
	inBubble(t, func(t *testing.T, e *Endpoint, mc *memConn) {
		var got []byte
		c := open(t, e, Config{Class: 1, ConsumedID: 7, ConsumeSize: 1, OnData: func(b []byte, _ bool, _ uint64) { got = append(got, b[0]) }})
		for _, d := range []struct {
			seq   uint32
			count uint16
			data  byte
		}{
			{math.MaxUint32 - 1, math.MaxUint16 - 1, 1},
			{math.MaxUint32, math.MaxUint16, 2},
			{0, 0, 3},
			{1, 1, 4},
			{math.MaxUint32, 9, 50}, // a datagram from before
			{1, 9, 51},              // the last one again
			{2, 1, 52},              // a new datagram with the same data count
			{3, math.MaxUint16, 53}, // and with one from before
			{4, 0, 5},               // which the next change follows
			{0x80000003, 1, 6},      // as far ahead as a newer one can be
			{2, 2, 7},               // again, over the end
			{0x80000002, 3, 54},     // one further is an old one
		} {
			mc.send(t, 7, d.seq, d.count, d.data)
		}
		if want := []byte{1, 2, 3, 4, 5, 6, 7}; !slices.Equal(got, want) {
			t.Errorf("delivered %v, want %v", got, want)
		}
		if st := c.Stats(); st.Received != 9 || st.Duplicates != 2 || st.Dropped != 3 {
			t.Errorf("received %d, duplicates %d, dropped %d, want 9, 2 and 3", st.Received, st.Duplicates, st.Dropped)
		}
	})
}

// A producer goes on over the end of both sequence numbers, and a consumer
// of this package takes all of it.
func TestProducedSequencesComeRound(t *testing.T) {
	inBubble(t, func(t *testing.T, e *Endpoint, mc *memConn) {
		c := open(t, e, Config{Class: 1, ProducedID: 8, Destination: memPeer, ProduceRPI: time.Hour, ProduceSize: 1})
		synctest.Wait()
		c.mu.Lock()
		c.encapSeq, c.seqCount = math.MaxUint32-2, math.MaxUint16-2
		c.mu.Unlock()
		mc.mu.Lock()
		mc.sent = nil
		mc.mu.Unlock()
		for i := range 5 {
			if err := c.SetProduced([]byte{byte(i + 1)}, true); err != nil {
				t.Fatal(err)
			}
			c.Trigger()
			synctest.Wait()
		}
		var seqs []uint32
		var counts []uint16
		var got []byte
		open(t, e, Config{Class: 1, ConsumedID: 9, ConsumeSize: 1, OnData: func(b []byte, _ bool, _ uint64) { got = append(got, b[0]) }})
		for _, m := range mc.sent {
			p, err := SplitPayload(m.Payload, 1, FormatModeless)
			if err != nil {
				t.Fatal(err)
			}
			seqs, counts = append(seqs, m.EncapSeq), append(counts, p.SeqCount)
			mc.send(t, 9, m.EncapSeq, p.SeqCount, p.Data...)
		}
		if want := []uint32{math.MaxUint32 - 1, math.MaxUint32, 0, 1, 2}; !slices.Equal(seqs, want) {
			t.Errorf("datagrams %d, want %d", seqs, want)
		}
		if want := []uint16{math.MaxUint16 - 1, math.MaxUint16, 0, 1, 2}; !slices.Equal(counts, want) {
			t.Errorf("data counts %d, want %d", counts, want)
		}
		if want := []byte{1, 2, 3, 4, 5}; !slices.Equal(got, want) {
			t.Errorf("consumed %v, want %v", got, want)
		}
	})
}

// The watchdog's times are exact: FirstTimeout for the first datagram and
// Timeout for each after it. A datagram that is dropped for its age does not
// keep a connection alive.
func TestTimeoutBoundary(t *testing.T) {
	const first, timeout = 10 * time.Second, 400 * time.Millisecond
	cfg := func(ended *time.Time) Config {
		return Config{Class: 1, ConsumedID: 7, ConsumeSize: 1, FirstTimeout: first, Timeout: timeout, OnTimeout: func() { *ended = time.Now() }}
	}
	inBubble(t, func(t *testing.T, e *Endpoint, mc *memConn) {
		var ended time.Time
		began := time.Now()
		c := open(t, e, cfg(&ended))
		<-c.Done()
		synctest.Wait()
		if d := ended.Sub(began); d != first {
			t.Errorf("without a datagram: %v, want %v", d, first)
		}

		c = open(t, e, cfg(&ended))
		for i := range uint32(3) {
			mc.send(t, 7, 10+i, uint16(i), 1)
			time.Sleep(timeout - time.Nanosecond)
			synctest.Wait()
			if c.TimedOut() {
				t.Fatalf("datagram %d: timed out before the timeout", i)
			}
		}
		mc.send(t, 7, 20, 20, 1)
		last := time.Now()
		for range 3 {
			time.Sleep(timeout / 4)
			mc.send(t, 7, 19, 21, 1)
		}
		<-c.Done()
		synctest.Wait()
		if d := ended.Sub(last); d != timeout {
			t.Errorf("%v after the last datagram, want %v", d, timeout)
		}
	})
}

// Production is at once and then each ProduceRPI, and ends with the
// connection. A trigger adds a datagram and does not move the others; on a
// connection that only consumes it does nothing.
func TestProductionTimes(t *testing.T) {
	inBubble(t, func(t *testing.T, e *Endpoint, mc *memConn) {
		const rpi = 20 * time.Millisecond
		began := time.Now()
		c := open(t, e, Config{Class: 1, ProducedID: 8, Destination: memPeer, ProduceRPI: rpi, ProduceSize: 1})
		consumer := open(t, e, Config{Class: 1, ConsumedID: 7, ConsumeSize: 1})
		time.Sleep(rpi + rpi/4)
		c.Trigger()
		consumer.Trigger()
		time.Sleep(2 * rpi)
		_ = c.Close()
		time.Sleep(10 * rpi)
		var at []time.Duration
		for _, x := range mc.at {
			at = append(at, x.Sub(began))
		}
		if want := []time.Duration{0, rpi, rpi + rpi/4, 2 * rpi, 3 * rpi}; !slices.Equal(at, want) {
			t.Errorf("sent at %v, want %v", at, want)
		}
		if n := e.Stats().SendErrors; n != 0 {
			t.Errorf("%d datagrams failed", n)
		}
	})
}
