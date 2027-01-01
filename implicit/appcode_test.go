// SPDX-License-Identifier: MIT

package implicit

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// No application code runs on the cyclic goroutines (the receiving
// goroutine, the connections' goroutines): OnData is delivered from a
// mailbox on a goroutine of the connection's, production sends the data of
// SetProduced, and socket errors are logged off them (C1, C5, C12).

// TestBlockedOnDataKeepsConnections (C1): while OnData of one connection
// blocks, that connection and another one of the endpoint receive their
// data and do not time out; the data that arrived meanwhile is delivered
// once, the latest, with the number of datagrams it replaced.
func TestBlockedOnDataKeepsConnections(t *testing.T) {
	testenv.Undisturbed(t, 125*time.Millisecond, func(t *testenv.Attempt) {
		e := listen(t)
		p := newPeer(t, e.LocalAddr())
		// The timeout must leave room for a shared runner's stalls: a round
		// waits for b's delivery and sleeps timeout/4 between a's datagrams,
		// and 100 ms timed a out legitimately on a macOS Intel runner
		// (2026-12-11), while OnData's block delayed nothing.
		const timeout = 500 * time.Millisecond
		entered := make(chan struct{})
		release, free := gate(t)
		type delivery struct {
			b      byte
			missed uint64
		}
		slow := make(chan delivery, 4)
		var first sync.Once
		alive := t.Timed() // a and b
		a := open(t, e, Config{Class: 1, ConsumedID: 0x60, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: timeout,
			OnData: func(b []byte, _ bool, missed uint64) {
				first.Do(func() { close(entered); <-release })
				slow <- delivery{b[0], missed}
			}})
		got := make(chan byte, 64)
		b := open(t, e, Config{Class: 1, ConsumedID: 0x61, ConsumeFormat: FormatModeless, ConsumeSize: 1, Timeout: timeout,
			OnData: func(b []byte, _ bool, _ uint64) { got <- b[0] }})
		p.send(0x60, 1, []byte{1, 0, 1})
		select {
		case <-entered:
		case <-time.After(testenv.LeakWait):
			t.Fatal("OnData not called")
		}
		const rounds = 10
		for i := range rounds {
			p.send(0x60, uint32(i+2), []byte{byte(i + 2), 0, byte(i + 2)})
			p.send(0x61, uint32(i+1), []byte{byte(i + 1), 0, byte(i + 1)})
			if v := receivedAlive(t, alive, b, got, "data while another connection's OnData blocks"); v != byte(i+1) {
				t.Fatalf("OnData got %d, want %d", v, i+1)
			}
			time.Sleep(timeout / 4)
		}
		if a.TimedOut() || b.TimedOut() {
			alive.Fatalf("timed out while OnData blocked: %v, %v", a.TimedOut(), b.TimedOut())
		}
		waitFor(t, "the datagrams received", func() bool { return a.Stats().Received == rounds+1 })
		free()
		if d := <-slow; d.b != 1 || d.missed != 0 {
			t.Fatalf("first delivery %+v", d)
		}
		if d := <-slow; d.b != rounds+1 || d.missed != rounds-1 {
			t.Fatalf("delivery after the block %+v, want %d with %d missed", d, rounds+1, rounds-1)
		}
		if st := a.Stats(); st.Overwritten != rounds-1 {
			t.Fatalf("Overwritten = %d, want %d", st.Overwritten, rounds-1)
		}
	})
}

// TestSetProduced: production sends the data of SetProduced, with the
// run/idle it gives; a production without new data is counted (Repeated).
func TestSetProduced(t *testing.T) {
	e := listen(t)
	p := newPeer(t, e.LocalAddr())
	c := open(t, e, Config{Class: 1, ProducedID: 0x62, Destination: p.addr(), ProduceRPI: time.Hour,
		ProduceFormat: FormatHeader32, ProduceSize: 2})
	// The first production, before SetProduced: zeros, run.
	m := p.recv()
	if pl, err := SplitPayload(m.Payload, 1, FormatHeader32); err != nil || pl.Header != RunBit || string(pl.Data) != "\x00\x00" {
		t.Fatalf("first datagram %+v %v", pl, err)
	}
	if err := c.SetProduced([]byte{5, 6}, false); err != nil {
		t.Fatal(err)
	}
	c.Trigger()
	m = p.recv()
	if pl, err := SplitPayload(m.Payload, 1, FormatHeader32); err != nil || pl.Header != 0 || string(pl.Data) != "\x05\x06" {
		t.Fatalf("datagram after SetProduced %+v %v", pl, err)
	}
	c.Trigger()
	p.recv()
	// The peer can read the datagram before the connection has counted it.
	waitFor(t, "the third datagram counted", func() bool { return c.Stats().Sent == 3 })
	if st := c.Stats(); st.Repeated != 2 || st.Sent != 3 {
		t.Fatalf("stats %+v, want 2 repeated of 3 sent: the first and the last", st)
	}
	if err := c.SetProduced([]byte{1}, true); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("SetProduced of 1 octet = %v", err)
	}
	cons := open(t, e, Config{Class: 1, ConsumedID: 0x63, ConsumeSize: 1, Timeout: time.Hour})
	if err := cons.SetProduced(nil, true); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("SetProduced on a consumer = %v", err)
	}
	own := open(t, e, Config{Class: 1, ProducedID: 0x64, Destination: p.addr(), ProduceRPI: time.Hour, ProduceSize: 1,
		produce: func() ([]byte, bool) { return []byte{1}, true }})
	if err := own.SetProduced([]byte{1}, true); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Errorf("SetProduced on a connection of the library's = %v", err)
	}
	_ = c.Close()
	if err := c.SetProduced([]byte{1, 2}, true); !errors.Is(err, ethernetip.ErrClosed) {
		t.Errorf("SetProduced after Close = %v", err)
	}
}

// blockingLogger blocks every Debug entry until release is closed.
type blockingLogger struct {
	recLogger
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	calls   atomic.Int32
}

func newBlockingLogger() *blockingLogger {
	return &blockingLogger{entered: make(chan struct{}), release: make(chan struct{})}
}

func (l *blockingLogger) Debugf(f string, a ...any) {
	l.calls.Add(1)
	l.once.Do(func() { close(l.entered) })
	<-l.release
	l.recLogger.Debugf(f, a...)
}

// TestSendFailureLoggerBlocks (C1): while the logger blocks on the entry
// of a datagram not sent, the connection's goroutine goes on: it keeps
// producing, and its watchdog times the connection out.
func TestSendFailureLoggerBlocks(t *testing.T) {
	log := newBlockingLogger()
	defer close(log.release)
	e := listen(t, WithLogger(log))
	timedOut := make(chan struct{})
	// An IPv6 destination cannot be reached from the endpoint's IPv4
	// socket: every send fails.
	c := open(t, e, Config{Class: 1, ProducedID: 0x65, Destination: netip.MustParseAddrPort("[::1]:2222"),
		ProduceRPI: time.Millisecond, ProduceSize: 1,
		ConsumedID: 0x66, ConsumeSize: 1, Timeout: 50 * time.Millisecond, OnTimeout: func() { close(timedOut) }})
	select {
	case <-log.entered:
	case <-time.After(testenv.LeakWait):
		t.Fatal("the failed send not logged")
	}
	select {
	case <-timedOut:
	case <-time.After(2 * time.Second):
		t.Fatal("the connection did not time out while the logger blocked")
	}
	if !c.TimedOut() {
		t.Error("TimedOut = false")
	}
}

// failingReader is a socket whose reads fail n times, then report it
// closed.
type failingReader struct{ n int }

var errRead = errors.New("read: connection refused")

func (r *failingReader) ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error) {
	if r.n == 0 {
		return 0, netip.AddrPort{}, net.ErrClosed
	}
	r.n--
	return 0, netip.AddrPort{}, errRead
}

// TestReceiveErrorsLoggedOffReceiver (C1, C5): errors the socket reports
// (such as ICMP errors a peer induces) are counted, and logged off the
// receiving goroutine, one entry for those since the previous one: a
// blocked logger does not stall the receiving goroutine.
func TestReceiveErrorsLoggedOffReceiver(t *testing.T) {
	log := newBlockingLogger()
	e := listen(t, WithLogger(log))
	const n = 3*maxErrorBurst + 1
	done := make(chan struct{})
	go func() {
		e.receive(&failingReader{n: n}, e.wg.Add())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		close(log.release)
		t.Fatal("the receiving goroutine stalls on socket errors")
	}
	if st := e.Stats(); st.ReceiveErrors != n {
		t.Errorf("ReceiveErrors = %d, want %d", st.ReceiveErrors, n)
	}
	<-log.entered
	close(log.release)
	waitFor(t, "the errors logged", func() bool { return log.has("I/O receive errors") })
	if c := log.calls.Load(); c > 2 {
		t.Errorf("%d log entries for %d errors, want at most 2", c, n)
	}
}

// TestFaultReportAllocations (C12): counting a socket error allocates
// nothing.
func TestFaultReportAllocations(t *testing.T) {
	e := listen(t)
	e.errs.add(faultReceive, errRead) // starts the lane
	if a := testing.AllocsPerRun(100, func() { e.errs.add(faultReceive, errRead) }); a != 0 {
		t.Fatalf("%v allocations per error", a)
	}
}
