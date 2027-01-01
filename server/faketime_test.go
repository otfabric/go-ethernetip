// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/implicit"
)

// The tests of this file run a whole server in a synctest bubble: its TCP
// connections are net.Pipe, its I/O socket is a memIO. Time is the bubble's,
// so the limits that are 10 s, 120 s or a connection timeout are checked at
// their exact value and just before it, and no load moves them.

// memIO is the I/O socket of a server in a bubble. It keeps what the server
// sends, with the time, and hands it what a test sends.
type memIO struct {
	in     chan memDatagram
	closed chan struct{}
	once   sync.Once

	mu   sync.Mutex
	sent []memSent
}

type memDatagram struct {
	b    []byte
	from netip.AddrPort
}

type memSent struct {
	at  time.Time
	to  netip.AddrPort
	msg implicit.Message
}

func newMemIO() *memIO {
	return &memIO{in: make(chan memDatagram), closed: make(chan struct{})}
}

func (c *memIO) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	select {
	case d := <-c.in:
		return copy(b, d.b), d.from, nil
	case <-c.closed:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (c *memIO) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	m, err := implicit.Decode(append([]byte(nil), b...))
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	c.sent = append(c.sent, memSent{time.Now(), to, m})
	c.mu.Unlock()
	return len(b), nil
}

func (c *memIO) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222} }

func (c *memIO) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// take returns what the server sent since the last take.
func (c *memIO) take() []memSent {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sent
	c.sent = nil
	return s
}

// tcpPipe is a net.Pipe end with the addresses of a TCP connection.
type tcpPipe struct {
	net.Conn
	remote *net.TCPAddr
}

func (c tcpPipe) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 44818} }
func (c tcpPipe) RemoteAddr() net.Addr { return c.remote }

// bubble is a server in a synctest bubble.
type bubble struct {
	t  *testing.T
	s  *Server
	l  *pipeListener
	io *memIO
}

// inBubble runs f with a server that has the test assemblies. The server is
// closed when f returns.
func inBubble(t *testing.T, f func(*testing.T, *bubble), opts ...Option) {
	t.Helper()
	runBubble(t, nil, false, f, opts...)
}

// runBubble is inBubble with EtherNet/IP over TLS, unless cfg is nil. With
// own, the server treats the sockets as those Listen opens: it calls their
// methods directly, and not as an application's code.
func runBubble(t *testing.T, cfg *tls.Config, own bool, f func(*testing.T, *bubble), opts ...Option) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		s, err := New(opts...)
		if err != nil {
			t.Fatal(err)
		}
		addAssemblies(t, s)
		b := &bubble{t: t, s: s, l: newPipeListener(), io: newMemIO()}
		ep, err := implicit.ListenConn(b.io)
		if err != nil {
			t.Fatal(err)
		}
		var l net.Listener = b.l
		if cfg != nil {
			l = tls.NewListener(b.l, cfg)
		}
		if err := s.UseListeners(l, nil, ep); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		s.ownIO = own
		s.mu.Unlock()
		served := make(chan error, 1)
		go func() { served <- s.Serve() }()
		defer func() {
			_ = s.Close()
			if err := <-served; !errors.Is(err, ethernetip.ErrClosed) {
				t.Errorf("Serve = %v, want ErrClosed", err)
			}
			_ = ep.Close()
		}()
		f(t, b)
	})
}

// dial connects host number n of the originators.
func (b *bubble) dial(n byte) *peer {
	b.t.Helper()
	near, far := net.Pipe()
	b.l.conns <- tcpPipe{far, &net.TCPAddr{IP: net.IPv4(10, 0, 0, n), Port: 50000}}
	b.t.Cleanup(func() { _ = near.Close() })
	return &peer{t: b.t, c: near}
}

// closedAfter reads until the server closes the connection of p, and returns
// how long that took.
func closedAfter(t *testing.T, p *peer) time.Duration {
	t.Helper()
	began := time.Now()
	_ = p.c.SetReadDeadline(time.Time{})
	for {
		if _, err := p.c.Read(make([]byte, 64)); err != nil {
			return time.Since(began)
		}
	}
}

// places returns the TCP connections, sessions and sources the server counts.
func (b *bubble) places() (conns, sessions, sources int) {
	b.s.mu.Lock()
	defer b.s.mu.Unlock()
	return len(b.s.conns), len(b.s.sessions), len(b.s.bySource)
}

// A peer that stops reading loses its session at the write deadline, 10 s
// after its reply was due, and its places come back. Until then it holds
// nobody else up.
func TestPeerThatStopsReading(t *testing.T) {
	stops := func(t *testing.T, b *bubble) {
		p, q := b.dial(1), b.dial(2)
		p.register()
		q.register()
		began := time.Now()
		p.send(encap.CommandListServices, 0, nil) // and never reads
		time.Sleep(10*time.Second - time.Nanosecond)
		synctest.Wait()
		if n := b.s.Sessions(); n != 2 {
			t.Fatalf("%d sessions just before the write deadline, want 2", n)
		}
		if r := q.get(cip.ClassIdentity, 1, 1); !r.OK() {
			t.Errorf("another session meanwhile: %s", r.Status)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if c, n, src := b.places(); c != 1 || n != 1 || src != 1 {
			t.Errorf("%v after the request: %d connections, %d sessions, %d sources, want the other one", time.Since(began), c, n, src)
		}
	}
	t.Run("Listen", func(t *testing.T) { runBubble(t, nil, true, stops) })
	t.Run("UseListeners", func(t *testing.T) { runBubble(t, nil, false, stops) })
}

// Close while the server writes a reply that nobody reads (L4): it does not
// wait for the write deadline.
func TestCloseDuringReplyWrite(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		p.send(encap.CommandListServices, 0, nil)
		synctest.Wait() // the session writes the reply
		began := time.Now()
		if err := b.s.Close(); err != nil {
			t.Error(err)
		}
		if d := time.Since(began); d != 0 {
			t.Errorf("Close took %v", d)
		}
		if n := b.s.Abandoned(); n != 0 {
			t.Errorf("Abandoned = %d", n)
		}
		if c, n, src := b.places(); c != 0 || n != 0 || src != 0 {
			t.Errorf("%d connections, %d sessions, %d sources left", c, n, src)
		}
	})
}

// A TLS handshake that stands still ends after 10 s; Close does not wait for
// it (L5). Neither leaves a place taken.
func TestStalledTLSHandshake(t *testing.T) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{selfSigned(t)}}
	t.Run("deadline", func(t *testing.T) {
		runBubble(t, cfg, true, func(t *testing.T, b *bubble) {
			p := b.dial(1)
			if d := closedAfter(t, p); d != 10*time.Second {
				t.Errorf("closed after %v, want 10 s", d)
			}
			synctest.Wait()
			if c, _, src := b.places(); c != 0 || src != 0 {
				t.Errorf("%d connections, %d sources left", c, src)
			}
		})
	})
	t.Run("Close", func(t *testing.T) {
		runBubble(t, cfg, true, func(t *testing.T, b *bubble) {
			b.dial(1)
			synctest.Wait()
			if c, _, _ := b.places(); c != 1 {
				t.Fatalf("%d connections in the handshake, want 1", c)
			}
			began := time.Now()
			_ = b.s.Close()
			if d := time.Since(began); d != 0 {
				t.Errorf("Close took %v", d)
			}
			if c, n, src := b.places(); c != 0 || n != 0 || src != 0 {
				t.Errorf("%d connections, %d sessions, %d sources left", c, n, src)
			}
		})
	})
}

// Close while the Authorizer decides about a RegisterSession (L5): the
// decision's context ends, and the allowance that comes too late registers
// nothing.
func TestCloseDuringRegisterSession(t *testing.T) {
	var asked atomic.Bool
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.send(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode())
		synctest.Wait()
		if !asked.Load() {
			t.Fatal("the Authorizer was not asked")
		}
		began := time.Now()
		_ = b.s.Close()
		if d := time.Since(began); d != 0 {
			t.Errorf("Close took %v", d)
		}
		if c, n, src := b.places(); c != 0 || n != 0 || src != 0 {
			t.Errorf("%d connections, %d sessions, %d sources left", c, n, src)
		}
	}, WithAuthorizer(func(ctx context.Context, op Operation) error {
		if op.Kind == OpRegisterSession {
			asked.Store(true)
			<-ctx.Done()
		}
		return nil
	}))
}

// The inactivity timeout counts from the last packet, whatever it was, and
// ends the connection at its value and not before. A connection without a
// session has the same one.
func TestInactivityTimeoutBoundary(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p, silent := b.dial(1), b.dial(2)
		p.register()
		for range 3 {
			time.Sleep(120*time.Second - time.Nanosecond)
			synctest.Wait()
			if n := b.s.Sessions(); n != 1 {
				t.Fatalf("%d sessions just before the timeout, want 1", n)
			}
			p.send(encap.CommandNOP, 0, nil)
			synctest.Wait()
		}
		if d := closedAfter(t, silent); d != 0 {
			t.Errorf("a connection that sent nothing was still open, and closed after another %v", d)
		}
		if d := closedAfter(t, p); d != 120*time.Second {
			t.Errorf("closed %v after the last packet, want 120 s", d)
		}
		synctest.Wait()
		if c, n, src := b.places(); c != 0 || n != 0 || src != 0 {
			t.Errorf("%d connections, %d sessions, %d sources left", c, n, src)
		}
	})
}

// A Class 3 connection ends at its timeout (O->T RPI times the multiplier)
// after the last request and not before. A repeated request counts too.
func TestClass3TimeoutBoundary(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
		fo.OTRPI, fo.TimeoutMultiplier = 1_000_000, 1 // 8 s
		reply, _ := p.mustOpen(fo)
		req := cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1)}
		for i, seq := range []uint16{1, 2, 2, 2} {
			time.Sleep(8*time.Second - time.Nanosecond)
			synctest.Wait()
			if n := len(b.s.Connections()); n != 1 {
				t.Fatalf("request %d: %d connections just before the timeout, want 1", i, n)
			}
			if _, _, r := connectedResponse(t, p.unitData(reply.OTConnID, seq, req)); !r.OK() {
				t.Fatalf("request %d: %s", i, r.Status)
			}
		}
		time.Sleep(8*time.Second - time.Nanosecond)
		synctest.Wait()
		if n := len(b.s.Connections()); n != 1 {
			t.Fatalf("%d connections just before the timeout, want 1", n)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if n := len(b.s.Connections()); n != 0 {
			t.Errorf("%d connections at the timeout, want 0", n)
		}
		if n := cmCounter(t, p, 8); n != 1 {
			t.Errorf("timeouts = %d, want 1", n)
		}
	})
}

// sendOT sends O->T data of connection id from host n.
func (b *bubble) sendOT(n byte, id, seq uint32, count uint16, run bool, data []byte) {
	h := uint32(0)
	if run {
		h = implicit.RunBit
	}
	msg := implicit.Message{ConnID: id, EncapSeq: seq, Payload: implicit.AppendPayload(nil, 1, implicit.FormatHeader32,
		implicit.Payload{SeqCount: count, Header: h, Data: data})}
	d, err := msg.Encode()
	if err != nil {
		b.t.Fatal(err)
	}
	b.sendDatagram(n, d)
}

// sendDatagram sends the I/O socket of the server d from host n, and waits
// until the server has handled it.
func (b *bubble) sendDatagram(n byte, d []byte) {
	b.io.in <- memDatagram{d, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, n}), 2222)}
	synctest.Wait()
}

// An I/O connection, by time alone: the server produces at the T->O RPI from
// the open on, waits for the first O->T data the larger of 10 s and the
// timeout, and the timeout for the next. Its end frees the output, stops the
// production and says idle.
func TestIOConnectionTimes(t *testing.T) {
	for _, tc := range []struct {
		name           string
		otRPI          uint32
		multiplier     uint8
		first, timeout time.Duration
	}{
		{"timeout below 10 s", 100_000, 0, 10 * time.Second, 400 * time.Millisecond},
		{"timeout above 10 s", 1_000_000, 3, 32 * time.Second, 32 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, b *bubble) {
				p := b.dial(1)
				p.register()
				out := b.s.Assembly(asmOut)
				open := func() cip.ForwardOpenReply {
					t.Helper()
					fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
					fo.OTRPI, fo.TORPI, fo.TimeoutMultiplier = tc.otRPI, 50_000, tc.multiplier
					r, _ := p.mustOpen(fo)
					return r
				}
				alive := func(want int, when string) {
					t.Helper()
					synctest.Wait()
					if n := len(b.s.Connections()); n != want {
						t.Fatalf("%d connections %s, want %d", n, when, want)
					}
				}
				began := time.Now()
				id := open().TOConnID
				time.Sleep(tc.first - time.Nanosecond)
				alive(1, "just before the first timeout")
				sent := b.io.take()
				if want := int(tc.first / (50 * time.Millisecond)); len(sent) != want {
					t.Fatalf("%d datagrams before the first timeout, want %d", len(sent), want)
				}
				for i, d := range sent {
					if at := d.at.Sub(began); d.msg.ConnID != id || d.to != netip.MustParseAddrPort("10.0.0.1:2222") ||
						at != time.Duration(i)*50*time.Millisecond || d.msg.EncapSeq != uint32(i+1) {
						t.Fatalf("datagram %d at %v: connection %#x to %v, sequence %d", i, at, d.msg.ConnID, d.to, d.msg.EncapSeq)
					}
				}
				time.Sleep(time.Nanosecond)
				alive(0, "at the first timeout")

				r := open()
				b.sendOT(1, r.OTConnID, 1, 1, true, []byte{1, 2, 3, 4, 5, 6, 7, 8})
				time.Sleep(tc.timeout - time.Nanosecond)
				alive(1, "just before the timeout")
				if !out.Run() || out.Data()[0] != 1 {
					t.Errorf("output %x, run %v", out.Data(), out.Run())
				}
				b.sendOT(1, r.OTConnID, 2, 2, true, []byte{2, 2, 3, 4, 5, 6, 7, 8})
				time.Sleep(tc.timeout - time.Nanosecond)
				alive(1, "just before the timeout of the second datagram")
				time.Sleep(time.Nanosecond)
				alive(0, "at the timeout")
				if out.Run() || out.Data()[0] != 2 {
					t.Errorf("output after the timeout %x, run %v", out.Data(), out.Run())
				}
				b.io.take()
				time.Sleep(time.Second)
				synctest.Wait()
				if s := b.io.take(); len(s) != 0 {
					t.Errorf("%d datagrams after the timeout", len(s))
				}
				open() // the output is free
			})
		})
	}
}

// kept is what the server holds for its peers, by table.
type kept struct {
	tcp, sessions, sources                int
	connections, explicit, ids, multicast int
	producers, owned                      int
	producing                             bool // it sends datagrams
}

func (b *bubble) kept() kept {
	synctest.Wait()
	var k kept
	k.tcp, k.sessions, k.sources = b.places()
	cm := b.s.cm
	cm.mu.Lock()
	k.connections, k.explicit, k.ids, k.multicast = len(cm.conns), len(cm.explicit), len(cm.ids), len(cm.productions)
	cm.mu.Unlock()
	for _, i := range []uint32{asmIn, asmOut} {
		a := b.s.Assembly(i)
		a.mu.Lock()
		k.producers += len(a.producers)
		if a.owner != nil || a.run {
			k.owned++
		}
		a.mu.Unlock()
	}
	b.io.take()
	time.Sleep(time.Second)
	synctest.Wait()
	k.producing = len(b.io.take()) != 0
	return k
}

// Whatever ends a connection, and whatever kind it is, nothing of it is left
// in any table of the server: a peer that opens and ends connections for
// ever makes the server hold no more than one that opened them once.
func TestNothingKeptAfterTheEnd(t *testing.T) {
	multicast := func(path cip.Path, size uint16) cip.ForwardOpen {
		fo := fwdOpen(1, cip.TriggerCyclic, path)
		fo.OTParams.Size, fo.TOParams.Type = size, cip.ConnectionMulticast
		return fo
	}
	kinds := []struct {
		name string
		open func() []cip.ForwardOpen
	}{
		{"Class 3", func() []cip.ForwardOpen {
			return []cip.ForwardOpen{fwdOpen(3, cip.TriggerApplication, explicitPath)}
		}},
		{"exclusive owner", func() []cip.ForwardOpen {
			return []cip.ForwardOpen{fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))}
		}},
		{"change of state", func() []cip.ForwardOpen {
			return []cip.ForwardOpen{fwdOpen(1, cip.TriggerChangeOfState, ioPath(0, asmOut, asmIn))}
		}},
		{"multicast, with a listen-only", func() []cip.ForwardOpen {
			return []cip.ForwardOpen{multicast(ioPath(0, asmOut, asmIn), asmSize+2+4), multicast(ioPath(0, asmListenOnly, asmIn), 2)}
		}},
	}
	ends := []struct {
		name string
		end  func(t *testing.T, b *bubble, p *peer, fos []cip.ForwardOpen, ids []uint32)
	}{
		{"Forward_Close", func(t *testing.T, _ *bubble, p *peer, fos []cip.ForwardOpen, _ []uint32) {
			for i := len(fos) - 1; i >= 0; i-- {
				if r := p.close(fos[i].Triad, fos[i].Path); !r.OK() {
					t.Error(r.Status)
				}
			}
		}},
		{"timeout", func(*testing.T, *bubble, *peer, []cip.ForwardOpen, []uint32) { time.Sleep(20 * time.Second) }},
		{"CloseConnection", func(t *testing.T, b *bubble, _ *peer, _ []cip.ForwardOpen, ids []uint32) {
			for i := len(ids) - 1; i >= 0; i-- {
				if !b.s.CloseConnection(ids[i]) {
					t.Errorf("connection %d of %d was not open", i, len(ids))
				}
			}
		}},
	}
	for _, k := range kinds {
		for _, e := range ends {
			t.Run(k.name+", "+e.name, func(t *testing.T) {
				inBubble(t, func(t *testing.T, b *bubble) {
					p := b.dial(1)
					p.register()
					before := b.kept()
					if before != (kept{tcp: 1, sessions: 1, sources: 1}) {
						t.Fatalf("before the first connection: %+v", before)
					}
					for round := range 3 {
						fos := k.open()
						var ids []uint32
						for _, fo := range fos {
							r, _ := p.mustOpen(fo)
							ids = append(ids, r.OTConnID)
						}
						if n := b.kept().connections; n != len(fos) {
							t.Fatalf("%d connections open, want %d", n, len(fos))
						}
						e.end(t, b, p, fos, ids)
						if after := b.kept(); after != before {
							t.Fatalf("round %d: %+v, want %+v", round, after, before)
						}
						for i, id := range ids {
							if b.s.io.Consumes(id) {
								t.Fatalf("round %d: the I/O endpoint still consumes connection %d", round, i)
							}
						}
					}
				})
			})
		}
	}

	// The end of a session takes its Class 3 connections; its I/O
	// connections stay until their timeout.
	t.Run("the session's end", func(t *testing.T) {
		inBubble(t, func(t *testing.T, b *bubble) {
			for n := byte(1); n <= 20; n++ {
				p := b.dial(n)
				p.register()
				p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
				p.mustOpen(fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn)))
				_ = p.c.Close()
				if k := b.kept(); k != (kept{connections: 1, ids: 1, owned: 1, producing: true}) {
					t.Fatalf("after the session's end: %+v", k)
				}
				time.Sleep(20 * time.Second)
				if k := b.kept(); k != (kept{}) {
					t.Fatalf("after the I/O timeout: %+v", k)
				}
			}
		})
	})

	// An open that fails in the end, after its places were taken.
	t.Run("failed open", func(t *testing.T) {
		inBubble(t, func(t *testing.T, b *bubble) {
			p := b.dial(1)
			p.register()
			before := b.kept()
			_ = b.s.io.Close()
			for _, k := range kinds[1:] {
				for range 3 {
					if r, _ := p.open(k.open()[0]); connStatus(r) != cip.ConnStatusNoBufferMemory {
						t.Errorf("%s: %s %x", k.name, r.Status, r.Extended)
					}
				}
				if after := b.kept(); after != before {
					t.Errorf("%s: %+v, want %+v", k.name, after, before)
				}
			}
		})
	})
}

// Two Forward_Opens of one triad that are both decided at the same time open
// one connection: the second finds the triad taken.
func TestSameTriadAtOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		fo   cip.ForwardOpen
	}{
		{"Class 3", fwdOpen(3, cip.TriggerApplication, explicitPath)},
		{"I/O", func() cip.ForwardOpen {
			fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmInputOnly, asmIn))
			fo.OTParams.Size = 2
			return fo
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var waiting atomic.Int32
			var both chan struct{} // of the bubble
			inBubble(t, func(t *testing.T, b *bubble) {
				both = make(chan struct{})
				got := make(chan cip.Response, 2)
				for range 2 {
					p := b.dial(1)
					p.register()
					go func() { r, _ := p.openNoFatal(tc.fo); got <- r }()
				}
				synctest.Wait()
				if n := waiting.Load(); n != 2 {
					t.Fatalf("%d decisions in progress, want 2", n)
				}
				close(both)
				x, y := <-got, <-got
				if y.OK() {
					x, y = y, x
				}
				if !x.OK() || connStatus(y) != cip.ConnStatusInUse {
					t.Errorf("%s %x and %s %x, want one open and one refused as in use", x.Status, x.Extended, y.Status, y.Extended)
				}
				if k := b.kept(); k.connections != 1 || k.ids != 1 || k.producing == (k.explicit == 1) {
					t.Errorf("%+v, want one connection", k)
				}
			}, WithAuthorizer(func(_ context.Context, op Operation) error {
				if op.Kind == OpForwardOpen {
					waiting.Add(1)
					<-both
				}
				return nil
			}))
		})
	}
}

// Datagrams that are not the originator's next one change no output, keep no
// connection alive and are counted: from another host, for an unknown
// connection, with the T->O ID, of another size, without a payload, and from
// before the last one.
func TestForeignDatagramsChangeNothing(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
		fo.OTRPI, fo.TORPI, fo.TimeoutMultiplier = 100_000, 1_000_000, 0 // 400 ms
		r, _ := p.mustOpen(fo)
		own := []byte{1, 1, 1, 1, 1, 1, 1, 1}
		b.sendOT(1, r.OTConnID, 100, 100, true, own)
		last := time.Now()
		foreign := []byte{9, 9, 9, 9, 9, 9, 9, 9}
		for _, f := range []func(){
			func() { b.sendOT(2, r.OTConnID, 101, 101, true, foreign) },
			func() { b.sendOT(1, r.OTConnID+1, 102, 102, true, foreign) },
			func() { b.sendOT(1, r.TOConnID, 103, 103, true, foreign) },
			func() { b.sendOT(1, r.OTConnID, 104, 104, true, foreign[:7]) },
			func() { b.sendOT(1, r.OTConnID, 105, 105, true, append(foreign, 9)) },
			func() { b.sendOT(1, r.OTConnID, 100, 106, true, foreign) },
			func() { b.sendOT(1, r.OTConnID, 99, 107, false, foreign) },
			func() { b.sendDatagram(1, []byte{1, 0}) },
			func() { b.sendDatagram(1, nil) },
		} {
			time.Sleep(40 * time.Millisecond)
			f()
			if out := b.s.Assembly(asmOut); !bytes.Equal(out.Data(), own) || !out.Run() {
				t.Fatalf("%v after the originator's datagram: output %x, run %v", time.Since(last), out.Data(), out.Run())
			}
		}
		if st, ok := b.s.IOStats(r.OTConnID); !ok || st.Received != 1 || st.Dropped != 5 {
			t.Errorf("%+v, want 1 received and 5 dropped", st)
		}
		if st := b.s.io.Stats(); st.UnknownConnection != 2 || st.Malformed != 2 {
			t.Errorf("%+v, want 2 for an unknown connection and 2 malformed", st)
		}
		time.Sleep(400*time.Millisecond - time.Since(last) - time.Nanosecond)
		synctest.Wait()
		if n := len(b.s.Connections()); n != 1 {
			t.Fatalf("%d connections before the timeout", n)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if n := len(b.s.Connections()); n != 0 {
			t.Errorf("%d connections at the timeout: another datagram kept the connection", n)
		}
	})
}

// A listen-only connection is one to a multicast production: point to point
// it is refused also next to an owner.
func TestListenOnlyPointToPointNextToAnOwner(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		owner := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
		owner.TOParams.Type = cip.ConnectionMulticast
		p.mustOpen(owner)
		fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmListenOnly, asmIn))
		fo.OTParams.Size = 2
		if r, _ := p.open(fo); connStatus(r) != cip.ConnStatusNonListenOnlyNotOpened {
			t.Errorf("point to point: %s %x", r.Status, r.Extended)
		}
		fo.TOParams.Type = cip.ConnectionMulticast
		p.mustOpen(fo)
	})
}

// A change-of-state connection produces when its data changes, at once, and
// at the RPI; the same data again is no change. A cyclic one produces at the
// RPI only.
func TestChangeOfStateTimes(t *testing.T) {
	for _, tc := range []struct {
		trigger cip.Trigger
		want    []time.Duration
	}{
		{cip.TriggerChangeOfState, []time.Duration{0, 3 * time.Second, 5 * time.Second, 10 * time.Second}},
		{cip.TriggerCyclic, []time.Duration{0, 10 * time.Second}},
	} {
		t.Run(tc.trigger.String(), func(t *testing.T) {
			inBubble(t, func(t *testing.T, b *bubble) {
				p := b.dial(1)
				p.register()
				fo := fwdOpen(1, tc.trigger, ioPath(0, asmInputOnly, asmIn))
				fo.OTParams.Size, fo.OTRPI, fo.TORPI = 2, 10_000_000, 10_000_000
				began := time.Now()
				p.mustOpen(fo)
				for at, v := range []byte{0, 0, 0, 7, 7, 8, 8} { // at each second
					if err := b.s.Assembly(asmIn).SetData(bytes.Repeat([]byte{v}, asmSize)); err != nil {
						t.Error(at, err)
					}
					time.Sleep(time.Second)
				}
				time.Sleep(4 * time.Second)
				synctest.Wait()
				var at []time.Duration
				for _, d := range b.io.take() {
					at = append(at, d.at.Sub(began))
				}
				if !slices.Equal(at, tc.want) {
					t.Errorf("sent at %v, want %v", at, tc.want)
				}
			})
		})
	}
}

// Connections that share a multicast production get its interval, which the
// first one chose, and not the one they ask for; it goes on when the first
// one leaves.
func TestSharedProductionInterval(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p, q := b.dial(1), b.dial(2)
		p.register()
		q.register()
		began := time.Now()
		open := func(p *peer, rpi uint32) (cip.ForwardOpen, cip.ForwardOpenReply) {
			fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmInputOnly, asmIn))
			fo.OTParams.Size, fo.TOParams.Type, fo.OTRPI, fo.TORPI = 2, cip.ConnectionMulticast, 1_000_000, rpi
			r, _ := p.mustOpen(fo)
			return fo, r
		}
		first, r1 := open(p, 100_000)
		_, r2 := open(q, 7000)
		if r1.TOAPI != 100_000 || r2.TOAPI != 100_000 || r2.TOConnID != r1.TOConnID {
			t.Errorf("intervals %d and %d, connection IDs %#x and %#x", r1.TOAPI, r2.TOAPI, r1.TOConnID, r2.TOConnID)
		}
		for _, c := range b.s.Connections() {
			if c.TORPI != 100*time.Millisecond {
				t.Errorf("connection with the T->O interval %v", c.TORPI)
			}
		}
		time.Sleep(450 * time.Millisecond)
		p.close(first.Triad, first.Path)
		time.Sleep(500 * time.Millisecond)
		synctest.Wait()
		sent := b.io.take()
		for i, d := range sent {
			if at := d.at.Sub(began); at != time.Duration(i)*100*time.Millisecond || d.msg.ConnID != r1.TOConnID {
				t.Errorf("datagram %d at %v, connection ID %#x", i, at, d.msg.ConnID)
			}
		}
		if len(sent) != 10 {
			t.Errorf("%d datagrams in 950 ms, want 10", len(sent))
		}
	})
}

// A connection size marked variable may be the needed one or larger, a fixed
// one is the needed one.
func TestConnectionSizeAtTheLimit(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		const ot, to = asmSize + 2 + 4, asmSize + 2
		for _, tc := range []struct {
			variable bool
			ot, to   uint16
			want     cip.ConnectionStatus
		}{
			{false, ot, to, 0}, {true, ot, to, 0}, {true, ot + 1, to + 1, 0},
			{false, ot + 1, to, cip.ConnStatusInvalidOTSize}, {false, ot, to + 1, cip.ConnStatusInvalidTOSize},
			{true, ot - 1, to, cip.ConnStatusInvalidOTSize}, {true, ot, to - 1, cip.ConnStatusInvalidTOSize},
		} {
			fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
			fo.OTParams.Variable, fo.TOParams.Variable, fo.OTParams.Size, fo.TOParams.Size = tc.variable, tc.variable, tc.ot, tc.to
			r, _ := p.open(fo)
			if r.OK() != (tc.want == 0) || connStatus(r) != tc.want {
				t.Errorf("sizes %d and %d, variable %v: %s %x, want %s", tc.ot, tc.to, tc.variable, r.Status, r.Extended, tc.want)
			}
			if r.OK() {
				p.close(fo.Triad, fo.Path)
			}
		}
	})
}

// shortageListener fails its first accepts for want of descriptors, but for
// one in the middle, and keeps when each was.
type shortageListener struct {
	*pipeListener
	at []time.Time
}

func (l *shortageListener) Accept() (net.Conn, error) {
	l.at = append(l.at, time.Now())
	switch n := len(l.at); {
	case n == 12:
		near, far := net.Pipe()
		_ = near.Close()
		return far, nil
	case n <= 14:
		return nil, syscall.EMFILE
	}
	return l.pipeListener.Accept()
}

// While descriptors are short the server tries to accept again after 5 ms,
// then twice as long each time, a second at most. An accept that succeeds
// begins it anew.
func TestAcceptDelays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, err := New()
		if err != nil {
			t.Fatal(err)
		}
		ep, err := implicit.ListenConn(newMemIO())
		if err != nil {
			t.Fatal(err)
		}
		l := &shortageListener{pipeListener: newPipeListener()}
		if err := s.UseListeners(l, nil, ep); err != nil {
			t.Fatal(err)
		}
		served := make(chan error, 1)
		go func() { served <- s.Serve() }()
		time.Sleep(time.Minute)
		_ = s.Close()
		if err := <-served; !errors.Is(err, ethernetip.ErrClosed) {
			t.Errorf("Serve: %v", err)
		}
		_ = ep.Close()
		var delays []time.Duration
		for i := range l.at[1:] {
			delays = append(delays, l.at[i+1].Sub(l.at[i])/time.Millisecond)
		}
		if want := []time.Duration{5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000, 0, 5, 10}; !slices.Equal(delays, want) {
			t.Errorf("delays in ms %d, want %d", delays, want)
		}
	})
}

// The run/idle header of the O->T data reaches the output and OnWrite: in
// idle the application is told so, with the data.
func TestOutputRunAndIdle(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		type write struct {
			first byte
			run   bool
		}
		var mu sync.Mutex
		var got []write
		out := b.s.Assembly(asmOut)
		out.OnWrite(func(data []byte, run bool) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, write{data[0], run})
		})
		p := b.dial(1)
		p.register()
		r, _ := p.mustOpen(fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn)))
		want := []write{{1, true}, {2, false}, {2, true}, {3, false}}
		for i, w := range want {
			b.sendOT(1, r.OTConnID, uint32(i+1), uint16(i+1), w.run, bytes.Repeat([]byte{w.first}, asmSize))
			synctest.Wait()
			if out.Run() != w.run || out.Data()[0] != w.first {
				t.Errorf("datagram %d: output %x, run %v, want %+v", i, out.Data(), out.Run(), w)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(got, want) {
			t.Errorf("OnWrite got %+v, want %+v", got, want)
		}
	})
}

// T->O datagrams go to the address of the originator's TCP connection, at the
// port its Sockaddr Info item names: 2222 without the item and for port 0. An
// address in the item is not used.
func TestWhereProductionGoes(t *testing.T) {
	for _, tc := range []struct {
		name string
		item string
		want string
	}{
		{"no item", "", "10.0.0.1:2222"},
		{"port 0", "0.0.0.0:0", "10.0.0.1:2222"},
		{"a port", "0.0.0.0:5000", "10.0.0.1:5000"},
		{"another host", "10.0.0.9:5000", "10.0.0.1:5000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inBubble(t, func(t *testing.T, b *bubble) {
				p := b.dial(1)
				p.register()
				var items []encap.Item
				if tc.item != "" {
					items = append(items, encap.Item{Type: encap.ItemSockaddrTO, Data: encap.SockaddrOf(netip.MustParseAddrPort(tc.item)).Encode()})
				}
				p.mustOpen(fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn)), items...)
				time.Sleep(time.Second)
				synctest.Wait()
				sent := b.io.take()
				if len(sent) == 0 {
					t.Fatal("nothing sent")
				}
				for _, d := range sent {
					if d.to.String() != tc.want {
						t.Fatalf("sent to %v, want %v", d.to, tc.want)
					}
				}
			})
		})
	}
}
