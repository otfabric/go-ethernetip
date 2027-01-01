// SPDX-License-Identifier: MIT

package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// attrReply is a successful Get_Attribute_Single response with one octet.
func attrReply(v byte) cip.Response {
	return cip.Response{Service: cip.ServiceGetAttributeSingle, Data: []byte{v}}
}

// dropped checks that the client counted n replies that answer nothing. The
// reader counts a packet before it reads the next: the count is exact when a
// reply that answers its request followed them.
func dropped(t *testing.T, c *Client, n uint64) {
	t.Helper()
	if d := c.Drops(); d.Unmatched != n || d.ForeignSession != 0 || d.Malformed != 0 || d.UnknownConnection != 0 {
		t.Errorf("drops %+v, want %d unmatched", d, n)
	}
}

// L8: a target that gives every session the same handle answers the request
// of the session before in the new one. It completes nothing there, whether
// or not a request waits.
func TestLateReplyOfTheSessionBefore(t *testing.T) {
	var mu sync.Mutex    // the sessions have a goroutine each
	var old encap.Packet // the request the first session did not answer
	n := 0
	f := newFakeTarget(t, func(p *peer, pkt encap.Packet) {
		mu.Lock()
		defer mu.Unlock()
		if n++; n == 1 {
			old = pkt
			_ = p.conn.Close()
			return
		}
		rrReply(t, p, old, attrReply(0xEE)) // the late one
		rrReply(t, p, pkt, attrReply(0x22))
		rrReply(t, p, old, attrReply(0xEE))
	})
	c := dialT(t, f.addr(), WithAutoReconnect())
	get := func() ([]byte, error) { return c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1) }
	if v, err := get(); !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Fatalf("first session = %x, %v", v, err)
	}
	for i := range 3 {
		if v, err := get(); err != nil || !bytes.Equal(v, []byte{0x22}) {
			t.Fatalf("request %d of the second session = %x, %v; want its own answer", i, v, err)
		}
	}
	// One of each round before its answer, one after it: the last round's
	// may still be on its way.
	if d := c.Drops().Unmatched; d < 5 || d > 6 {
		t.Errorf("%d late replies counted, want 5 or 6", d)
	}
}

// L8 for a Class 3 connection: an answer of the connection before, with the
// sequence count that the new one waits for, completes nothing on it.
func TestLateReplyOfTheConnectionBefore(t *testing.T) {
	type call struct {
		toID uint32
		seq  uint16
	}
	var mu sync.Mutex // the sessions have a goroutine each
	var old call
	n, ids := 0, uint32(0x100)
	f := fakeConnTarget(t, func(r *cip.ForwardOpenReply) {
		mu.Lock()
		defer mu.Unlock()
		ids++ // an O->T ID of its own for each connection
		r.OTConnID = ids
	}, func(p *peer, pkt encap.Packet, toID uint32, seq uint16, _ cip.Request) {
		mu.Lock()
		defer mu.Unlock()
		if n++; n == 1 {
			old = call{toID, seq}
			_ = p.conn.Close()
			return
		}
		if seq != old.seq {
			t.Errorf("sequence count %d, want %d: the late reply would not be mistaken for it", seq, old.seq)
		}
		late, _ := attrReply(0xEE).Encode()
		good, _ := attrReply(0x22).Encode()
		unitReply(t, p, pkt, old.toID, seq, late)
		unitReply(t, p, pkt, 0x101, seq, late)
		unitReply(t, p, pkt, toID, seq, good)
	})
	c := dialT(t, f.addr(), WithAutoReconnect())
	open := func() *Conn {
		t.Helper()
		cn, err := c.OpenConnection(ctxT(t), ConnectionOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return cn
	}
	first := open()
	if v, err := first.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Fatalf("first connection = %x, %v", v, err)
	}
	<-first.Done()
	second := open()
	if v, err := second.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); err != nil || !bytes.Equal(v, []byte{0x22}) {
		t.Fatalf("second connection = %x, %v; want its own answer", v, err)
	}
	if d := c.Drops(); d.UnknownConnection != 2 || d.Unmatched != 0 {
		t.Errorf("drops %+v, want the 2 late replies as of an unknown connection", d)
	}
	// The connection that ended does not move to the new session.
	if _, err := first.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Errorf("the first connection after the reconnect = %v, want ErrConnectionLost", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if n != 2 {
		t.Errorf("%d connected requests sent, want 2", n)
	}
}

// An answer that comes after its request gave up does not answer the next
// one, and the second of two answers to one request answers nothing.
func TestLateAndDuplicateReplies(t *testing.T) {
	t.Run("unconnected", func(t *testing.T) {
		var old encap.Packet
		var n atomic.Int32
		got := make(chan struct{})
		f := newFakeTarget(t, func(p *peer, pkt encap.Packet) {
			if n.Add(1) == 1 {
				old = pkt
				close(got)
				return
			}
			rrReply(t, p, old, attrReply(0xEE))
			rrReply(t, p, pkt, attrReply(byte(n.Load())))
			rrReply(t, p, pkt, attrReply(0xDD))
		})
		c := dialT(t, f.addr())
		giveUp(t, got, func(ctx context.Context) error {
			_, err := c.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1)
			return err
		})
		for i := byte(2); i < 5; i++ {
			if v, err := c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); err != nil || !bytes.Equal(v, []byte{i}) {
				t.Fatalf("request %d = %x, %v; want its own answer", i, v, err)
			}
		}
		// The duplicate of the last answer may still be on its way.
		if d := c.Drops().Unmatched; d < 5 || d > 6 {
			t.Errorf("%d answers without a request counted, want 5 or 6", d)
		}
	})
	t.Run("connected", func(t *testing.T) {
		var n atomic.Int32
		got := make(chan struct{})
		f := fakeConnTarget(t, nil, func(p *peer, pkt encap.Packet, toID uint32, seq uint16, _ cip.Request) {
			if n.Add(1) == 1 {
				close(got)
				return
			}
			for _, r := range []struct {
				seq uint16
				v   byte
			}{{seq - 1, 0xEE}, {seq, byte(n.Load())}, {seq, 0xDD}} {
				b, _ := attrReply(r.v).Encode()
				unitReply(t, p, pkt, toID, r.seq, b)
			}
		})
		c := dialT(t, f.addr())
		cn, err := c.OpenConnection(ctxT(t), ConnectionOptions{})
		if err != nil {
			t.Fatal(err)
		}
		giveUp(t, got, func(ctx context.Context) error {
			_, err := cn.GetAttributeSingle(ctx, cip.ClassIdentity, 1, 1)
			return err
		})
		for i := byte(2); i < 5; i++ {
			if v, err := cn.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); err != nil || !bytes.Equal(v, []byte{i}) {
				t.Fatalf("request %d = %x, %v; want its own answer", i, v, err)
			}
		}
	})
}

// giveUp runs a request and cancels it once the target has it.
func giveUp(t *testing.T, got <-chan struct{}, f func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithCancel(ctxT(t))
	defer cancel()
	go func() {
		<-got
		cancel()
	}()
	if err := f(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("request given up = %v", err)
	}
}

// With WithMaxPending, answers that come in another order than the requests
// go to their own requests, and a wrong command fails only its own.
func TestAnswersInAnotherOrder(t *testing.T) {
	const n = 8
	var mu sync.Mutex
	var held []encap.Packet
	f := newFakeTarget(t, func(p *peer, pkt encap.Packet) {
		mu.Lock()
		defer mu.Unlock()
		if held = append(held, pkt); len(held) < n {
			return
		}
		for i := n - 1; i >= 0; i-- {
			req := decodeRR(t, held[i])
			at, _ := req.Path[2].(cip.LogicalSegment)
			if at.Value == 3 {
				h := held[i].Header
				h.Command = encap.CommandListIdentity
				p.send(t, encap.Packet{Header: h})
				continue
			}
			rrReply(t, p, held[i], attrReply(byte(at.Value)))
		}
		held = nil
	})
	c := dialT(t, f.addr(), WithMaxPending(n))
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			v, err := c.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, uint16(i))
			if i == 3 {
				if !errors.Is(err, ethernetip.ErrProtocol) {
					t.Errorf("answered with another command: %x, %v", v, err)
				}
				return
			}
			if err != nil || !bytes.Equal(v, []byte{byte(i)}) {
				t.Errorf("request %d = %x, %v", i, v, err)
			}
		})
	}
	wg.Wait()
	dropped(t, c, 0)
}

// A request whose outcome is unknown is not sent again, on any path: the
// target sees it once, with and without WithAutoReconnect, whether it does
// not answer, ends the session or says that it does not know the session.
func TestUnknownOutcomeIsSentOnce(t *testing.T) {
	ends := []struct {
		name string
		end  func(t *testing.T, p *peer, pkt encap.Packet)
		want error
	}{
		{"no answer", func(*testing.T, *peer, encap.Packet) {}, ethernetip.ErrTimeout},
		{"session lost", func(_ *testing.T, p *peer, _ encap.Packet) { _ = p.conn.Close() }, ethernetip.ErrConnectionLost},
		{"session not known", func(t *testing.T, p *peer, pkt encap.Packet) {
			h := pkt.Header
			h.Status = encap.StatusInvalidSessionHandle
			p.send(t, encap.Packet{Header: h})
		}, nil},
	}
	for _, e := range ends {
		for _, auto := range []bool{false, true} {
			for _, path := range []string{"unconnected", "connected"} {
				t.Run(fmt.Sprintf("%s/%s/auto=%v", e.name, path, auto), func(t *testing.T) {
					t.Parallel()
					var writes, others atomic.Int32
					count := func(p *peer, pkt encap.Packet, req cip.Request) {
						if req.Service == cip.ServiceSetAttributeSingle {
							writes.Add(1)
							e.end(t, p, pkt)
							return
						}
						others.Add(1)
						rrReply(t, p, pkt, cip.Response{Service: req.Service, Data: []byte{1}})
					}
					var f *fakeTarget
					if path == "connected" {
						f = fakeConnTarget(t, nil, func(p *peer, pkt encap.Packet, _ uint32, _ uint16, req cip.Request) { count(p, pkt, req) })
					} else {
						f = newFakeTarget(t, func(p *peer, pkt encap.Packet) { count(p, pkt, decodeRR(t, pkt)) })
					}
					opts := []Option{WithTimeout(2 * time.Second)}
					if auto {
						opts = append(opts, WithAutoReconnect())
					}
					c := dialT(t, f.addr(), opts...)
					set := c.SetAttributeSingle
					if path == "connected" {
						cn, err := c.OpenConnection(ctxT(t), ConnectionOptions{})
						if err != nil {
							t.Fatal(err)
						}
						set = cn.SetAttributeSingle
					}
					err := set(ctxT(t), 4, 100, 3, []byte{1})
					if err == nil || e.want != nil && !errors.Is(err, e.want) {
						t.Fatalf("write = %v, want %v", err, e.want)
					}
					if path == "unconnected" && (auto || e.want == ethernetip.ErrTimeout) {
						// The client goes on, in a new session where it has to,
						// and does not bring the write along.
						if _, err := c.GetAttributeSingle(ctxT(t), 4, 100, 3); err != nil || others.Load() != 1 {
							t.Errorf("read after the write: %v, %d reads", err, others.Load())
						}
					}
					if n := writes.Load(); n != 1 {
						t.Errorf("the target saw the write %d times, want once", n)
					}
				})
			}
		}
	}
}

// The sequence count of a Class 3 connection skips 0 when it wraps, and an
// answer with the count 0 completes nothing.
func TestSequenceCountWrapOnTheWire(t *testing.T) {
	var seqs []uint16
	f := fakeConnTarget(t, nil, func(p *peer, pkt encap.Packet, toID uint32, seq uint16, _ cip.Request) {
		seqs = append(seqs, seq)
		late, _ := attrReply(0xEE).Encode()
		good, _ := attrReply(0x22).Encode()
		unitReply(t, p, pkt, toID, 0, late)
		unitReply(t, p, pkt, toID, seq, good)
	})
	c := dialT(t, f.addr())
	cn, err := c.OpenConnection(ctxT(t), ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cn.mu.Lock()
	cn.seq = 0xFFFD
	cn.mu.Unlock()
	for range 4 {
		if v, err := cn.GetAttributeSingle(ctxT(t), cip.ClassIdentity, 1, 1); err != nil || !bytes.Equal(v, []byte{0x22}) {
			t.Fatalf("%x, %v", v, err)
		}
	}
	if want := []uint16{0xFFFE, 0xFFFF, 1, 2}; fmt.Sprint(seqs) != fmt.Sprint(want) {
		t.Errorf("sequence counts %v, want %v", seqs, want)
	}
	dropped(t, c, 4)
}
