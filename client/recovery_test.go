// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// smallWrites dials with a send buffer that does not hold a large request.
type smallWrites struct{}

func (smallWrites) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, network, addr)
	if err == nil {
		_ = c.(*net.TCPConn).SetWriteBuffer(2048)
	}
	return c, err
}

// earlyTarget answers a large packet when it has read only its header, and
// then resets the connection: the reply comes before the write fails.
// Registration and Forward_Open are answered normally.
func earlyTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		tc := c.(*net.TCPConn)
		_ = tc.SetReadBuffer(2048)
		p := &peer{conn: c}
		var toID uint32
		for {
			hb := make([]byte, encap.HeaderSize)
			if _, err := io.ReadFull(c, hb); err != nil {
				return
			}
			h, err := encap.DecodeHeader(hb)
			if err != nil {
				return
			}
			if h.Length < 1000 {
				d := make([]byte, h.Length)
				if _, err := io.ReadFull(c, d); err != nil {
					return
				}
				if h.Command == encap.CommandRegisterSession {
					h.Session = fakeSession
					p.send(t, encap.Packet{Header: h, Data: d})
					continue
				}
				req := decodeRR(t, encap.Packet{Header: h, Data: d})
				fo, err := cip.DecodeForwardOpen(req.Data, req.Service == cip.ServiceLargeForwardOpen)
				if err != nil {
					t.Error(err)
					return
				}
				toID = fo.TOConnID
				b, _ := cip.ForwardOpenReply{OTConnID: 7, TOConnID: toID, Triad: fo.Triad}.Encode()
				rrReply(t, p, encap.Packet{Header: h}, cip.Response{Service: req.Service, Data: b})
				continue
			}
			if h.Command == encap.CommandSendUnitData {
				rb, _ := cip.Response{Service: cip.ServiceSetAttributeSingle, Status: cip.StatusTooMuchData}.Encode()
				data, _ := encap.RRData{Items: []encap.Item{encap.ConnectedAddress(toID),
					{Type: encap.ItemConnectedData, Data: append(binary.LittleEndian.AppendUint16(nil, 1), rb...)}}}.Encode()
				p.send(t, encap.Packet{Header: encap.Header{Command: h.Command, Session: fakeSession}, Data: data})
			} else {
				h.Status = encap.StatusInvalidLength
				p.send(t, encap.Packet{Header: h})
			}
			time.Sleep(50 * time.Millisecond)
			_ = tc.SetLinger(0)
			return
		}
	}()
	return ln.Addr().String()
}

// A target may answer a request before it has read all of it, and close the
// connection. The answer counts, and never becomes a success because the
// write failed.
func TestReplyBeforeTheWriteFails(t *testing.T) {
	big := make([]byte, 64000)
	c := dialT(t, earlyTarget(t), WithDialer(smallWrites{}))
	cn, err := c.OpenConnection(ctxT(t), ConnectionOptions{Large: true, Size: 65000})
	if err != nil {
		t.Fatal(err)
	}
	err = cn.SetAttributeSingle(ctxT(t), 4, 100, 3, big)
	if ce, ok := errors.AsType[*ethernetip.CIPError](err); !ok || ce.Status != cip.StatusTooMuchData {
		t.Errorf("connected write that was refused = %v, want the refusal", err)
	}
	c = dialT(t, earlyTarget(t), WithDialer(smallWrites{}))
	err = c.SetAttributeSingle(ctxT(t), 4, 100, 3, big)
	if ee, ok := errors.AsType[*ethernetip.EncapError](err); !ok || ee.Status != encap.StatusInvalidLength {
		t.Errorf("unconnected write that was refused = %v, want the encapsulation status", err)
	}
}

// forgetful registers sessions 1, 2, ... and says of session 1 that it does
// not know it, from the second request on.
func forgetful(t *testing.T) string {
	var regs, reqs atomic.Uint32
	return newRawTarget(t, func(p *peer, pkt encap.Packet) {
		h := pkt.Header
		switch {
		case h.Command == encap.CommandRegisterSession:
			h.Session = regs.Add(1)
			p.send(t, encap.Packet{Header: h, Data: pkt.Data})
		case h.Session == 1 && reqs.Add(1) > 1:
			h.Status = encap.StatusInvalidSessionHandle
			p.send(t, encap.Packet{Header: h})
		default:
			req := decodeRR(t, pkt)
			resp := cip.Response{Service: req.Service, Data: []byte{1, 0}}
			if req.Service == cip.ServiceForwardOpen {
				fo, _ := cip.DecodeForwardOpen(req.Data, false)
				resp.Data, _ = cip.ForwardOpenReply{OTConnID: 7, TOConnID: fo.TOConnID, Triad: fo.Triad}.Encode()
			}
			rrReply(t, p, pkt, resp)
		}
	}).addr()
}

// A session whose handle the target does not know is over: the request
// fails with the status, and a new session is registered for the next one.
func TestInvalidSessionHandleEndsTheSession(t *testing.T) {
	ctx := ctxT(t)
	c := dialT(t, forgetful(t))
	if _, err := c.GetAttributeSingle(ctx, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	_, err := c.GetAttributeSingle(ctx, 1, 1, 1)
	if ee, ok := errors.AsType[*ethernetip.EncapError](err); !ok || ee.Status != encap.StatusInvalidSessionHandle {
		t.Fatalf("request in a session the target forgot = %v", err)
	}
	if c.State() != ethernetip.StateDisconnected || c.Session() != 0 {
		t.Fatalf("state %v, session %d after it", c.State(), c.Session())
	}
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetAttributeSingle(ctx, 1, 1, 1); err != nil || c.Session() != 2 {
		t.Fatalf("after Connect: %v, session %d", err, c.Session())
	}

	c = dialT(t, forgetful(t), WithAutoReconnect())
	for i, ok := range []bool{true, false, true} {
		if _, err := c.GetAttributeSingle(ctx, 1, 1, 1); (err == nil) != ok {
			t.Errorf("WithAutoReconnect, request %d: %v", i, err)
		}
	}

	// A connected request fails at once, and not in its timeout.
	c = dialT(t, forgetful(t), WithTimeout(10*time.Second))
	cn, err := c.OpenConnection(ctx, ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cn.Identity(ctx); !errors.Is(err, ethernetip.ErrSession) || !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Fatalf("connected request in a session the target forgot = %v", err)
	}
}

// A request that waited for its turn while the session ended was not sent:
// it goes out in a session of its own.
func TestTurnAfterTheSessionEnded(t *testing.T) {
	var n atomic.Int32
	f := newFakeTarget(t, func(p *peer, pkt encap.Packet) {
		if n.Add(1) == 1 {
			time.Sleep(100 * time.Millisecond)
			_ = p.conn.Close()
			return
		}
		rrReply(t, p, pkt, cip.Response{Service: decodeRR(t, pkt).Service})
	})
	for _, reconnect := range []bool{true, false} {
		n.Store(0)
		var opts []Option
		if reconnect {
			opts = append(opts, WithAutoReconnect())
		}
		c := dialT(t, f.addr(), opts...)
		first := make(chan error, 1)
		go func() { first <- c.SetAttributeSingle(ctxT(t), 4, 1, 3, nil) }()
		eventually(t, 2*time.Second, "the first request", func() bool { return n.Load() == 1 })
		err := c.SetAttributeSingle(ctxT(t), 4, 2, 3, nil)
		switch {
		case reconnect && err != nil:
			t.Errorf("WithAutoReconnect: a request that was not sent = %v", err)
		case !reconnect && !errors.Is(err, ethernetip.ErrNotConnected):
			t.Errorf("a request that was not sent = %v, want ErrNotConnected", err)
		}
		if err := <-first; !errors.Is(err, ethernetip.ErrConnectionLost) {
			t.Errorf("the request that was sent = %v", err)
		}
	}
}

func TestConnectErrorsNameTheirContext(t *testing.T) {
	silent := newRawTarget(t, func(*peer, encap.Packet) {}).addr()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	if _, err := Dial(ctx, silent); !errors.Is(err, context.Canceled) || errors.Is(err, ethernetip.ErrTimeout) {
		t.Errorf("canceled in RegisterSession = %v, want context.Canceled and no timeout", err)
	}

	c, err := New(silent)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ictx, icancel := context.WithCancel(context.Background())
	defer icancel()
	go func() { _ = c.Connect(ictx) }()
	eventually(t, 2*time.Second, "connecting", func() bool { return c.State() == ethernetip.StateConnecting })
	short, scancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer scancel()
	if err := c.Connect(short); !errors.Is(err, ethernetip.ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("deadline of a waiting Connect = %v, want ErrTimeout", err)
	}

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	short, scancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer scancel()
	if _, err := ListIdentity(short, pc.LocalAddr().String()); !errors.Is(err, ethernetip.ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ListIdentity without an answer = %v, want ErrTimeout and the context's error", err)
	}
}

// unreported is a context at whose deadline nothing happens yet: what a
// socket with the same deadline sees when it fails first.
type unreported struct {
	context.Context
	deadline time.Time
}

func (c unreported) Deadline() (time.Time, bool) { return c.deadline, true }

// The deadline of a context is named also when the socket fails before the
// context reports it.
func TestDeadlineBeforeTheContextReportsIt(t *testing.T) {
	ctx := func() context.Context {
		return unreported{context.Background(), time.Now().Add(20 * time.Millisecond)}
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	silent := newRawTarget(t, func(*peer, encap.Packet) {})
	_, identity := ListIdentity(ctx(), pc.LocalAddr().String())
	_, dial := Dial(ctx(), silent.addr())
	for name, err := range map[string]error{"ListIdentity": identity, "RegisterSession": dial} {
		if !errors.Is(err, ethernetip.ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s = %v, want ErrTimeout and context.DeadlineExceeded", name, err)
		}
	}

	timeout := &net.OpError{Op: "write", Err: os.ErrDeadlineExceeded}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := timedOut(canceled, timeout); !errors.Is(err, context.Canceled) || errors.Is(err, ethernetip.ErrTimeout) {
		t.Errorf("canceled = %v", err)
	}
	if err := timedOut(context.Background(), timeout); !errors.Is(err, ethernetip.ErrTimeout) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a timeout of the connection's own = %v", err)
	}
	if err := timedOut(context.Background(), io.EOF); err.Error() != io.EOF.Error() {
		t.Errorf("another failure = %v", err)
	}
}

// A Connect that waits for the attempt of another caller does not fail
// because that caller gave up.
func TestConnectOutlivesTheFirstCaller(t *testing.T) {
	var regs atomic.Int32
	f := newRawTarget(t, func(p *peer, pkt encap.Packet) {
		if regs.Add(1) == 1 {
			return // the first registration gets no answer
		}
		h := pkt.Header
		h.Session = fakeSession
		p.send(t, encap.Packet{Header: h, Data: pkt.Data})
	})
	c, err := New(f.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- c.Connect(ctx) }()
	eventually(t, 2*time.Second, "the first registration", func() bool { return regs.Load() == 1 })
	go func() { second <- c.Connect(context.Background()) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Errorf("the caller that gave up = %v", err)
	}
	if err := <-second; err != nil {
		t.Errorf("the caller that did not = %v", err)
	}
}

type onOpened struct {
	ethernetip.NopMetrics
	f func()
}

func (onOpened) OnRequest(net.Addr, cip.Service) {}
func (m onOpened) OnRequestDone(_ net.Addr, s cip.Service, _ time.Duration, _ error) {
	if s == cip.ServiceForwardOpen {
		m.f()
	}
}

// A connection belongs to the session it was opened in, also when the
// client has another one by the time Forward_Open returned.
func TestOpenConnectionKeepsItsSession(t *testing.T) {
	var regs atomic.Uint32
	f := newRawTarget(t, func(p *peer, pkt encap.Packet) {
		h := pkt.Header
		if h.Command == encap.CommandRegisterSession {
			h.Session = regs.Add(1)
			p.send(t, encap.Packet{Header: h, Data: pkt.Data})
			return
		}
		req := decodeRR(t, pkt)
		fo, _ := cip.DecodeForwardOpen(req.Data, false)
		b, _ := cip.ForwardOpenReply{OTConnID: 7, TOConnID: fo.TOConnID, Triad: fo.Triad}.Encode()
		rrReply(t, p, pkt, cip.Response{Service: req.Service, Data: b})
		_ = p.conn.Close()
	})
	var c *Client
	c = dialT(t, f.addr(), WithMetrics(onOpened{f: func() {
		eventually(t, 2*time.Second, "the loss", func() bool { return c.State() == ethernetip.StateDisconnected })
		if err := c.Connect(context.Background()); err != nil {
			t.Error(err)
		}
	}}))
	if _, err := c.OpenConnection(ctxT(t), ConnectionOptions{}); !errors.Is(err, ethernetip.ErrConnectionLost) {
		t.Fatalf("OpenConnection in a lost session = %v, want ErrConnectionLost", err)
	}
}

func TestAddressWithoutPort(t *testing.T) {
	for in, want := range map[string]string{
		"plc": "plc:44818", "192.0.2.1": "192.0.2.1:44818", "::1": "[::1]:44818", "[::1]": "[::1]:44818",
		"[::1]:5": "[::1]:5", "plc:5": "plc:5",
	} {
		c, err := New(in)
		if err != nil || c.Addr() != want {
			t.Errorf("New(%q) = %v, %v, want %s", in, c.Addr(), err, want)
		}
	}
}
