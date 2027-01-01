// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

func ended(cn *Conn) bool {
	select {
	case <-cn.Done():
		return true
	default:
		return false
	}
}

// TestConnDone: Done and Err tell of the end of a Class 3 connection, by Close
// and with its session, and Err what the next request would say.
func TestConnDone(t *testing.T) {
	_, addr := startServer(t)
	c := dialT(t, addr)
	open := func() *Conn {
		cn, err := c.OpenConnection(ctxT(t), ConnectionOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if ended(cn) || cn.Err() != nil {
			t.Fatalf("an open connection: ended %v, %v", ended(cn), cn.Err())
		}
		return cn
	}
	cn := open()
	if err := cn.Close(); err != nil {
		t.Fatal(err)
	}
	if !ended(cn) || !errors.Is(cn.Err(), ethernetip.ErrClosed) {
		t.Errorf("after Close: ended %v, %v", ended(cn), cn.Err())
	}

	cn = open()
	cn.s.close(ethernetip.ErrConnectionLost)
	select {
	case <-cn.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done is open after the session was lost")
	}
	_, err := cn.Identity(ctxT(t))
	if !errors.Is(cn.Err(), ethernetip.ErrConnectionLost) || err == nil || err.Error() != cn.Err().Error() {
		t.Errorf("after the loss: Err %v, a request %v", cn.Err(), err)
	}
	// Nothing is left to close, and the reason stays.
	if err := errors.Join(cn.Close(), cn.Shutdown(ctxT(t))); err != nil {
		t.Errorf("closing what was lost: %v", err)
	}
	if !errors.Is(cn.Err(), ethernetip.ErrConnectionLost) {
		t.Errorf("Err after closing what was lost: %v", cn.Err())
	}
}

// TestConnCloseReportsTheTarget: a Forward_Close that is refused, or not
// answered within the close timeout of the client, is the error of Close; the
// connection has ended all the same, and a second call returns nil at once and
// sends nothing.
func TestConnCloseReportsTheTarget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		silent bool
	}{{"refused", false}, {"silent", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var closes atomic.Int32
			f := newCloseTarget(t, &closes, tc.silent)
			const bound = 200 * time.Millisecond
			c := dialT(t, f.addr(), WithTimeout(time.Minute), WithCloseTimeout(bound))
			for _, end := range []func(*Conn) error{(*Conn).Close, func(cn *Conn) error { return cn.Shutdown(context.Background()) }} {
				closes.Store(0)
				cn, err := c.OpenConnection(ctxT(t), ConnectionOptions{})
				if err != nil {
					t.Fatal(err)
				}
				began := time.Now()
				err = end(cn)
				took := time.Since(began)
				var ce *ethernetip.CIPError
				switch {
				case tc.silent && (!errors.Is(err, ethernetip.ErrTimeout) || took < bound-10*time.Millisecond || took > bound+5*time.Second):
					t.Errorf("%v after %v, want ErrTimeout after %v", err, took, bound)
				case !tc.silent && !errors.As(err, &ce):
					t.Errorf("%v, want the refusal", err)
				}
				if !ended(cn) || !errors.Is(cn.Err(), ethernetip.ErrClosed) {
					t.Errorf("ended %v, %v", ended(cn), cn.Err())
				}
				if err := end(cn); err != nil {
					t.Errorf("second call: %v", err)
				}
				if n := closes.Load(); n != 1 {
					t.Errorf("%d Forward_Closes, want 1", n)
				}
			}
		})
	}
}

// TestLaterCloseHasItsOwnBound: a Close that waits for one that does not
// return gives up after the close timeout, with an error that says so.
func TestLaterCloseHasItsOwnBound(t *testing.T) {
	c, err := New("127.0.0.1:1", WithCloseTimeout(20*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	cn := &Conn{c: c, closing: true, closeDone: make(chan struct{}), done: make(chan struct{})}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	for name, end := range map[string]func() error{"Client": c.Close, "Conn": cn.Close} {
		if err := end(); !errors.Is(err, ethernetip.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v, want ErrClosed and the deadline", name, err)
		}
	}
	c.mu.Lock()
	c.closed = false
	c.mu.Unlock()
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

// newCloseTarget is a target that opens Class 3 connections and refuses every
// Forward_Close, or does not answer it.
func newCloseTarget(t *testing.T, closes *atomic.Int32, silent bool) *fakeTarget {
	return newFakeTarget(t, func(p *peer, pkt encap.Packet) {
		req := decodeRR(t, pkt)
		resp := cip.Response{Service: req.Service}
		switch req.Service {
		case cip.ServiceForwardOpen:
			fo, err := cip.DecodeForwardOpen(req.Data, false)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Data, _ = cip.ForwardOpenReply{OTConnID: fakeOTID, TOConnID: fo.TOConnID, Triad: fo.Triad, OTAPI: fo.OTRPI, TOAPI: fo.TORPI}.Encode()
		case cip.ServiceForwardClose:
			closes.Add(1)
			if silent {
				return
			}
			resp.Status, resp.Extended = cip.StatusConnectionFailure, []uint16{uint16(cip.ConnStatusNotFound)}
		default:
			t.Errorf("service %v", req.Service)
		}
		rrReply(t, p, pkt, resp)
	})
}
