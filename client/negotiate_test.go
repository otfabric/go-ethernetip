// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"sync"
	"testing"

	ethernetip "github.com/otfabric/go-ethernetip"
	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// TestNegotiateSizeOwnServer: the library's server refuses a Class 3
// connection too small for a request (0x0127) and names the largest size
// it accepts. That limit is not below the size refused, so NegotiateSize
// has nothing to try: one Forward_Open, its refusal returned.
func TestNegotiateSizeOwnServer(t *testing.T) {
	_, addr := startServer(t)
	c := dialT(t, addr)
	ctx := ctxT(t)
	for _, negotiate := range []bool{false, true} {
		_, err := c.OpenConnection(ctx, ConnectionOptions{Size: 2, NegotiateSize: negotiate})
		var ce *ethernetip.CIPError
		if !errors.As(err, &ce) || ce.Status != cip.StatusConnectionFailure || len(ce.Extended) != 2 ||
			cip.ConnectionStatus(ce.Extended[0]) != cip.ConnStatusInvalidOTSize || ce.Extended[1] != maxPlainSize {
			t.Errorf("OpenConnection (NegotiateSize %v) = %v, want 0x0127 0x01FF", negotiate, err)
		}
	}
}

// limitTarget refuses a Forward_Open above its O->T or T->O maximum with
// 0x0127 or 0x0128 and that maximum, checking T->O first when toFirst.
func limitTarget(otMax, toMax uint16, toFirst bool) func(int, openAttempt) (cip.Response, bool) {
	return func(_ int, a openAttempt) (cip.Response, bool) {
		ot := a.size > otMax
		to := a.size > toMax
		switch {
		case to && (toFirst || !ot):
			return sizeRefusal(cip.ConnStatusInvalidTOSize, toMax), true
		case ot:
			return sizeRefusal(cip.ConnStatusInvalidOTSize, otMax), true
		}
		return cip.Response{}, false
	}
}

// TestNegotiateSizeDirections: 0x0127 and 0x0128 name separate limits; the
// connection opens with a size within both, whichever the target names
// first.
func TestNegotiateSizeDirections(t *testing.T) {
	for _, tc := range []struct {
		name    string
		toFirst bool
		sizes   []uint16
	}{
		{"O->T first", false, []uint16{500, 400, 300}},
		{"T->O first", true, []uint16{500, 300}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, attempts := scriptedTarget(t, limitTarget(400, 300, tc.toFirst))
			c := dialT(t, f.addr())
			ctx := ctxT(t)
			cn, err := c.OpenConnection(ctx, ConnectionOptions{NegotiateSize: true})
			if err != nil {
				t.Fatalf("OpenConnection = %v", err)
			}
			defer func() { _ = cn.Shutdown(ctx) }()
			if o := cn.Options(); o.Size != 300 {
				t.Errorf("Options().Size = %d, want 300", o.Size)
			}
			got := attempts()
			if len(got) != len(tc.sizes) {
				t.Fatalf("attempts = %+v, want sizes %v", got, tc.sizes)
			}
			for i, size := range tc.sizes {
				if got[i].size != size {
					t.Errorf("attempt %d of %d octets, want %d", i+1, got[i].size, size)
				}
			}
		})
	}
}

// openAttempt is one Forward_Open a scripted target received.
type openAttempt struct {
	large bool
	size  uint16
	triad cip.Triad
}

// scriptedTarget answers each Forward_Open with refuse's response, or
// accepts it when refuse returns false.
func scriptedTarget(t *testing.T, refuse func(n int, a openAttempt) (cip.Response, bool)) (*fakeTarget, func() []openAttempt) {
	var (
		mu  sync.Mutex
		got []openAttempt
	)
	f := newFakeTarget(t, func(p *peer, pkt encap.Packet) {
		req := decodeRR(t, pkt)
		switch req.Service {
		case cip.ServiceForwardOpen, cip.ServiceLargeForwardOpen:
			fo, err := cip.DecodeForwardOpen(req.Data, req.Service == cip.ServiceLargeForwardOpen)
			if err != nil {
				t.Error(err)
				return
			}
			a := openAttempt{large: fo.Large, size: fo.OTParams.Size, triad: fo.Triad}
			if fo.TOParams.Size != fo.OTParams.Size {
				t.Errorf("sizes O->T %d, T->O %d", fo.OTParams.Size, fo.TOParams.Size)
			}
			mu.Lock()
			got = append(got, a)
			n := len(got)
			mu.Unlock()
			if resp, refused := refuse(n, a); refused {
				resp.Service = req.Service
				if resp.Data == nil {
					resp.Data = cip.ConnectionFailure{Triad: fo.Triad}.Encode()
				}
				rrReply(t, p, pkt, resp)
				return
			}
			r := cip.ForwardOpenReply{OTConnID: fakeOTID, TOConnID: fo.TOConnID, Triad: fo.Triad, OTAPI: fo.OTRPI, TOAPI: fo.TORPI}
			b, _ := r.Encode()
			rrReply(t, p, pkt, cip.Response{Service: req.Service, Data: b})
		case cip.ServiceForwardClose:
			fc, err := cip.DecodeForwardClose(req.Data)
			if err != nil {
				t.Error(err)
				return
			}
			b, _ := cip.ForwardCloseReply{Triad: fc.Triad}.Encode()
			rrReply(t, p, pkt, cip.Response{Service: req.Service, Data: b})
		default:
			// Other services do not occur in these tests.
		}
	})
	return f, func() []openAttempt {
		mu.Lock()
		defer mu.Unlock()
		return append([]openAttempt(nil), got...)
	}
}

func sizeRefusal(ext cip.ConnectionStatus, more ...uint16) cip.Response {
	return cip.Response{Status: cip.StatusConnectionFailure, Extended: append([]uint16{uint16(ext)}, more...)}
}

// TestNegotiateSizeLargeThenOffer: as ab_server with --no_large_fo and
// --reject_size: Large_Forward_Open refused (0x08), the plain one refused
// with 0x0109 offering 300 octets, then accepted.
func TestNegotiateSizeLargeThenOffer(t *testing.T) {
	f, attempts := scriptedTarget(t, func(_ int, a openAttempt) (cip.Response, bool) {
		switch {
		case a.large:
			return cip.Response{Status: cip.StatusServiceNotSupported}, true
		case a.size != 300:
			return sizeRefusal(cip.ConnStatusInvalidSize, 300), true
		}
		return cip.Response{}, false
	})
	c := dialT(t, f.addr())
	ctx := ctxT(t)
	cn, err := c.OpenConnection(ctx, ConnectionOptions{Large: true, NegotiateSize: true})
	if err != nil {
		t.Fatalf("OpenConnection = %v", err)
	}
	if o := cn.Options(); o.Size != 300 || o.Large {
		t.Errorf("Options = %+v, want 300 octets with Forward_Open", o)
	}
	got := attempts()
	want := []openAttempt{{large: true, size: 4000}, {size: 511}, {size: 300}}
	if len(got) != len(want) {
		t.Fatalf("attempts = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].large != want[i].large || got[i].size != want[i].size {
			t.Errorf("attempt %d = %+v, want %+v", i+1, got[i], want[i])
		}
		if i > 0 && got[i].triad == got[i-1].triad {
			t.Errorf("attempt %d reuses the triad %s", i+1, got[i].triad)
		}
	}
	if err := cn.Shutdown(ctx); err != nil {
		t.Errorf("Close = %v", err)
	}
}

// TestNegotiateSizeGivesUp: the refusals NegotiateSize does not follow,
// and its bounds. Each returns the last refusal after want attempts.
func TestNegotiateSizeGivesUp(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opts   ConnectionOptions
		refuse func(n int, a openAttempt) cip.Response
		want   int
	}{
		{"other refusal", ConnectionOptions{}, func(int, openAttempt) cip.Response {
			return sizeRefusal(cip.ConnStatusOutOfConnections)
		}, 1},
		{"no size offered", ConnectionOptions{}, func(int, openAttempt) cip.Response {
			return sizeRefusal(cip.ConnStatusInvalidSize)
		}, 1},
		{"size zero offered", ConnectionOptions{}, func(int, openAttempt) cip.Response {
			return sizeRefusal(cip.ConnStatusInvalidSize, 0)
		}, 1},
		{"a limit above the size refused", ConnectionOptions{}, func(int, openAttempt) cip.Response {
			return sizeRefusal(cip.ConnStatusInvalidSize, 1000)
		}, 1},
		{"a limit below a Class 3 message", ConnectionOptions{}, func(int, openAttempt) cip.Response {
			return sizeRefusal(cip.ConnStatusInvalidOTSize, minClass3Size-1)
		}, 1},
		{"configuration size (0x0126)", ConnectionOptions{}, func(int, openAttempt) cip.Response {
			return sizeRefusal(cip.ConnStatusInvalidConfigurationSize, 100)
		}, 1},
		{"a later limit does not raise an earlier one", ConnectionOptions{}, func(_ int, a openAttempt) cip.Response {
			if a.size > 300 {
				return sizeRefusal(cip.ConnStatusInvalidTOSize, 300)
			}
			return sizeRefusal(cip.ConnStatusInvalidOTSize, 450)
		}, 2},
		{"the same size offered", ConnectionOptions{Size: 300}, func(int, openAttempt) cip.Response {
			return sizeRefusal(cip.ConnStatusInvalidSize, 300)
		}, 1},
		{"service not supported on Forward_Open", ConnectionOptions{}, func(int, openAttempt) cip.Response {
			return cip.Response{Status: cip.StatusServiceNotSupported}
		}, 1},
		{"Large refused, then a Large size offered", ConnectionOptions{Large: true}, func(_ int, a openAttempt) cip.Response {
			if a.large {
				return cip.Response{Status: cip.StatusServiceNotSupported}
			}
			return sizeRefusal(cip.ConnStatusInvalidSize, 2000)
		}, 2},
		{"a T->O limit above the O->T limit already met", ConnectionOptions{Size: 400}, func(_ int, a openAttempt) cip.Response {
			if a.size == 400 {
				return sizeRefusal(cip.ConnStatusInvalidOTSize, 200)
			}
			return sizeRefusal(cip.ConnStatusInvalidTOSize, 400)
		}, 2},
		{"at most MaxOpenAttempts", ConnectionOptions{}, func(_ int, a openAttempt) cip.Response {
			return sizeRefusal(cip.ConnStatusInvalidSize, a.size-1)
		}, MaxOpenAttempts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, attempts := scriptedTarget(t, func(n int, a openAttempt) (cip.Response, bool) { return tc.refuse(n, a), true })
			c := dialT(t, f.addr())
			opts := tc.opts
			opts.NegotiateSize = true
			_, err := c.OpenConnection(ctxT(t), opts)
			var ce *ethernetip.CIPError
			if !errors.As(err, &ce) {
				t.Fatalf("OpenConnection = %v, want a CIP refusal", err)
			}
			if got := attempts(); len(got) != tc.want {
				t.Errorf("%d attempts (%+v), want %d", len(got), got, tc.want)
			}
		})
	}
}

// TestNegotiationNotCIP: a failure that is not a CIP refusal (a lost
// session, a cancelled context) is not negotiated.
func TestNegotiationNotCIP(t *testing.T) {
	var n negotiation
	if _, ok := n.next(ConnectionOptions{Size: 500}, context.Canceled); ok {
		t.Error("next after context.Canceled = true")
	}
	if _, ok := n.next(ConnectionOptions{Size: 500}, ethernetip.ErrClosed); ok {
		t.Error("next after ErrClosed = true")
	}
}

// TestConnOptionsCopy: Options returns a copy of the path.
func TestConnOptionsCopy(t *testing.T) {
	_, addr := startServer(t)
	c := dialT(t, addr)
	ctx := ctxT(t)
	cn, err := c.OpenConnection(ctx, ConnectionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cn.Shutdown(ctx) }()
	o := cn.Options()
	if o.Size != 500 || o.Large || o.NegotiateSize || len(o.Path) == 0 {
		t.Fatalf("Options = %+v", o)
	}
	o.Path[0] = nil
	if cn.Options().Path[0] == nil {
		t.Error("Options shares its path with the connection")
	}
}

// TestConnSizeEnforced: a request must fit the connection size less the
// two-octet sequence count. Exactly that much is sent; one octet more is
// refused before anything is sent.
func TestConnSizeEnforced(t *testing.T) {
	var (
		mu    sync.Mutex
		units int
	)
	f := fakeConnTarget(t, nil, func(p *peer, pkt encap.Packet, toID uint32, seq uint16, req cip.Request) {
		mu.Lock()
		units++
		mu.Unlock()
		ok, _ := cip.Response{Service: req.Service}.Encode()
		unitReply(t, p, pkt, toID, seq, ok)
	})
	c := dialT(t, f.addr())
	ctx := ctxT(t)
	const size = 100
	cn, err := c.OpenConnection(ctx, ConnectionOptions{Size: size})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cn.Shutdown(ctx) }()
	path := cip.Path{cip.ClassSegment(cip.ClassIdentity), cip.InstanceSegment(1)}
	empty, err := cip.Request{Service: 0x4B, Path: path}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	fits := cip.Request{Service: 0x4B, Path: path, Data: make([]byte, size-seqSize-len(empty))}
	if _, err := cn.Do(ctx, fits); err != nil {
		t.Fatalf("Do of %d octets on a %d-octet connection = %v", size-seqSize, size, err)
	}
	over := cip.Request{Service: 0x4B, Path: path, Data: make([]byte, size-seqSize-len(empty)+1)}
	if _, err := cn.Do(ctx, over); !errors.Is(err, ethernetip.ErrInvalidOption) {
		t.Fatalf("Do of %d octets = %v, want ErrInvalidOption", size-seqSize+1, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if units != 1 {
		t.Errorf("%d requests reached the target, want 1", units)
	}
}

// TestLower: 0 is no limit on either side; otherwise the smaller wins.
func TestLower(t *testing.T) {
	for _, tc := range []struct{ a, b, want uint16 }{
		{0, 0, 0}, {0, 300, 300}, {300, 0, 300}, {300, 400, 300}, {400, 300, 300}, {300, 300, 300},
	} {
		if got := lower(tc.a, tc.b); got != tc.want {
			t.Errorf("lower(%d, %d) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}
