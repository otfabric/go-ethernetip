// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"encoding/binary"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
	"github.com/otfabric/go-ethernetip/internal/testenv"
)

// faulty registers class 0x0300, whose service 0x32 counts itself and does
// what its first octet says: 1 drops the reply, 2 ends the connection.
func faulty(t testing.TB, s *Server) *atomic.Int32 {
	n := new(atomic.Int32)
	o := NewObject(0x0300, 1)
	o.AddInstance(1)
	o.HandleService(0x32, func(ctx context.Context, r *Request) cip.Response {
		n.Add(1)
		switch r.Data[0] {
		case 1:
			if !DropReply(ctx) {
				t.Error("DropReply: no request")
			}
		case 2:
			if !EndConnection(ctx) || ctx.Err() == nil {
				t.Error("EndConnection: the connection goes on")
			}
		}
		return cip.Response{Data: r.Data}
	})
	s.RegisterObject(o)
	return n
}

func fault(how byte) cip.Request {
	return cip.Request{Service: 0x32, Path: cip.ObjectPath(0x0300, 1), Data: []byte{how}}
}

// A dropped reply: the request is carried out, no answer comes, and the
// connection serves the next request. In a Multiple Service Packet the others
// are carried out too, and the packet is not answered.
func TestDropReply(t *testing.T) {
	s := startServer(t)
	n := faulty(t, s)
	p := dialPeer(t, s)
	p.register()
	p.sendRequest(fault(1))
	p.expectSilence(100 * time.Millisecond)
	if r := p.do(fault(0)); !r.OK() || n.Load() != 2 {
		t.Fatalf("next request: %s, %d carried out", r.Status, n.Load())
	}
	services, err := cip.EncodeMultipleService([]cip.Request{fault(0), fault(1), fault(0)})
	if err != nil {
		t.Fatal(err)
	}
	p.sendRequest(cip.Request{Service: cip.ServiceMultipleServicePacket, Path: cip.ObjectPath(cip.ClassMessageRouter, 1), Data: services})
	p.expectSilence(100 * time.Millisecond)
	if n.Load() != 5 {
		t.Errorf("%d carried out, want all of the packet", n.Load())
	}
}

// On a Class 3 connection the repeated request is answered with the reply that
// was dropped, and is not carried out again.
func TestDropReplyClass3(t *testing.T) {
	s := startIOServer(t)
	n := faulty(t, s)
	p := dialPeer(t, s)
	p.register()
	fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
	fo.OTRPI = 10_000_000
	reply, _ := p.mustOpen(fo)
	msg, err := fault(1).Encode()
	if err != nil {
		t.Fatal(err)
	}
	data, err := encap.RRData{Items: []encap.Item{encap.ConnectedAddress(reply.OTConnID),
		{Type: encap.ItemConnectedData, Data: append(binary.LittleEndian.AppendUint16(nil, 7), msg...)}}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	p.send(encap.CommandSendUnitData, p.handle, data)
	p.expectSilence(100 * time.Millisecond)
	if _, seq, r := connectedResponse(t, p.unitData(reply.OTConnID, 7, fault(1))); !r.OK() || seq != 7 || n.Load() != 1 {
		t.Errorf("repeated: sequence %d, %s, carried out %d times", seq, r.Status, n.Load())
	}
}

func TestEndConnection(t *testing.T) {
	s := startServer(t)
	n := faulty(t, s)
	p := dialPeer(t, s)
	p.register()
	p.sendRequest(fault(2))
	p.expectClosed()
	waitFor(t, "the session to end", func() bool { return s.Sessions() == 0 })
	if n.Load() != 1 {
		t.Errorf("carried out %d times", n.Load())
	}
}

func TestFaultsOutsideARequest(t *testing.T) {
	if DropReply(context.Background()) || EndConnection(context.Background()) {
		t.Error("a context of no request was taken")
	}
}

// Only the last request of a Class 3 connection that is still open is known
// again. An earlier sequence count is a new request, and after the connection
// timed out nothing is answered or carried out.
func TestDropReplyClass3Bounds(t *testing.T) {
	testenv.Undisturbed(t, 100*time.Millisecond, func(t testing.TB) {
		s := startIOServer(t)
		n := faulty(t, s)
		p := dialPeer(t, s)
		p.register()
		fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
		fo.OTRPI, fo.TimeoutMultiplier = 100_000, 0 // 400 ms
		reply, _ := p.mustOpen(fo)
		msg, err := fault(1).Encode()
		if err != nil {
			t.Fatal(err)
		}
		send := func(seq uint16) {
			data, err := encap.RRData{Items: []encap.Item{encap.ConnectedAddress(reply.OTConnID),
				{Type: encap.ItemConnectedData, Data: append(binary.LittleEndian.AppendUint16(nil, seq), msg...)}}}.Encode()
			if err != nil {
				t.Fatal(err)
			}
			p.send(encap.CommandSendUnitData, p.handle, data)
		}
		send(1) // its answer is lost
		p.unitData(reply.OTConnID, 2, fault(0))
		p.unitData(reply.OTConnID, 1, fault(0))
		if n.Load() != 3 {
			t.Errorf("carried out %d times, want the earlier count as a new request", n.Load())
		}
		send(3) // its answer is lost, and the connection times out
		waitFor(t, "the connection to time out", func() bool { return len(s.Connections()) == 0 })
		send(3)
		p.expectSilence(100 * time.Millisecond)
		if n.Load() != 4 || s.Sessions() != 1 {
			t.Errorf("carried out %d times, %d sessions", n.Load(), s.Sessions())
		}
	})
}
