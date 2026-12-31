package server

import (
	"slices"
	"testing"

	"github.com/otfabric/go-ethernetip/cip"
)

// A Class 3 reply is bounded by the connection's T->O size, sequence count
// included: the largest that fits is sent, one octet more is answered with
// 0x11.
func TestClass3ReplyBeyondConnectionSize(t *testing.T) {
	s := startIOServer(t)
	const toSize = 500
	// The reply is the sequence count (2), the reply header (4) and the
	// attribute.
	o := NewObject(0x0300, 1)
	in := o.AddInstance(1)
	in.SetAttribute(1, Attribute{Get: func() []byte { return make([]byte, toSize-6) }})
	in.SetAttribute(2, Attribute{Get: func() []byte { return make([]byte, toSize-5) }})
	s.RegisterObject(o)
	p := dialPeer(t, s)
	p.register()
	fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
	fo.OTRPI = 10_000_000
	fo.TOParams.Size = toSize
	reply, _ := p.mustOpen(fo)
	req := func(attr uint16) cip.Request {
		return cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(0x0300, 1, attr)}
	}
	if _, _, r := connectedResponse(t, p.unitData(reply.OTConnID, 1, req(1))); !r.OK() || len(r.Data) != toSize-6 {
		t.Errorf("largest reply: %s, %d octets", r.Status, len(r.Data))
	}
	if _, _, r := connectedResponse(t, p.unitData(reply.OTConnID, 2, req(2))); r.Status != cip.StatusReplyDataTooLarge || r.Service != cip.ServiceGetAttributeSingle {
		t.Errorf("one octet more: %s service %v", r.Status, r.Service)
	}
	// The connection stays usable.
	if _, _, r := connectedResponse(t, p.unitData(reply.OTConnID, 3, req(1))); !r.OK() {
		t.Errorf("after the refused reply: %s", r.Status)
	}
}

// The Message Router with the connection point 1, @2/1 and point 1, is opened and closed as
// the Message Router alone: a recorded originator asks so, and a Logix controller accepts it.
func TestClass3MessageRouterConnectionPoint(t *testing.T) {
	s := startIOServer(t)
	p := dialPeer(t, s)
	p.register()
	fo := fwdOpen(3, cip.TriggerApplication, append(slices.Clone(explicitPath), cip.ConnectionPointSegment(1)))
	fo.OTRPI = 10_000_000
	reply, _ := p.mustOpen(fo)
	req := cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1)}
	if _, _, r := connectedResponse(t, p.unitData(reply.OTConnID, 1, req)); !r.OK() || len(r.Data) != 2 {
		t.Errorf("request on the connection: %s", r.Status)
	}
	if n := len(s.Connections()); n != 1 {
		t.Errorf("%d connections", n)
	}
}

// A Class 3 Forward_Open whose sizes cannot carry the smallest message is
// refused with 0x01/0x0127 or 0x0128 and the largest size accepted: 511
// for Forward_Open (65535 for Large_Forward_Open, below).
func TestClass3MinimumSizes(t *testing.T) {
	s := startIOServer(t)
	p := dialPeer(t, s)
	p.register()
	for _, tc := range []struct {
		name   string
		ot, to uint16
		ext    []uint16
	}{
		{"O->T 0", 0, 500, []uint16{uint16(cip.ConnStatusInvalidOTSize), 0x1FF}},
		{"O->T 3", minClass3OT - 1, 500, []uint16{uint16(cip.ConnStatusInvalidOTSize), 0x1FF}},
		{"T->O 0", 500, 0, []uint16{uint16(cip.ConnStatusInvalidTOSize), 0x1FF}},
		{"T->O 5", 500, minClass3TO - 1, []uint16{uint16(cip.ConnStatusInvalidTOSize), 0x1FF}},
		{"smallest", minClass3OT, minClass3TO, nil},
	} {
		fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
		fo.OTParams.Size, fo.TOParams.Size = tc.ot, tc.to
		resp, _ := p.open(fo)
		if tc.ext == nil {
			if !resp.OK() {
				t.Errorf("%s: %s %x", tc.name, resp.Status, resp.Extended)
			}
			continue
		}
		if resp.Status != cip.StatusConnectionFailure || len(resp.Extended) != 2 || resp.Extended[0] != tc.ext[0] || resp.Extended[1] != tc.ext[1] {
			t.Errorf("%s: %s %x, want 0x01 %x", tc.name, resp.Status, resp.Extended, tc.ext)
		}
	}
	large := fwdOpen(3, cip.TriggerApplication, explicitPath)
	large.Large, large.OTParams.Size = true, 0
	if resp, _ := p.open(large); len(resp.Extended) != 2 || resp.Extended[1] != 0xFFFF {
		t.Errorf("Large_Forward_Open of O->T 0: %s %x, want 0x0127 0xFFFF", resp.Status, resp.Extended)
	}
}

// The smallest T->O size still carries the 0x11 answer to a reply that
// does not fit.
func TestClass3SmallestConnectionTooLarge(t *testing.T) {
	s := startIOServer(t)
	p := dialPeer(t, s)
	p.register()
	fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
	fo.OTRPI = 10_000_000
	fo.TOParams.Size = minClass3TO
	reply, _ := p.mustOpen(fo)
	req := cip.Request{Service: cip.ServiceGetAttributesAll, Path: cip.ObjectPath(cip.ClassIdentity, 1)}
	if _, _, r := connectedResponse(t, p.unitData(reply.OTConnID, 1, req)); r.Status != cip.StatusReplyDataTooLarge {
		t.Errorf("Identity on a %d-octet connection: %s", minClass3TO, r.Status)
	}
}

// WithMaxConnectionsPerOriginator counts the Class 3 and I/O connections
// of one originator address; a closed connection frees its place.
func TestMaxConnectionsPerOriginator(t *testing.T) {
	s := startIOServer(t, WithMaxConnectionsPerOriginator(2))
	p := dialPeer(t, s)
	p.register()
	io := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
	p.mustOpen(io)
	first := fwdOpen(3, cip.TriggerApplication, explicitPath)
	p.mustOpen(first)
	// A second session of the same originator shares the limit.
	q := dialPeer(t, s)
	q.register()
	resp, _ := q.open(fwdOpen(3, cip.TriggerApplication, explicitPath))
	if resp.Status != cip.StatusConnectionFailure || len(resp.Extended) == 0 || resp.Extended[0] != uint16(cip.ConnStatusOutOfConnections) {
		t.Fatalf("third connection: %s %x, want 0x01/0x0113", resp.Status, resp.Extended)
	}
	// I/O connections count too: a second I/O owner is refused for the
	// limit, not for ownership.
	listen := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn))
	resp, _ = q.open(listen)
	if resp.Status != cip.StatusConnectionFailure || len(resp.Extended) == 0 || resp.Extended[0] != uint16(cip.ConnStatusOutOfConnections) {
		t.Fatalf("I/O beyond the limit: %s %x, want 0x01/0x0113", resp.Status, resp.Extended)
	}
	if r := p.close(first.Triad, explicitPath); !r.OK() {
		t.Fatalf("Forward_Close: %s", r.Status)
	}
	q.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
}

// outOfConnections fails t unless resp refuses a Forward_Open with
// 0x01/0x0113.
func outOfConnections(t *testing.T, resp cip.Response, what string) {
	t.Helper()
	if resp.Status != cip.StatusConnectionFailure || len(resp.Extended) == 0 || resp.Extended[0] != uint16(cip.ConnStatusOutOfConnections) {
		t.Fatalf("%s: %s %x, want 0x01/0x0113", what, resp.Status, resp.Extended)
	}
}

// Without the option (or with 0), one originator has an eighth of
// WithMaxConnections, at least one: it cannot take every connection, and
// another originator still opens its own; WithMaxConnections holds over
// all of them.
func TestMaxConnectionsPerOriginatorDefault(t *testing.T) {
	for _, tc := range []struct {
		opts  []Option
		share int
	}{
		{[]Option{WithMaxConnections(16)}, 2},
		{[]Option{WithMaxConnections(16), WithMaxConnectionsPerOriginator(0)}, 2},
		{[]Option{WithMaxConnections(2)}, 1},
	} {
		s := startIOServer(t, append(tc.opts, apart())...)
		p := dialPeer(t, s)
		p.register()
		for range tc.share {
			p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
		}
		resp, _ := p.open(fwdOpen(3, cip.TriggerApplication, explicitPath))
		outOfConnections(t, resp, "beyond one originator's share")
		q := dialPeer(t, s)
		q.register()
		q.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
	}
	// The server's limit, with every originator below its share.
	s := startIOServer(t, WithMaxConnections(3), apart())
	for range 3 {
		p := dialPeer(t, s)
		p.register()
		p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
	}
	p := dialPeer(t, s)
	p.register()
	resp, _ := p.open(fwdOpen(3, cip.TriggerApplication, explicitPath))
	outOfConnections(t, resp, "beyond WithMaxConnections")
}
