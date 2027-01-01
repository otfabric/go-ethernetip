// SPDX-License-Identifier: MIT

package server

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otfabric/go-ethernetip/cip"
	"github.com/otfabric/go-ethernetip/encap"
)

// The limits of what a peer sends, each at its value and one over it, over a
// connection (SECURITY.md, "Limits at a glance").

// WithMaxPacket, the default and the largest: a packet of the limit is
// answered, one octet more ends the session.
func TestPacketAtTheLimit(t *testing.T) {
	for _, limit := range []int{0, 512, 65535 - 1, 65535} {
		opts, want := []Option{WithMaxPacket(limit)}, limit
		if limit == 0 {
			opts, want = nil, 4096
		}
		t.Run(fmt.Sprint(want), func(t *testing.T) {
			inBubble(t, func(t *testing.T, b *bubble) {
				p := b.dial(1)
				p.register()
				if r := p.roundTrip(encap.CommandListServices, 0, make([]byte, want)); r.Status != encap.StatusSuccess {
					t.Errorf("%d octets: %s", want, r.Status)
				}
				if want == encap.MaxData {
					return // no header announces more
				}
				h := encap.Header{Command: encap.CommandListServices, Length: uint16(want + 1)}
				p.write(h.AppendTo(nil))
				if r := p.recv(); r.Status != encap.StatusInvalidLength {
					t.Errorf("%d octets: %s", want+1, r.Status)
				}
				p.expectClosed()
			}, opts...)
		})
	}
}

// 64 items in the common packet format are read, 65 are not.
func TestItemsAtTheLimit(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		msg := mustEncode(t, cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1)})
		for _, tc := range []struct {
			n    int
			want encap.Status
		}{{encap.MaxItems, encap.StatusSuccess}, {encap.MaxItems + 1, encap.StatusIncorrectData}} {
			data := binary.LittleEndian.AppendUint16(make([]byte, 6), uint16(tc.n))
			data = append(data, 0, 0, 0, 0) // the null address
			data = binary.LittleEndian.AppendUint16(append(data, 0xB2, 0), uint16(len(msg)))
			data = append(data, msg...)
			for range tc.n - 2 {
				data = append(data, 0x34, 0x12, 0, 0) // an item of an unknown type
			}
			if r := p.roundTrip(encap.CommandSendRRData, p.handle, data); r.Status != tc.want {
				t.Errorf("%d items: %s, want %s", tc.n, r.Status, tc.want)
			}
		}
	})
}

// 256 attributes of a Get_Attribute_List and 1000 services of a Multiple
// Service Packet are served, one more is refused as a whole.
func TestCountsAtTheLimit(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		if r := p.do(getList(asmIn, maxListAttributes)); !r.OK() || len(r.Data) != 2+maxListAttributes*(4+asmSize) {
			t.Errorf("%d attributes: %s, %d octets", maxListAttributes, r.Status, len(r.Data))
		}
		if r := p.do(getList(asmIn, maxListAttributes+1)); r.OK() || len(r.Data) != 0 {
			t.Errorf("%d attributes: %s, %d octets", maxListAttributes+1, r.Status, len(r.Data))
		}
		get := cip.Request{Service: cip.ServiceGetAttributeSingle, Path: cip.AttributePath(cip.ClassIdentity, 1, 1)}
		r := p.do(multiple(t, maxEmbedded, get))
		if parts, err := cip.SplitMultiple(r.Data); !r.OK() || err != nil || len(parts) != maxEmbedded {
			t.Errorf("%d services: %s, %d answers, %v", maxEmbedded, r.Status, len(parts), err)
		}
		if r := p.do(multiple(t, maxEmbedded+1, get)); r.Status != cip.StatusResourceUnavailable || len(r.Data) != 0 {
			t.Errorf("%d services: %s, %d octets", maxEmbedded+1, r.Status, len(r.Data))
		}
	}, WithMaxPacket(65535))
}

// WithRPIRange takes both its ends, for each direction, and nothing outside.
func TestRPIAtTheLimit(t *testing.T) {
	const lo, hi = 2000, 50_000
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		for _, tc := range []struct {
			ot, to uint32
			want   cip.ConnectionStatus
		}{
			{lo, lo, 0}, {hi, hi, 0},
			{lo - 1, lo, cip.ConnStatusRPINotAcceptable}, {lo, lo - 1, cip.ConnStatusRPINotAcceptable},
			{hi + 1, hi, cip.ConnStatusRPINotAcceptable}, {hi, hi + 1, cip.ConnStatusRPINotAcceptable},
		} {
			for _, fo := range []cip.ForwardOpen{fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn)), fwdOpen(3, cip.TriggerApplication, explicitPath)} {
				fo.OTRPI, fo.TORPI = tc.ot, tc.to
				r, _ := p.open(fo)
				if connStatus(r) != tc.want || r.OK() != (tc.want == 0) {
					t.Errorf("RPI %d and %d µs: %s %x, want %s", tc.ot, tc.to, r.Status, r.Extended, tc.want)
				}
				if r.OK() {
					p.close(fo.Triad, fo.Path)
				}
			}
		}
	}, WithRPIRange(lo*time.Microsecond, hi*time.Microsecond))
}

// The electronic key of a connection path: a minor revision is the device's,
// 0 for any, or with the compatibility bit one the device is not older than.
func TestKeyRevisions(t *testing.T) {
	id := DefaultIdentity()
	id.Revision = cip.Revision{Major: 3, Minor: 5}
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		for _, tc := range []struct {
			major, minor uint8
			compatible   bool
			ok           bool
		}{
			{3, 5, false, true}, {3, 0, false, true}, {3, 4, false, false}, {3, 6, false, false},
			{3, 5, true, true}, {3, 4, true, true}, {3, 1, true, true}, {3, 6, true, false},
			{2, 5, false, false}, {4, 5, true, false}, {2, 9, true, false},
		} {
			fo := fwdOpen(3, cip.TriggerApplication, explicitPath)
			fo.Path = append(cip.Path{cip.KeySegment{Major: tc.major, Minor: tc.minor, Compatible: tc.compatible}}, explicitPath...)
			r, _ := p.open(fo)
			if r.OK() != tc.ok || !tc.ok && connStatus(r) != cip.ConnStatusRevisionMismatch {
				t.Errorf("%d.%d, compatible %v: %s %x, want accepted %v", tc.major, tc.minor, tc.compatible, r.Status, r.Extended, tc.ok)
			}
		}
	}, WithIdentity(id))
}

// The sequence count of a Class 3 connection comes round after 65536
// requests: only the count of the last request is a repeat of it.
func TestClass3SequenceComesRound(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		out := b.s.Assembly(asmOut)
		r, _ := p.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
		for i, tc := range []struct {
			seq  uint16
			want byte // the value set by the last request that was handled
		}{{65534, 1}, {65535, 2}, {0, 3}, {0, 3}, {1, 5}, {0, 6}, {65535, 7}, {65535, 7}} {
			set := cip.Request{Service: cip.ServiceSetAttributeSingle, Path: cip.AttributePath(cip.ClassAssembly, asmOut, 3),
				Data: append([]byte{byte(i + 1)}, make([]byte, asmSize-1)...)}
			_, seq, resp := connectedResponse(t, p.unitData(r.OTConnID, tc.seq, set))
			if seq != tc.seq || !resp.OK() || out.Data()[0] != tc.want {
				t.Errorf("request %d with count %d: answered %d %s, value %d, want %d", i, tc.seq, seq, resp.Status, out.Data()[0], tc.want)
			}
		}
	})
}

// A server with more multicast productions than addresses gives the next one
// the first address again, and never one outside its 32: productions that
// share an address are told apart by their connection ID.
func TestMulticastAddressesComeRound(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		ids := map[uint32]bool{}
		for i := range uint32(multicastAddresses + 2) {
			if _, err := b.s.AddAssembly(1000+i, AssemblyInput, asmSize); err != nil {
				t.Fatal(err)
			}
			fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmInputOnly, 1000+i))
			fo.OTParams.Size, fo.TOParams.Type = 2, cip.ConnectionMulticast
			r, items := p.mustOpen(fo)
			it, ok := encap.Find(items, encap.ItemSockaddrTO)
			sa, err := encap.DecodeSockaddr(it.Data)
			if !ok || err != nil {
				t.Fatal(ok, err)
			}
			// The server is 127.0.0.1: host 1, the first block of 32.
			if want := fmt.Sprintf("239.192.1.%d:2222", i%32); sa.AddrPort().String() != want {
				t.Errorf("production %d at %v, want %s", i, sa.AddrPort(), want)
			}
			ids[r.TOConnID] = true
		}
		if len(ids) != multicastAddresses+2 {
			t.Errorf("%d connection IDs for %d productions", len(ids), multicastAddresses+2)
		}
	}, WithMaxConnectionsPerOriginator(multicastAddresses+2))
}

// Each host number has its own 32 multicast addresses, up to host 1024; the
// next one has those of host 1 again.
func TestMulticastBlockOfAHost(t *testing.T) {
	for _, tc := range []struct{ ip, want string }{
		{"10.1.0.1", "239.192.1.0"},
		{"10.1.0.2", "239.192.1.32"},
		{"10.1.2.0", "239.192.64.224"},
		{"10.1.2.1", "239.192.65.0"},
		{"10.1.4.0", "239.192.128.224"},
		{"10.1.4.1", "239.192.1.0"},
	} {
		s, err := New(WithInterface(Interface{IP: netip.MustParseAddr(tc.ip), Mask: netip.MustParseAddr("255.255.0.0")}))
		if err != nil {
			t.Fatal(err)
		}
		if got := s.multicastBase().String(); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.ip, got, tc.want)
		}
	}
}

// The inactivity timeout a client can set (TCP/IP Interface, attribute 13)
// goes to 3600 s, and applies from the next packet on.
func TestInactivityAttributeAtTheLimit(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		p := b.dial(1)
		p.register()
		set := func(v uint16) cip.Response {
			return p.set(cip.ClassTCPIPInterface, 1, 13, cip.AppendUint16(nil, v))
		}
		if r := set(3601); r.Status != cip.StatusInvalidAttributeValue {
			t.Errorf("3601 s: %s", r.Status)
		}
		if r := set(3600); !r.OK() {
			t.Errorf("3600 s: %s", r.Status)
		}
		if d := closedAfter(t, p); d != time.Hour {
			t.Errorf("closed after %v, want an hour", d)
		}
	})
}

// One host that takes its whole share of everything, and asks for more,
// leaves the other hosts their own: another one gets a session, a Class 3
// and an I/O connection and its answers. When the first host goes, nothing of
// it is left.
func TestHostAtItsShares(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		shares := b.s.shares
		var held []*peer
		for range shares.tcp + 5 {
			held = append(held, b.dial(1))
			synctest.Wait() // each takes its place on a goroutine of its own
		}
		if c, _, _ := b.places(); c != shares.tcp {
			t.Fatalf("%d TCP connections of one host, want its share %d", c, shares.tcp)
		}
		registered := 0
		for _, p := range held[:shares.tcp] {
			r := p.roundTrip(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode())
			if r.Status == encap.StatusSuccess {
				p.handle = r.Session
				registered++
			} else if r.Status != encap.StatusInsufficientMemory {
				t.Errorf("RegisterSession: %s", r.Status)
			}
		}
		opened := 0
		for range shares.cip + 5 {
			fo := fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmInputOnly, asmIn))
			fo.OTParams.Size = 2
			r, _ := held[0].open(fo)
			if r.OK() {
				opened++
			} else if connStatus(r) != cip.ConnStatusOutOfConnections {
				t.Errorf("Forward_Open: %s %x", r.Status, r.Extended)
			}
		}
		if registered != shares.sessions || opened != shares.cip {
			t.Errorf("one host has %d sessions and %d connections, want its shares %d and %d", registered, opened, shares.sessions, shares.cip)
		}

		q := b.dial(2)
		q.register()
		q.mustOpen(fwdOpen(3, cip.TriggerApplication, explicitPath))
		q.mustOpen(fwdOpen(1, cip.TriggerCyclic, ioPath(0, asmOut, asmIn)))
		if r := q.get(cip.ClassIdentity, 1, 1); !r.OK() {
			t.Errorf("another host: %s", r.Status)
		}

		for _, p := range held {
			_ = p.c.Close()
		}
		_ = q.c.Close()
		time.Sleep(20 * time.Second)
		if k := b.kept(); k != (kept{}) {
			t.Errorf("after both left: %+v", k)
		}
	})
}

// A service in a Multiple Service Packet is carried out, routed or not; a
// Multiple Service Packet in one is not.
func TestServicesInAPacket(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		var calls atomic.Int32
		b.s.RegisterObject(countingObject(&calls))
		p := b.dial(1)
		p.register()
		one := cip.Request{Service: 0x4B, Path: cip.ObjectPath(0x65, 1)}
		routed := func(r cip.Request) cip.Request {
			data, err := cip.UnconnectedSend{PriorityTick: 10, TimeoutTicks: 10, Request: r, Route: cip.Path{cip.PortSegment{Port: 1, Link: []byte{0}}}}.Encode()
			if err != nil {
				t.Fatal(err)
			}
			return cip.Request{Service: cip.ServiceUnconnectedSend, Path: cip.ConnectionManagerPath(), Data: data}
		}
		for _, tc := range []struct {
			name  string
			req   cip.Request
			calls int32
		}{
			{"two services", multiple(t, 2, one), 2},
			{"a routed packet of two", routed(multiple(t, 2, one)), 2},
			{"two routed services", multiple(t, 2, routed(one)), 2},
			{"a packet in a packet", multiple(t, 2, multiple(t, 2, one)), 0},
			{"a packet in a routed packet", routed(multiple(t, 2, multiple(t, 2, one))), 0},
		} {
			calls.Store(0)
			r := p.do(tc.req)
			if n := calls.Load(); n != tc.calls || r.OK() != (tc.calls != 0) {
				t.Errorf("%s: %s, %d calls, want %d", tc.name, r.Status, n, tc.calls)
			}
		}
	})
}

// WithMaxSessions bounds the sessions of all hosts together, also when each
// has places left, and a session that ends gives its place to another.
func TestSessionsOfAllHosts(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		register := func(p *peer) encap.Status {
			return p.roundTrip(encap.CommandRegisterSession, 0, encap.Register{ProtocolVersion: 1}.Encode()).Status
		}
		var held []*peer
		for n := range byte(4) {
			p := b.dial(n + 1)
			if st := register(p); st != encap.StatusSuccess {
				t.Fatalf("session %d: %s", n+1, st)
			}
			held = append(held, p)
		}
		p := b.dial(5)
		if st := register(p); st != encap.StatusInsufficientMemory {
			t.Errorf("the session after the last place: %s", st)
		}
		_ = held[0].c.Close()
		synctest.Wait()
		p = b.dial(6)
		if st := register(p); st != encap.StatusSuccess {
			t.Errorf("after one ended: %s", st)
		}
	}, WithMaxSessions(4))
}

// The largest reply data that SendRRData carries is sent, one octet more is
// answered with "reply data too large".
func TestReplyAtTheLimit(t *testing.T) {
	inBubble(t, func(t *testing.T, b *bubble) {
		size := 0
		o := NewObject(0x0300, 1)
		o.AddInstance(1).SetAttribute(1, Attribute{Get: func() []byte { return make([]byte, size) }})
		b.s.RegisterObject(o)
		p := b.dial(1)
		p.register()
		const most = encap.MaxData - 16 - 4 // the items around the response, and its header
		for size = most - 1; size <= most+5; size++ {
			r := p.get(0x0300, 1, 1)
			if size <= most && (!r.OK() || len(r.Data) != size) {
				t.Errorf("%d octets: %s with %d", size, r.Status, len(r.Data))
			}
			if size > most && r.Status != cip.StatusReplyDataTooLarge {
				t.Errorf("%d octets: %s, want reply data too large", size, r.Status)
			}
		}
	})
}
