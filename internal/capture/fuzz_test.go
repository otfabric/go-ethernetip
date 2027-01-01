// SPDX-License-Identifier: MIT

package capture

import "testing"

// A capture file of any content is read or refused; what is read keeps its
// order and pairs without a panic.
func FuzzRead(f *testing.F) {
	req := encapMsg(0x6f, 1, rrData([]byte{0x0e, 0x03, 0x20, 0x01, 0x24, 0x01, 0x30, 0x05}))
	rep := encapMsg(0x6f, 1, rrData([]byte{0x8e, 0, 0, 0, 0x60, 0x31}))
	unit := encapMsg(0x70, 0, unitData(7, 1, []byte{0x4c, 0, 1, 0}))
	udp := frame{udp: true, src: cli, dst: srv, sport: 5000, dport: ExplicitPort, payload: encapMsg(0x63, 0, nil)}
	f.Add(pcap(
		frame{src: cli, dst: srv, sport: 4000, dport: ExplicitPort, seq: 99, flags: 0x02},
		frame{src: cli, dst: srv, sport: 4000, dport: ExplicitPort, seq: 100, flags: 0x18, payload: req[:30]},
		frame{src: cli, dst: srv, sport: 4000, dport: ExplicitPort, seq: 130, flags: 0x18, payload: append(req[30:len(req):len(req)], unit...)},
		frame{src: srv, dst: cli, sport: ExplicitPort, dport: 4000, seq: 500, flags: 0x18, payload: rep},
	))
	f.Add(pcap(udp))
	empty := udp
	empty.payload = nil
	f.Add(pcap(empty)) // a datagram without data is no message
	f.Add(pcapng(udp.bytes(), 6))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		convs, err := Read(b)
		if err != nil {
			return
		}
		for _, c := range convs {
			for _, m := range c.Messages {
				if len(m.Data) == 0 || len(m.Data) > len(b) {
					t.Fatalf("a message of %d octets in a file of %d", len(m.Data), len(b))
				}
				_, _ = ParseExplicit(m.Data)
			}
			ex, orphans := Exchanges(c)
			n := len(orphans)
			for _, e := range ex {
				if n++; e.Reply != nil {
					n++
				}
			}
			if n > len(c.Messages) {
				t.Fatalf("%d messages in exchanges of %d", n, len(c.Messages))
			}
		}
	})
}
